use std::{
    env,
    io::{self, Write},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::Context;
use tracing_subscriber::EnvFilter;

/// Where and how large a daemon's own log files may be.
#[derive(Clone, Debug)]
pub struct LogFiles {
    /// The directory of the files; created when missing.
    pub dir: PathBuf,
    /// A new file starts once the current one would pass this size.
    pub max_file_bytes: u64,
    /// The oldest files are removed to keep all of them under this size.
    pub max_total_bytes: u64,
    /// Files whose last line is older than this are removed.
    pub max_age: Duration,
}

/// Initializes process logging.
///
/// `RUST_LOG` overrides `default_level`. Setting `LOG_FORMAT=json` selects JSON
/// output; otherwise the `json` argument supplies the default format.
///
/// When `log_files` is given, logs are written to files under its directory
/// instead of stdout, a new file each day and whenever the current one
/// reaches its size, the oldest removed to keep all of them under the total
/// (see [`SizedLogFiles`]). Use this for daemons whose standard output
/// nobody captures or bounds: an unmanaged supervisor entry silently
/// discards everything the process logs, and a captured one can grow
/// without limit.
///
/// Writing never blocks the program: lines go through a bounded queue to a
/// worker thread, and a line that does not fit is dropped.
pub fn setup_logging(
    default_level: &str,
    json: bool,
    log_files: Option<&LogFiles>,
) -> anyhow::Result<tracing_appender::non_blocking::WorkerGuard> {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level));
    let use_json = env::var("LOG_FORMAT")
        .map(|format| format == "json")
        .unwrap_or(json);

    let (writer, guard) = match log_files {
        Some(files) => tracing_appender::non_blocking(
            SizedLogFiles::new(files.clone(), use_json)
                .with_context(|| format!("open the log directory {}", files.dir.display()))?,
        ),
        None => tracing_appender::non_blocking(io::stdout()),
    };
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(log_files.is_none())
        .with_writer(writer);

    if use_json {
        subscriber.json().init();
    } else {
        subscriber.init();
    }

    Ok(guard)
}

/// The start and the end of every log file's name.
const LOG_PREFIX: &str = "daemon.";
const LOG_SUFFIX: &str = ".log";

/// After a failed write, how long writes are dropped before the file is
/// opened again (a full disk is not retried at the rate lines come).
const RETRY_AFTER_FAILURE: Duration = Duration::from_secs(1);

/// The most log files kept; the oldest beyond it are removed.
pub const MAX_LOG_FILES: usize = 1000;

/// The clock of the files: the day of a file, and the times its notes name.
type Clock = Box<dyn Fn() -> jiff::Timestamp + Send>;

/// Opens a log file for appending (created when missing).
type Opener = Box<dyn Fn(&Path) -> io::Result<Box<dyn Write + Send>> + Send>;

/// Opens `path` to append, created owner-only (0600) on Unix; on Windows it
/// inherits the private directory's owner-only access, and is shared for
/// reading, writing and removal (Rust's default), so it can be read while
/// the daemon writes.
fn open_log_file(path: &Path) -> io::Result<Box<dyn Write + Send>> {
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    Ok(Box::new(options.open(path)?))
}

/// Whether the file at `path` ends in the middle of a line.
fn ends_mid_line(path: &Path) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    let mut last = [0u8; 1];
    file.seek(SeekFrom::End(-1)).is_ok() && file.read_exact(&mut last).is_ok() && last[0] != b'\n'
}

/// What the removal before a file starts did.
#[derive(Default)]
struct Removed {
    /// Files older than the age, and the times of their last lines.
    by_age: Vec<std::time::SystemTime>,
    /// Files beyond the number of files.
    by_count: Vec<std::time::SystemTime>,
    /// Files removed to stay under the total.
    by_size: Vec<std::time::SystemTime>,
    /// Files that should have gone and could not be removed.
    failed: usize,
    /// The size of the files after the removal, the current one included.
    total: u64,
}

/// Log files rotated by day (UTC) and by size, kept under a total size, a
/// number of files and an age.
///
/// - Names are `daemon.<YYYY-MM-DD>.<NNN>.log`; a new file starts on a new
///   day and when the current one would pass `max_file_bytes`. A daemon that
///   starts goes on with the newest file of the day when it is under the
///   size, and after a failed write the same file is opened again, so
///   neither a restart loop nor a full disk makes a file each time.
/// - Whenever a file is opened, empty log files other than it are removed,
///   then files older than `max_age`, then the oldest beyond
///   [`MAX_LOG_FILES`], then the oldest until the others and the current
///   one's room fit `max_total_bytes` (by modification time, older names
///   included). The file then begins with one line per reason that says how
///   many went and which time their last lines covered, so the gap is
///   visible; and with a line when files that should go could not be
///   removed and the logs stay over the total.
/// - A write that fails (a full disk, a removed directory) never fails the
///   program: the line is dropped and counted, writes are dropped for a
///   second, then the file is opened again; a line cut short is finished
///   with a newline, and a line says how many were lost and why.
/// - Notes are written in the format of the other lines (JSON when the log
///   is JSON).
/// - Files are never renamed. A file that cannot be removed (another
///   process holds it without delete sharing) is skipped and tried again
///   the next time.
pub struct SizedLogFiles {
    files: LogFiles,
    json: bool,
    clock: Clock,
    opener: Opener,
    file: Option<Box<dyn Write + Send>>,
    path: Option<PathBuf>,
    date: String,
    written: u64,
    lost: u64,
    lost_reason: Option<String>,
    retry_at: Option<std::time::Instant>,
}

impl SizedLogFiles {
    /// Files under `files.dir`, created when missing; the first file is
    /// opened with the first line. `json`: notes as JSON lines.
    pub fn new(files: LogFiles, json: bool) -> io::Result<Self> {
        Self::with_parts(
            files,
            json,
            Box::new(jiff::Timestamp::now),
            Box::new(open_log_file),
        )
    }

    fn with_parts(files: LogFiles, json: bool, clock: Clock, opener: Opener) -> io::Result<Self> {
        std::fs::create_dir_all(&files.dir)?;
        Ok(Self {
            files,
            json,
            clock,
            opener,
            file: None,
            path: None,
            date: String::new(),
            written: 0,
            lost: 0,
            lost_reason: None,
            retry_at: None,
        })
    }

    /// The UTC day of `now`, as `YYYY-MM-DD`.
    fn day(now: jiff::Timestamp) -> String {
        // A timestamp shows in UTC as `YYYY-MM-DDTHH:MM:SS...Z`.
        now.to_string().chars().take(10).collect()
    }

    /// The log files in the directory other than `except`: modification
    /// time, size and path, oldest first.
    fn others(&self, except: Option<&Path>) -> Vec<(std::time::SystemTime, u64, PathBuf)> {
        let Ok(entries) = std::fs::read_dir(&self.files.dir) else {
            return Vec::new();
        };
        let mut found: Vec<_> = entries
            .flatten()
            .filter(|entry| {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                name.starts_with(LOG_PREFIX) && name.ends_with(LOG_SUFFIX)
            })
            .filter(|entry| Some(entry.path().as_path()) != except)
            .filter_map(|entry| {
                let metadata = entry.metadata().ok()?;
                metadata.is_file().then(|| {
                    (
                        metadata.modified().unwrap_or(std::time::UNIX_EPOCH),
                        metadata.len(),
                        entry.path(),
                    )
                })
            })
            .collect();
        found.sort();
        found
    }

    /// The numbered files of `date`: number, size and path.
    fn of_day(&self, date: &str) -> Vec<(u32, u64, PathBuf)> {
        let stem = format!("{LOG_PREFIX}{date}.");
        self.others(None)
            .into_iter()
            .filter_map(|(_, len, path)| {
                let name = path.file_name()?.to_string_lossy().into_owned();
                let number = name
                    .strip_prefix(&stem)?
                    .strip_suffix(LOG_SUFFIX)?
                    .parse::<u32>()
                    .ok()?;
                Some((number, len, path))
            })
            .collect()
    }

    /// Removes what must go before `current` is written to; see the type.
    fn make_room(&self, current: &Path, now: jiff::Timestamp) -> Removed {
        let mut removed = Removed::default();
        let mut kept: Vec<(std::time::SystemTime, u64, PathBuf)> = Vec::new();
        let max_age_secs = self.files.max_age.as_secs();
        let now_secs = now.as_second();
        for (modified, len, path) in self.others(Some(current)) {
            let age_secs = jiff::Timestamp::try_from(modified)
                .map_or(0, |time| now_secs.saturating_sub(time.as_second()));
            let too_old = u64::try_from(age_secs).unwrap_or(0) > max_age_secs;
            if len == 0 || too_old {
                match std::fs::remove_file(&path) {
                    Ok(()) if too_old && len > 0 => removed.by_age.push(modified),
                    Ok(()) => {}
                    Err(_) => {
                        removed.failed += 1;
                        kept.push((modified, len, path));
                    }
                }
            } else {
                kept.push((modified, len, path));
            }
        }
        // Oldest first: beyond the number of files, then beyond the total.
        let mut total: u64 =
            kept.iter().map(|(_, len, _)| len).sum::<u64>() + self.files.max_file_bytes;
        let mut count = kept.len() + 1;
        for (modified, len, path) in kept {
            let over_count = count > MAX_LOG_FILES;
            let over_size = total > self.files.max_total_bytes;
            if !over_count && !over_size {
                continue;
            }
            if std::fs::remove_file(&path).is_ok() {
                total = total.saturating_sub(len);
                count -= 1;
                if over_count {
                    removed.by_count.push(modified);
                } else {
                    removed.by_size.push(modified);
                }
            } else {
                removed.failed += 1;
            }
        }
        removed.total = total;
        removed
    }

    /// A note line, in the format of the other lines.
    fn note(&mut self, now: jiff::Timestamp, text: &str) {
        let line = if self.json {
            let mut line = serde_json::json!({
                "timestamp": now.to_string(),
                "level": "WARN",
                "fields": {"message": text},
                "target": "agentdesktop",
            })
            .to_string();
            line.push('\n');
            line
        } else {
            format!("{now}  WARN agentdesktop: {text}\n")
        };
        if let Some(file) = &mut self.file
            && file.write_all(line.as_bytes()).is_ok()
        {
            self.written += line.len() as u64;
        }
    }

    /// The span of last-write times of `times`, as text.
    fn span(times: &[std::time::SystemTime]) -> String {
        let stamp = |time: &std::time::SystemTime| {
            jiff::Timestamp::try_from(*time).map_or_else(|_| "?".to_owned(), |t| t.to_string())
        };
        let from = times.iter().min().map(stamp).unwrap_or_default();
        let to = times.iter().max().map(stamp).unwrap_or_default();
        format!("their last lines were written from {from} to {to}")
    }

    /// Opens the file to write to: the same one after a failure, the newest
    /// of the day at the start when it is under the size, otherwise (and on
    /// `rotate`) the next number. Then makes room and writes the notes.
    fn open(&mut self, now: jiff::Timestamp, rotate: bool) -> io::Result<()> {
        std::fs::create_dir_all(&self.files.dir)?;
        let date = Self::day(now);
        let under = |len: u64| len < self.files.max_file_bytes;
        let day = self.of_day(&date);
        let again = if rotate {
            None
        } else {
            self.path
                .clone()
                .filter(|_| self.date == date)
                .filter(|path| std::fs::metadata(path).is_ok_and(|meta| under(meta.len())))
                .or_else(|| {
                    day.iter()
                        .max_by_key(|(number, _, _)| *number)
                        .filter(|(_, len, _)| under(*len))
                        .map(|(_, _, path)| path.clone())
                })
        };
        let path = again.unwrap_or_else(|| {
            let number = day
                .iter()
                .map(|(number, _, _)| number + 1)
                .max()
                .unwrap_or(0);
            self.files
                .dir
                .join(format!("{LOG_PREFIX}{date}.{number:03}{LOG_SUFFIX}"))
        });
        let cut = ends_mid_line(&path);
        let file = (self.opener)(&path)?;
        self.written = std::fs::metadata(&path).map_or(0, |meta| meta.len());
        self.file = Some(file);
        self.path = Some(path.clone());
        self.date = date;
        if cut && let Some(file) = &mut self.file {
            // A line the last failure cut short is finished first.
            let _ = file.write_all(b"\n");
            self.written += 1;
        }
        let removed = self.make_room(&path, now);
        let mib = 1024 * 1024;
        if !removed.by_age.is_empty() {
            let text = format!(
                "{} log files older than {} days were removed; {}",
                removed.by_age.len(),
                self.files.max_age.as_secs() / 86_400,
                Self::span(&removed.by_age)
            );
            self.note(now, &text);
        }
        if !removed.by_count.is_empty() {
            let text = format!(
                "{} older log files were removed to keep at most {MAX_LOG_FILES} files; {}",
                removed.by_count.len(),
                Self::span(&removed.by_count)
            );
            self.note(now, &text);
        }
        if !removed.by_size.is_empty() {
            let text = format!(
                "{} older log files were removed to keep the logs under {} MiB; {}",
                removed.by_size.len(),
                self.files.max_total_bytes / mib,
                Self::span(&removed.by_size)
            );
            self.note(now, &text);
        }
        if removed.failed > 0 && removed.total > self.files.max_total_bytes {
            let text = format!(
                "{} log files could not be removed; the logs take {} MiB, over the cap of {} MiB",
                removed.failed,
                removed.total / mib,
                self.files.max_total_bytes / mib
            );
            self.note(now, &text);
        }
        if self.lost > 0 {
            let text = format!(
                "{} log lines could not be written ({}); they are missing before this line",
                self.lost,
                self.lost_reason.take().unwrap_or_default()
            );
            self.lost = 0;
            self.note(now, &text);
        }
        Ok(())
    }

    fn lose(&mut self, error: &io::Error) {
        self.lost += 1;
        self.lost_reason = Some(error.to_string());
        self.file = None;
        self.retry_at = Some(std::time::Instant::now() + RETRY_AFTER_FAILURE);
    }
}

impl io::Write for SizedLogFiles {
    /// Never fails: a line that cannot be written is counted and dropped.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let now = (self.clock)();
        let rotate = self.file.is_some()
            && ((self.written > 0
                && self.written.saturating_add(buf.len() as u64) > self.files.max_file_bytes)
                || self.date != Self::day(now));
        if self.file.is_none() || rotate {
            if self
                .retry_at
                .is_some_and(|at| std::time::Instant::now() < at)
            {
                self.lost += 1;
                return Ok(buf.len());
            }
            self.retry_at = None;
            self.file = None;
            if let Err(error) = self.open(now, rotate) {
                self.lose(&error);
                return Ok(buf.len());
            }
        }
        if let Some(file) = &mut self.file {
            match file.write_all(buf) {
                Ok(()) => self.written += buf.len() as u64,
                Err(error) => self.lose(&error),
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(file) = &mut self.file {
            let _ = file.flush();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    use super::*;

    const MIB: u64 = 1024 * 1024;

    struct Rig {
        dir: tempfile::TempDir,
        now: Arc<Mutex<jiff::Timestamp>>,
        fail: Arc<std::sync::atomic::AtomicBool>,
        files: SizedLogFiles,
    }

    /// A file whose writes fail while `fail` is set: half the buffer goes
    /// out, then the error, as a full disk can do.
    struct Failing {
        file: Box<dyn Write + Send>,
        fail: Arc<std::sync::atomic::AtomicBool>,
    }

    impl Write for Failing {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
                let half = buf.len() / 2;
                if half > 0 {
                    self.file.write_all(&buf[..half])?;
                }
                return Err(io::Error::other("No space left on device"));
            }
            self.file.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.file.flush()
        }
    }

    fn rig(max_file: u64, max_total: u64) -> Rig {
        rig_with(max_file, max_total, false, |_| {})
    }

    /// A rig whose directory `prepare` fills before the writer starts.
    fn rig_with(max_file: u64, max_total: u64, json: bool, prepare: impl FnOnce(&Path)) -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("logs");
        std::fs::create_dir_all(&logs).unwrap();
        prepare(&logs);
        let now = Arc::new(Mutex::new("2026-11-28T10:00:00Z".parse().unwrap()));
        let clock = {
            let now = now.clone();
            Box::new(move || *now.lock().unwrap())
        };
        let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let opener = {
            let fail = fail.clone();
            Box::new(move |path: &Path| -> io::Result<Box<dyn Write + Send>> {
                Ok(Box::new(Failing {
                    file: open_log_file(path)?,
                    fail: fail.clone(),
                }))
            })
        };
        let files = SizedLogFiles::with_parts(
            LogFiles {
                dir: logs,
                max_file_bytes: max_file,
                max_total_bytes: max_total,
                max_age: Duration::from_secs(14 * 86_400),
            },
            json,
            clock,
            opener,
        )
        .unwrap();
        Rig {
            dir,
            now,
            fail,
            files,
        }
    }

    /// A log file of `len` bytes whose last line was written `days` before
    /// the rig's clock.
    fn old_file(logs: &Path, name: &str, len: usize, days: u64) {
        let path = logs.join(name);
        std::fs::write(&path, vec![b'x'; len]).unwrap();
        let rig_now: jiff::Timestamp = "2026-11-28T10:00:00Z".parse().unwrap();
        let when = std::time::UNIX_EPOCH
            + Duration::from_secs(u64::try_from(rig_now.as_second()).unwrap())
            - Duration::from_secs(days * 86_400);
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(when)
            .unwrap();
    }

    impl Rig {
        fn names(&self) -> Vec<String> {
            let mut names: Vec<String> = std::fs::read_dir(self.dir.path().join("logs"))
                .unwrap()
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        }

        fn read(&self, name: &str) -> String {
            std::fs::read_to_string(self.dir.path().join("logs").join(name)).unwrap()
        }

        fn line(&mut self, size: usize) {
            let mut line = "x".repeat(size - 1);
            line.push('\n');
            self.files.write_all(line.as_bytes()).unwrap();
        }
    }

    #[test]
    fn the_directory_is_created_and_the_first_line_starts_the_first_file() {
        let mut r = rig(MIB, 10 * MIB);
        r.files.write_all(b"hello from the daemon\n").unwrap();
        assert_eq!(r.names(), ["daemon.2026-11-28.000.log"]);
        assert_eq!(
            r.read("daemon.2026-11-28.000.log"),
            "hello from the daemon\n"
        );
    }

    #[test]
    fn a_new_file_starts_at_the_size_and_no_line_is_split() {
        let mut r = rig(1000, 100_000);
        for _ in 0..25 {
            r.line(100);
        }
        // Ten lines of 100 bytes fill a file of 1000.
        assert_eq!(
            r.names(),
            [
                "daemon.2026-11-28.000.log",
                "daemon.2026-11-28.001.log",
                "daemon.2026-11-28.002.log"
            ]
        );
        assert_eq!(r.read("daemon.2026-11-28.000.log").len(), 1000);
        assert_eq!(r.read("daemon.2026-11-28.002.log").len(), 500);
    }

    #[test]
    fn a_new_day_starts_a_new_file() {
        let mut r = rig(MIB, 10 * MIB);
        r.line(10);
        *r.now.lock().unwrap() = "2026-11-29T00:00:01Z".parse().unwrap();
        r.line(10);
        assert_eq!(
            r.names(),
            ["daemon.2026-11-28.000.log", "daemon.2026-11-29.000.log"]
        );
    }

    #[test]
    fn the_oldest_files_go_to_stay_under_the_total_and_the_new_file_says_so() {
        let mut r = rig(1000, 3000);
        for n in 0..60 {
            r.line(100);
            if n % 10 == 9 {
                // Distinct modification times for the files.
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        }
        let names = r.names();
        // Two full files and the current one fit 3000 with its room.
        assert_eq!(names.len(), 3, "{names:?}");
        // The first files went.
        assert!(
            !names.contains(&"daemon.2026-11-28.000.log".to_owned()),
            "{names:?}"
        );
        assert!(
            names.last().unwrap() > &"daemon.2026-11-28.004.log".to_owned(),
            "{names:?}"
        );
        let total: usize = names.iter().map(|name| r.read(name).len()).sum();
        assert!(total <= 3000 + 200, "{total}");
        // Each file that started after a removal begins with the note.
        let current = r.read(names.last().unwrap());
        let first = current.lines().next().unwrap();
        assert!(
            first.contains("older log files were removed to keep the logs under"),
            "{first}"
        );
        assert!(
            first.contains(" from ") && first.contains(" to "),
            "{first}"
        );
        assert!(first.starts_with("2026-11-28T10:00:00Z  WARN"), "{first}");
    }

    #[test]
    fn files_of_the_old_daily_naming_count_and_go_first() {
        let r = rig(1000, 2000);
        let logs = r.dir.path().join("logs");
        std::fs::write(logs.join("daemon.2026-11-20.log"), vec![b'x'; 1500]).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let mut r = r;
        r.line(100);
        assert_eq!(r.names(), ["daemon.2026-11-28.000.log"]);
        assert!(
            r.read("daemon.2026-11-28.000.log")
                .contains("1 older log files were removed")
        );
    }

    #[test]
    fn a_failed_write_is_counted_and_never_an_error_and_the_next_file_says_so() {
        let mut r = rig(MIB, 10 * MIB);
        r.line(10);
        // The directory goes away under the daemon: the next file cannot be
        // made.
        std::fs::remove_dir_all(r.dir.path().join("logs")).unwrap();
        std::fs::write(r.dir.path().join("logs"), b"not a directory").unwrap();
        *r.now.lock().unwrap() = "2026-11-29T00:00:01Z".parse().unwrap();
        for _ in 0..5 {
            r.line(10);
        }
        std::fs::remove_file(r.dir.path().join("logs")).unwrap();
        std::thread::sleep(RETRY_AFTER_FAILURE + std::time::Duration::from_millis(50));
        r.line(10);
        let names = r.names();
        assert_eq!(names, ["daemon.2026-11-29.000.log"]);
        let text = r.read(&names[0]);
        let first = text.lines().next().unwrap();
        assert!(
            first.contains("5 log lines could not be written"),
            "{first}"
        );
    }

    #[test]
    fn a_full_disk_keeps_to_the_same_file_and_finishes_the_line_it_cut() {
        let mut r = rig(MIB, 10 * MIB);
        r.line(20);
        r.fail.store(true, std::sync::atomic::Ordering::SeqCst);
        // Each retry a second apart, as on a disk that stays full.
        for _ in 0..3 {
            r.line(20);
            std::thread::sleep(RETRY_AFTER_FAILURE + std::time::Duration::from_millis(20));
        }
        r.fail.store(false, std::sync::atomic::Ordering::SeqCst);
        r.line(20);
        assert_eq!(r.names(), ["daemon.2026-11-28.000.log"], "a file per retry");
        let text = r.read("daemon.2026-11-28.000.log");
        // Every line is whole: the cut one was finished before the note.
        for line in text.lines() {
            assert!(
                line.len() == 19
                    || line.contains("WARN agentdesktop:")
                    || line.chars().all(|c| c == 'x'),
                "{line:?}"
            );
        }
        assert!(
            text.contains("log lines could not be written (No space left on device)"),
            "{text}"
        );
        assert!(text.ends_with(&format!("{}\n", "x".repeat(19))), "{text:?}");
    }

    #[test]
    fn a_start_goes_on_with_the_newest_file_of_the_day_under_the_size() {
        let mut r = rig_with(1000, 100_000, false, |logs| {
            std::fs::write(logs.join("daemon.2026-11-28.000.log"), b"first\n").unwrap();
            std::fs::write(logs.join("daemon.2026-11-28.003.log"), b"earlier\n").unwrap();
        });
        r.line(10);
        assert_eq!(
            r.names(),
            ["daemon.2026-11-28.000.log", "daemon.2026-11-28.003.log"]
        );
        assert_eq!(
            r.read("daemon.2026-11-28.003.log"),
            format!("earlier\n{}\n", "x".repeat(9))
        );
        // A full newest file is not continued.
        let mut r = rig_with(100, 100_000, false, |logs| {
            std::fs::write(logs.join("daemon.2026-11-28.000.log"), vec![b'x'; 100]).unwrap();
        });
        r.line(10);
        assert_eq!(
            r.names(),
            ["daemon.2026-11-28.000.log", "daemon.2026-11-28.001.log"]
        );
    }

    #[test]
    fn files_older_than_the_age_and_empty_files_are_removed_with_a_note() {
        let mut r = rig_with(MIB, 10 * MIB, false, |logs| {
            old_file(logs, "daemon.2026-11-01.000.log", 100, 27);
            old_file(logs, "daemon.2026-11-20.000.log", 100, 8);
            old_file(logs, "daemon.2026-11-21.000.log", 0, 7);
        });
        r.line(10);
        assert_eq!(
            r.names(),
            ["daemon.2026-11-20.000.log", "daemon.2026-11-28.000.log"]
        );
        let text = r.read("daemon.2026-11-28.000.log");
        let first = text.lines().next().unwrap();
        assert!(
            first.contains("1 log files older than 14 days were removed"),
            "{first}"
        );
    }

    #[test]
    fn no_more_than_the_number_of_files_are_kept() {
        let mut r = rig_with(MIB, 100 * 1024 * MIB, false, |logs| {
            for n in 0..MAX_LOG_FILES + 5 {
                old_file(logs, &format!("daemon.2026-11-27.{n:04}.log"), 1, 1);
            }
        });
        r.line(10);
        assert_eq!(r.names().len(), MAX_LOG_FILES);
        let text = r.read("daemon.2026-11-28.000.log");
        assert!(
            text.lines()
                .next()
                .unwrap()
                .contains("6 older log files were removed to keep at most 1000 files"),
            "{text}"
        );
    }

    #[test]
    fn notes_are_json_lines_when_the_log_is_json() {
        let mut r = rig_with(1000, 2000, true, |logs| {
            old_file(logs, "daemon.2026-11-27.000.log", 1500, 1);
        });
        r.line(10);
        let text = r.read("daemon.2026-11-28.000.log");
        let note: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        assert_eq!(note["level"], "WARN");
        assert!(
            note["fields"]["message"]
                .as_str()
                .unwrap()
                .contains("removed to keep the logs under")
        );
    }

    #[cfg(unix)]
    #[test]
    fn log_files_are_the_owners_alone() {
        use std::os::unix::fs::PermissionsExt;
        let mut r = rig(MIB, 10 * MIB);
        r.line(10);
        let mode = std::fs::metadata(r.dir.path().join("logs/daemon.2026-11-28.000.log"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
