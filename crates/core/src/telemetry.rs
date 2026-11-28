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
            SizedLogFiles::new(files.clone())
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

/// The clock of the files: the day of a file, and the times its notes name.
type Clock = Box<dyn Fn() -> jiff::Timestamp + Send>;

/// Log files rotated by day (UTC) and by size, kept under a total size.
///
/// - Names are `daemon.<YYYY-MM-DD>.<NNN>.log`; a new file starts on a new
///   day and when the current one would pass `max_file_bytes`.
/// - When a new file starts, the oldest files (by modification time, older
///   names included) are removed until the others and the new one's room fit
///   `max_total_bytes`. The new file then begins with a line that says how
///   many files went and which time they covered, so the gap is visible.
/// - A write that fails (a full disk, a removed directory) never fails the
///   program: the line is dropped and counted, writes are dropped for a
///   second, then a new file is tried; it begins with the count of lines
///   lost and why.
/// - Files are opened with Rust's default sharing on Windows (read, write
///   and delete shared), so they can be read while the daemon runs. Files
///   are never renamed. A file that cannot be removed because another
///   process holds it without delete sharing is skipped; the next older one
///   that can go goes instead, and it is tried again at the next new file.
pub struct SizedLogFiles {
    files: LogFiles,
    clock: Clock,
    file: Option<std::fs::File>,
    path: Option<PathBuf>,
    date: String,
    written: u64,
    lost: u64,
    lost_reason: Option<String>,
    retry_at: Option<std::time::Instant>,
}

impl SizedLogFiles {
    /// Files under `files.dir`, created when missing; the first file is
    /// opened with the first line.
    pub fn new(files: LogFiles) -> io::Result<Self> {
        Self::with_clock(files, Box::new(jiff::Timestamp::now))
    }

    fn with_clock(files: LogFiles, clock: Clock) -> io::Result<Self> {
        std::fs::create_dir_all(&files.dir)?;
        Ok(Self {
            files,
            clock,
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

    /// The next free number of `date`'s files.
    fn next_number(&self, date: &str) -> u32 {
        let stem = format!("{LOG_PREFIX}{date}.");
        self.others(None)
            .iter()
            .filter_map(|(_, _, path)| {
                let name = path.file_name()?.to_string_lossy().into_owned();
                name.strip_prefix(&stem)?
                    .strip_suffix(LOG_SUFFIX)?
                    .parse::<u32>()
                    .ok()
            })
            .max()
            .map_or(0, |last| last + 1)
    }

    /// Removes the oldest files until the others and a full new file fit
    /// the total. Returns how many went and the times they covered.
    fn keep_under_total(
        &self,
        current: &Path,
    ) -> Option<(usize, std::time::SystemTime, std::time::SystemTime)> {
        let others = self.others(Some(current));
        let mut total: u64 =
            others.iter().map(|(_, len, _)| len).sum::<u64>() + self.files.max_file_bytes;
        let mut removed = 0;
        let mut span: Option<(std::time::SystemTime, std::time::SystemTime)> = None;
        for (modified, len, path) in others {
            if total <= self.files.max_total_bytes {
                break;
            }
            if std::fs::remove_file(&path).is_ok() {
                total = total.saturating_sub(len);
                removed += 1;
                span = Some(match span {
                    None => (modified, modified),
                    Some((from, to)) => (from.min(modified), to.max(modified)),
                });
            }
        }
        span.map(|(from, to)| (removed, from, to))
    }

    /// A note at the start of a file, in the shape of the other lines.
    fn note(&mut self, now: jiff::Timestamp, text: &str) {
        if let Some(file) = &mut self.file {
            let line = format!("{now}  WARN agentdesktop: {text}\n");
            if file.write_all(line.as_bytes()).is_ok() {
                self.written += line.len() as u64;
            }
        }
    }

    /// Starts the next file, with its notes.
    fn open_next(&mut self, now: jiff::Timestamp) -> io::Result<()> {
        std::fs::create_dir_all(&self.files.dir)?;
        let date = Self::day(now);
        let number = self.next_number(&date);
        let path = self
            .files
            .dir
            .join(format!("{LOG_PREFIX}{date}.{number:03}{LOG_SUFFIX}"));
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)?;
        self.written = file.metadata().map_or(0, |metadata| metadata.len());
        self.file = Some(file);
        self.path = Some(path.clone());
        self.date = date;
        if let Some((count, from, to)) = self.keep_under_total(&path) {
            let stamp = |time: std::time::SystemTime| {
                jiff::Timestamp::try_from(time).map_or_else(|_| "?".to_owned(), |t| t.to_string())
            };
            let text = format!(
                "{count} older log files were removed to keep the logs under {} MiB; their last lines were written from {} to {}",
                self.files.max_total_bytes / (1024 * 1024),
                stamp(from),
                stamp(to),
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
        let full = self.written > 0
            && self.written.saturating_add(buf.len() as u64) > self.files.max_file_bytes;
        if self.file.is_none() || full || self.date != Self::day(now) {
            if self
                .retry_at
                .is_some_and(|at| std::time::Instant::now() < at)
            {
                self.lost += 1;
                return Ok(buf.len());
            }
            self.retry_at = None;
            self.file = None;
            if let Err(error) = self.open_next(now) {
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
        files: SizedLogFiles,
    }

    fn rig(max_file: u64, max_total: u64) -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let now = Arc::new(Mutex::new("2026-11-28T10:00:00Z".parse().unwrap()));
        let clock = {
            let now = now.clone();
            Box::new(move || *now.lock().unwrap())
        };
        let files = SizedLogFiles::with_clock(
            LogFiles {
                dir: dir.path().join("logs"),
                max_file_bytes: max_file,
                max_total_bytes: max_total,
            },
            clock,
        )
        .unwrap();
        Rig { dir, now, files }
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
}
