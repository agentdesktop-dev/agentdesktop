//! Same-terminal console hosting.
//!
//! Windows:
//!
//! `run --wait` started from a console asks the daemon to run the boxed
//! program on that console. The daemon validates the requesting pid (same
//! user, same session) and starts this crate's hidden `console-attach`
//! subcommand, which attaches to the client's console and spawns the
//! executor with the console's handles inherited. The boxed program then
//! runs in the caller's terminal and `cmd /c` (no `start`) returns the
//! program's own exit code.
//!
//! Linux: the daemon finds the requesting process's terminal, checks that it
//! belongs to the daemon's user, and starts the executor with that terminal
//! as its standard input, output and error. The executor gives the box no
//! controlling terminal, so the terminal's signals stay with the client; a
//! launch therefore ends when its client does (Ctrl+C outside raw mode, or a
//! closed terminal).

/// The `console-attach` helper's exit code when its own setup fails (attach
/// refused, job or spawn failure) before the executor runs. The daemon does
/// not key on this value — a program may legitimately exit with it — it
/// distinguishes a real setup failure from the program's exit by the
/// `ATTACH_STARTED_MARKER`, written only once the executor has been spawned.
pub(crate) const ATTACH_FAILED_EXIT: i32 = 125;

/// Marker file the helper writes into the launch directory once the executor
/// is spawned and in the job. Its presence means a subsequent exit is the
/// program's own result, not an attach-setup failure.
pub(crate) const ATTACH_STARTED_MARKER: &str = "attach-started";

#[cfg(windows)]
pub(crate) use imp::*;

#[cfg(all(not(windows), not(target_os = "linux")))]
pub(crate) fn client_console_available() -> bool {
    false
}

#[cfg(target_os = "linux")]
pub(crate) use linux::*;

#[cfg(target_os = "linux")]
mod linux {
    use std::{
        fs::File,
        os::{
            fd::AsRawFd,
            unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
        },
        path::{Path, PathBuf},
    };

    use anyhow::{Context, bail};

    /// Whether `run --wait` offers this process's standard streams to the
    /// daemon. Always, on Linux: there is no window to fall back to, so a
    /// caller without a terminal (a script, a pipe, a redirect) gets the
    /// program's output on its own streams too. The daemon decides.
    pub(crate) fn client_console_available() -> bool {
        true
    }

    /// The standard streams of a client process, opened for a boxed program.
    #[derive(Debug)]
    pub(crate) struct ClientStreams {
        pub stdin: File,
        pub stdout: File,
        pub stderr: File,
    }

    /// Opens the standard input, output and error of process `client_pid`,
    /// which must belong to this daemon's user. Each stream is a
    /// pseudo-terminal of that user, a pipe, a regular file or `/dev/null`;
    /// anything else (a socket, another device) is refused.
    pub(crate) fn client_streams(client_pid: u32) -> anyhow::Result<ClientStreams> {
        // The daemon never hands a box its own streams.
        if client_pid == std::process::id() {
            bail!("process {client_pid} is the daemon itself");
        }
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        let process = PathBuf::from(format!("/proc/{client_pid}"));
        let owner = std::fs::metadata(&process)
            .with_context(|| format!("process {client_pid} is gone"))?
            .uid();
        if owner != uid {
            bail!("process {client_pid} belongs to another user");
        }
        Ok(ClientStreams {
            stdin: open_stream(&process, 0, uid).context("the client's standard input")?,
            stdout: open_stream(&process, 1, uid).context("the client's standard output")?,
            stderr: open_stream(&process, 2, uid).context("the client's standard error")?,
        })
    }

    /// Opens descriptor `fd` of the process at `process` (`/proc/<pid>`):
    /// descriptor 0 for reading, the others for writing. Never becomes this
    /// process's controlling terminal and never blocks on a pipe whose other
    /// end is gone.
    pub(crate) fn open_stream(process: &Path, fd: u32, uid: u32) -> anyhow::Result<File> {
        let link = process.join(format!("fd/{fd}"));
        let metadata =
            std::fs::metadata(&link).with_context(|| format!("inspect {}", link.display()))?;
        let kind = metadata.file_type();
        let mut options = std::fs::OpenOptions::new();
        let flags = libc::O_NOCTTY | libc::O_NONBLOCK;
        let file = if kind.is_char_device() {
            let device =
                std::fs::canonicalize(&link).with_context(|| format!("read {}", link.display()))?;
            if device == Path::new("/dev/null") {
                options.read(true).write(true);
            } else if device.starts_with("/dev/pts") {
                if metadata.uid() != uid {
                    bail!("{} is not a terminal of this user", device.display());
                }
                options.read(true).write(true);
            } else {
                bail!(
                    "{} is neither a pseudo-terminal nor /dev/null",
                    device.display()
                );
            }
            options
                .custom_flags(flags)
                .open(&device)
                .with_context(|| format!("open {}", device.display()))?
        } else if kind.is_fifo() || kind.is_file() {
            if fd == 0 {
                options.read(true);
            } else if kind.is_file() {
                // A second open starts at offset 0; append so nothing the
                // client already wrote is overwritten.
                options.append(true);
            } else {
                options.write(true);
            }
            options
                .custom_flags(flags)
                .open(&link)
                .with_context(|| format!("open {}", link.display()))?
        } else {
            bail!("it is not a terminal, a pipe or a file");
        };
        // The program expects blocking streams.
        // SAFETY: fcntl on a descriptor this function owns.
        unsafe {
            let current = libc::fcntl(file.as_raw_fd(), libc::F_GETFL);
            if current < 0
                || libc::fcntl(file.as_raw_fd(), libc::F_SETFL, current & !libc::O_NONBLOCK) < 0
            {
                return Err(std::io::Error::last_os_error()).context("make the stream blocking");
            }
        }
        Ok(file)
    }

    /// The size of the terminal behind `tty` (rows, columns), or `None` when
    /// the descriptor is no terminal.
    pub(crate) fn terminal_size(tty: &File) -> Option<(u16, u16)> {
        // SAFETY: winsize is plain data; the ioctl fills it or fails.
        let mut size = unsafe { std::mem::zeroed::<libc::winsize>() };
        (unsafe { libc::ioctl(tty.as_raw_fd(), libc::TIOCGWINSZ, &mut size) } == 0)
            .then_some((size.ws_row, size.ws_col))
    }

    /// `root` and every process below it, from `(pid, parent)` pairs.
    pub(crate) fn process_tree(root: u32, processes: &[(u32, u32)]) -> Vec<u32> {
        let mut tree = vec![root];
        let mut next = 0;
        while next < tree.len() {
            let parent = tree[next];
            next += 1;
            for &(pid, ppid) in processes {
                if ppid == parent && !tree.contains(&pid) {
                    tree.push(pid);
                }
            }
        }
        tree
    }

    /// Sends `signal` to `root` and every process below it.
    pub(crate) fn signal_tree(root: u32, signal: libc::c_int) {
        for pid in process_tree(root, &host_processes()) {
            // SAFETY: kill on a pid read from /proc; a pid that is gone is an error we ignore.
            unsafe { libc::kill(pid as libc::pid_t, signal) };
        }
    }

    /// Every process of this host as `(pid, parent)`.
    fn host_processes() -> Vec<(u32, u32)> {
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return Vec::new();
        };
        entries
            .flatten()
            .filter_map(|entry| entry.file_name().to_str()?.parse::<u32>().ok())
            .filter_map(|pid| {
                let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
                // The command name (field 2) may contain spaces and parentheses.
                let rest = &stat[stat.rfind(')')? + 1..];
                Some((pid, rest.split_whitespace().nth(1)?.parse().ok()?))
            })
            .collect()
    }

    /// How often the daemon looks at the size of a launch's terminal.
    const RESIZE_POLL: std::time::Duration = std::time::Duration::from_millis(250);

    /// Passes terminal resizes on to a boxed program. The program runs on the
    /// client's terminal but in a session of its own, without a controlling
    /// terminal, so the kernel's SIGWINCH never reaches it. This thread
    /// watches the terminal's size and, when it changes, signals SIGWINCH to
    /// the executor `root` and everything below it; a program that cares
    /// reads the new size from its standard output, the others ignore the
    /// signal. It ends when the executor is gone.
    pub(crate) fn watch_resize(tty: File, root: u32) {
        let Some(mut size) = terminal_size(&tty) else {
            return;
        };
        let Some(started) = process_start_ticks(root) else {
            return;
        };
        let watcher = std::thread::Builder::new().name("launch-resize".into());
        let _ = watcher.spawn(move || {
            while process_start_ticks(root) == Some(started) {
                std::thread::sleep(RESIZE_POLL);
                let Some(current) = terminal_size(&tty) else {
                    return;
                };
                if current != size {
                    size = current;
                    for pid in process_tree(root, &host_processes()) {
                        // SAFETY: kill with a signal whose default is ignore.
                        unsafe { libc::kill(pid as libc::pid_t, libc::SIGWINCH) };
                    }
                }
            }
        });
    }

    /// The start time of process `pid` in clock ticks since boot (field 22
    /// of `/proc/<pid>/stat`): with the pid, the identity of a process.
    pub(crate) fn process_start_ticks(pid: u32) -> Option<u64> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // The command name (field 2) may contain spaces and parentheses.
        let rest = &stat[stat.rfind(')')? + 1..];
        rest.split_whitespace().nth(19)?.parse().ok()
    }

    /// The terminal settings of standard input, to put back once a program
    /// that ran on this terminal has exited.
    pub(crate) struct TerminalState(libc::termios);

    pub(crate) fn save_terminal() -> Option<TerminalState> {
        // SAFETY: termios is plain data; tcgetattr fills it or fails.
        let mut state = unsafe { std::mem::zeroed::<libc::termios>() };
        (unsafe { libc::tcgetattr(0, &mut state) } == 0).then_some(TerminalState(state))
    }

    pub(crate) fn restore_terminal(state: Option<TerminalState>) {
        if let Some(TerminalState(state)) = state {
            // A client in a background process group (`timeout`, a job
            // started with `&`) is stopped by SIGTTOU when it changes the
            // terminal; ignore the signal for this one call.
            // SAFETY: a termios read from this descriptor by save_terminal;
            // the previous SIGTTOU disposition is put back.
            unsafe {
                let previous = libc::signal(libc::SIGTTOU, libc::SIG_IGN);
                libc::tcsetattr(0, libc::TCSADRAIN, &state);
                libc::signal(libc::SIGTTOU, previous);
            }
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_tests {
    use std::{
        io::{Read, Write},
        os::fd::{AsRawFd, FromRawFd},
        path::Path,
    };

    use super::linux::{client_streams, open_stream, process_tree, terminal_size};

    fn uid() -> u32 {
        // SAFETY: geteuid has no preconditions.
        unsafe { libc::geteuid() }
    }

    fn pipe() -> (std::fs::File, std::fs::File) {
        let mut fds = [0; 2];
        // SAFETY: pipe fills the two descriptors, which the files then own.
        unsafe {
            assert_eq!(libc::pipe(fds.as_mut_ptr()), 0);
            (
                std::fs::File::from_raw_fd(fds[0]),
                std::fs::File::from_raw_fd(fds[1]),
            )
        }
    }

    /// `open_stream` with a descriptor of this process standing in for a
    /// client's standard stream: `as_fd` is the role (0 reads, 1 writes).
    fn open(file: &std::fs::File, as_fd: u32) -> anyhow::Result<std::fs::File> {
        let directory = tempfile::tempdir().unwrap();
        std::fs::create_dir(directory.path().join("fd")).unwrap();
        std::os::unix::fs::symlink(
            format!("/proc/self/fd/{}", file.as_raw_fd()),
            directory.path().join(format!("fd/{as_fd}")),
        )
        .unwrap();
        open_stream(directory.path(), as_fd, uid())
    }

    #[test]
    fn a_pipe_is_opened_for_the_box_in_the_right_direction() {
        let (mut read_end, write_end) = pipe();
        let mut output = open(&write_end, 1).unwrap();
        output.write_all(b"from the box").unwrap();
        drop(output);
        drop(write_end);
        let mut text = String::new();
        read_end.read_to_string(&mut text).unwrap();
        assert_eq!(text, "from the box");

        let (read_end, mut write_end) = pipe();
        let mut input = open(&read_end, 0).unwrap();
        write_end.write_all(b"to the box").unwrap();
        drop(write_end);
        let mut text = String::new();
        input.read_to_string(&mut text).unwrap();
        assert_eq!(text, "to the box");
    }

    #[test]
    fn output_to_a_file_is_appended() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("out.txt");
        let mut file = std::fs::File::create(&path).unwrap();
        file.write_all(b"client line\n").unwrap();
        let mut output = open(&file, 1).unwrap();
        output.write_all(b"box line\n").unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "client line\nbox line\n"
        );
    }

    #[test]
    fn dev_null_is_accepted_and_a_socket_or_another_device_is_refused() {
        let null = std::fs::File::open("/dev/null").unwrap();
        assert!(open(&null, 0).is_ok());
        let (socket, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        // SAFETY: a duplicate descriptor the file owns.
        let socket = unsafe { std::fs::File::from_raw_fd(libc::dup(socket.as_raw_fd())) };
        assert!(open(&socket, 1).is_err());
        let zero = std::fs::File::open("/dev/zero").unwrap();
        assert!(open(&zero, 0).is_err());
        assert!(open_stream(Path::new("/proc/self"), 9999, uid()).is_err());
    }

    #[test]
    fn the_process_tree_is_the_root_and_everything_below_it() {
        let processes = [(10, 1), (11, 10), (12, 11), (13, 10), (20, 1), (21, 20)];
        let mut tree = process_tree(10, &processes);
        tree.sort_unstable();
        assert_eq!(tree, [10, 11, 12, 13]);
        assert_eq!(process_tree(99, &processes), [99]);
    }

    #[test]
    fn a_pipe_has_no_terminal_size() {
        let (read_end, _write_end) = pipe();
        assert_eq!(terminal_size(&read_end), None);
    }

    #[test]
    fn a_process_that_is_gone_has_no_streams() {
        assert!(client_streams(u32::MAX - 1).is_err());
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) struct TerminalState;

#[cfg(not(target_os = "linux"))]
pub(crate) fn save_terminal() -> Option<TerminalState> {
    None
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn restore_terminal(_state: Option<TerminalState>) {}

#[cfg(not(windows))]
pub(crate) fn ignore_ctrl_c() {}

#[cfg(not(windows))]
pub(crate) fn run_attach(
    _client_pid: u32,
    _executor: &std::path::Path,
    _request: &std::path::Path,
    _log: &std::path::Path,
) -> anyhow::Result<i32> {
    anyhow::bail!("same-terminal hosting is only supported on Windows")
}

#[cfg(windows)]
mod imp {
    use std::{
        ffi::c_void,
        io::{self, Write},
        path::Path,
        process::{Child, Command, Stdio},
    };

    use anyhow::{Context, bail};
    use windows_sys::Win32::{
        Foundation::{CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE},
        Security::{
            GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, SECURITY_ATTRIBUTES,
            TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TokenIntegrityLevel,
        },
        Storage::FileSystem::{
            CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        },
        System::{
            Console::{
                AttachConsole, CTRL_C_EVENT, FreeConsole, GetConsoleMode, GetStdHandle,
                STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetConsoleCtrlHandler,
            },
            JobObjects::{
                AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
                JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
                SetInformationJobObject,
            },
            RemoteDesktop::ProcessIdToSessionId,
            Threading::{
                CREATE_SUSPENDED, CreateProcessW, DETACHED_PROCESS, GetExitCodeProcess, INFINITE,
                OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION, ResumeThread,
                STARTF_USESTDHANDLES, STARTUPINFOW, TerminateProcess, WaitForSingleObject,
            },
        },
    };

    use super::super::host::peer_identity;

    /// `TRUE` for Ctrl+C, `FALSE` for everything else (close, logoff, break).
    unsafe extern "system" fn ignore_ctrl_c_handler(event: u32) -> windows_sys::core::BOOL {
        if event == CTRL_C_EVENT { 1 } else { 0 }
    }

    /// Whether the calling process owns a console on stdin and stdout
    /// (Windows Terminal / ConPTY included): only then does `run --wait`
    /// ask for same-terminal hosting.
    pub(crate) fn client_console_available() -> bool {
        // SAFETY: plain console queries on the process's own handles.
        unsafe {
            let mut mode = 0u32;
            let input = GetStdHandle(STD_INPUT_HANDLE);
            let output = GetStdHandle(STD_OUTPUT_HANDLE);
            !input.is_null()
                && input != INVALID_HANDLE_VALUE
                && GetConsoleMode(input, &mut mode) != 0
                && !output.is_null()
                && output != INVALID_HANDLE_VALUE
                && GetConsoleMode(output, &mut mode) != 0
        }
    }

    /// Ignore Ctrl+C in this process so the attached box receives it and the
    /// waiter (client or helper) stays alive.
    pub(crate) fn ignore_ctrl_c() {
        // SAFETY: the handler is 'static and returns per the documented contract.
        unsafe {
            SetConsoleCtrlHandler(Some(ignore_ctrl_c_handler), 1);
        }
    }

    fn session_of(pid: u32) -> Option<u32> {
        let mut session = 0u32;
        // SAFETY: valid out-parameter.
        let ok = unsafe { ProcessIdToSessionId(pid, &mut session) };
        (ok != 0 && session != 0).then_some(session)
    }

    /// The integrity-level RID of process `pid`'s token (e.g. 0x2000 medium,
    /// 0x3000 high). `AttachConsole` from the medium-integrity daemon is
    /// refused against a higher-integrity client (an elevated terminal), so
    /// the daemon compares levels and downgrades such a client to windowed
    /// rather than failing the launch after the helper's attach is denied
    /// (lab AC-1: the first run's terminals were elevated).
    fn integrity_level(pid: u32) -> anyhow::Result<u32> {
        // SAFETY: plain system calls; every handle is checked and closed.
        unsafe {
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if process.is_null() {
                return Err(io::Error::last_os_error())
                    .with_context(|| format!("open process {pid}"));
            }
            let mut token: HANDLE = std::ptr::null_mut();
            let opened = OpenProcessToken(process, TOKEN_QUERY, &mut token);
            CloseHandle(process);
            if opened == 0 {
                return Err(io::Error::last_os_error())
                    .with_context(|| format!("open process {pid}'s token"));
            }
            let mut size = 0u32;
            GetTokenInformation(
                token,
                TokenIntegrityLevel,
                std::ptr::null_mut(),
                0,
                &mut size,
            );
            if size == 0 {
                CloseHandle(token);
                bail!("integrity-level size query failed for process {pid}");
            }
            let mut buffer = vec![0u8; size as usize];
            let ok = GetTokenInformation(
                token,
                TokenIntegrityLevel,
                buffer.as_mut_ptr().cast::<c_void>(),
                size,
                &mut size,
            );
            CloseHandle(token);
            if ok == 0 {
                return Err(io::Error::last_os_error())
                    .with_context(|| format!("read process {pid}'s integrity level"));
            }
            let label = &*buffer.as_ptr().cast::<TOKEN_MANDATORY_LABEL>();
            let sid = label.Label.Sid;
            let count = *GetSidSubAuthorityCount(sid);
            if count == 0 {
                bail!("integrity SID of process {pid} has no sub-authority");
            }
            Ok(*GetSidSubAuthority(sid, (count - 1) as u32))
        }
    }

    /// Whether `client_pid` may host the box's console: alive, in the daemon's
    /// session, of the daemon's own user, and no higher integrity than the
    /// daemon (an elevated terminal is refused). Any failure is downgraded to
    /// a windowed launch by the caller.
    pub(crate) fn validate_client(client_pid: u32) -> anyhow::Result<()> {
        if client_pid == std::process::id() {
            bail!("the daemon cannot attach to its own console");
        }
        let ours =
            session_of(std::process::id()).context("the daemon's session could not be read")?;
        let theirs = session_of(client_pid)
            .with_context(|| format!("process {client_pid} is not running in a session"))?;
        if ours != theirs {
            bail!("process {client_pid} runs in another session");
        }
        let daemon = peer_identity(std::process::id()).context("read the daemon's identity")?;
        let client = peer_identity(client_pid)
            .with_context(|| format!("read process {client_pid}'s identity"))?;
        if daemon.user_sid.is_none() || daemon.user_sid != client.user_sid {
            bail!("process {client_pid} runs as another user");
        }
        let our_integrity =
            integrity_level(std::process::id()).context("read the daemon's integrity level")?;
        let client_integrity = integrity_level(client_pid)?;
        if client_integrity > our_integrity {
            bail!(
                "process {client_pid} runs at a higher integrity level \
                 (0x{client_integrity:x} > 0x{our_integrity:x}); AttachConsole would be refused"
            );
        }
        Ok(())
    }

    fn wide(value: &Path) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        value.as_os_str().encode_wide().chain(Some(0)).collect()
    }

    fn append_log(log: &Path, line: &str) {
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log)
        {
            let _ = writeln!(file, "console-attach: {line}");
        }
    }

    /// The hidden `console-attach` subcommand: attach to `client_pid`'s
    /// console, run the executor there, and return the executor's exit code
    /// (which `cmd /c` makes the boxed program's own code).
    pub(crate) fn run_attach(
        client_pid: u32,
        executor: &Path,
        request: &Path,
        log: &Path,
    ) -> anyhow::Result<i32> {
        ignore_ctrl_c();
        // AttachConsole refuses (ERROR_ACCESS_DENIED) while the caller holds
        // any console, including the windowless one CREATE_NO_WINDOW allocates
        // (lab AC-2, first run). The helper is spawned console-free
        // (DETACHED_PROCESS), and this guards any other way of starting it.
        // SAFETY: plain system call; failure (no console held) is fine.
        unsafe { FreeConsole() };
        // SAFETY: plain system call.
        if unsafe { AttachConsole(client_pid) } == 0 {
            let error = io::Error::last_os_error();
            append_log(
                log,
                &format!("attach to process {client_pid} failed: {error}"),
            );
            return Err(error).with_context(|| format!("attach to process {client_pid}'s console"));
        }
        // FreeConsole and AttachConsole reset the process's console-control
        // handler table, so re-install the ignore-Ctrl+C handler now that we
        // hold the client's console; otherwise a CTRL_C_EVENT would reach the
        // default handler and the kill-on-close job would take the box down
        // instead of letting the program handle the interrupt (Copilot review).
        ignore_ctrl_c();
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: std::ptr::null_mut(),
            bInheritHandle: 1,
        };
        // SAFETY: the name is a static UTF-16 literal; the attributes are valid
        // for the call's duration.
        let (input, output) = unsafe {
            (
                CreateFileW(
                    wide(Path::new("CONIN$")).as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    &attributes,
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    std::ptr::null_mut(),
                ),
                CreateFileW(
                    wide(Path::new("CONOUT$")).as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    &attributes,
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    std::ptr::null_mut(),
                ),
            )
        };
        if input == INVALID_HANDLE_VALUE || output == INVALID_HANDLE_VALUE {
            let error = io::Error::last_os_error();
            append_log(log, &format!("open the attached console: {error}"));
            return Err(error).context("open the attached console");
        }
        // SAFETY: no attributes and no name.
        let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if job.is_null() {
            let error = io::Error::last_os_error();
            append_log(log, &format!("create the launch job: {error}"));
            return Err(error).context("create the launch job");
        }
        // Killing or losing the helper kills the executor and the box with it.
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: the info struct is valid for the documented size.
        let configured = unsafe {
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast::<c_void>(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if configured == 0 {
            // Fail closed: without kill-on-close the job cannot clean up the box
            // (Copilot review: a silently unconfigured job disables cleanup).
            let error = io::Error::last_os_error();
            append_log(log, &format!("configure the launch job: {error}"));
            // SAFETY: valid handles owned here.
            unsafe {
                CloseHandle(job);
                CloseHandle(input);
                CloseHandle(output);
            }
            return Err(error).context("configure the launch job");
        }
        let mut command_line: Vec<u16> =
            format!("\"{}\" \"{}\"", executor.display(), request.display())
                .encode_utf16()
                .chain(Some(0))
                .collect();
        let application = wide(executor);
        let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
        startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        startup.dwFlags = STARTF_USESTDHANDLES;
        startup.hStdInput = input;
        startup.hStdOutput = output;
        startup.hStdError = output;
        let mut process: windows_sys::Win32::System::Threading::PROCESS_INFORMATION =
            unsafe { std::mem::zeroed() };
        // SAFETY: all pointers are valid for the call's duration and the
        // handles are inheritable.
        let started = unsafe {
            CreateProcessW(
                application.as_ptr(),
                command_line.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
                CREATE_SUSPENDED,
                std::ptr::null(),
                std::ptr::null(),
                &startup,
                &mut process,
            )
        };
        if started == 0 {
            let error = io::Error::last_os_error();
            append_log(log, &format!("start the executor: {error}"));
            return Err(error).context("start the executor");
        }
        // Assign to the job before resuming, so no descendant can be created in
        // the window between spawn and assignment and survive the kill-on-close
        // cleanup (Copilot review). The executor was created suspended.
        // SAFETY: the process/thread handles are valid until closed below.
        let assigned = unsafe { AssignProcessToJobObject(job, process.hProcess) };
        if assigned == 0 {
            let error = io::Error::last_os_error();
            append_log(
                log,
                &format!("assign the executor to the launch job: {error}"),
            );
            // SAFETY: valid handles owned here; terminate the still-suspended executor.
            unsafe {
                TerminateProcess(process.hProcess, 1);
                CloseHandle(process.hProcess);
                CloseHandle(process.hThread);
                CloseHandle(input);
                CloseHandle(output);
                CloseHandle(job);
            }
            return Err(error).context("assign the executor to the launch job");
        }
        // The executor is spawned and in the job: from here any exit is the
        // program's own result, so mark the launch started before resuming.
        // The daemon reads this marker instead of overloading an exit code
        // (Copilot review: exit 125 is a valid program result too).
        if let Some(dir) = log.parent()
            && let Err(error) = std::fs::write(dir.join(super::ATTACH_STARTED_MARKER), [])
        {
            append_log(log, &format!("write the attach-started marker: {error}"));
        }
        // SAFETY: valid thread/process handles; resume now that the job is in place.
        unsafe {
            ResumeThread(process.hThread);
            WaitForSingleObject(process.hProcess, INFINITE);
        }
        let mut code = 1u32;
        // SAFETY: valid process handle and out-parameter.
        unsafe {
            GetExitCodeProcess(process.hProcess, &mut code);
            CloseHandle(process.hProcess);
            CloseHandle(process.hThread);
            CloseHandle(input);
            CloseHandle(output);
            CloseHandle(job);
        }
        Ok(code as i32)
    }

    /// Starts the hidden `console-attach` subcommand for a launch. The
    /// daemon keeps a normal executor child (pid + start time) and kills it
    /// through the helper; the helper's job kills the executor and the box.
    pub(crate) fn spawn_helper(
        client_pid: u32,
        executor: &Path,
        request: &Path,
        log: &Path,
    ) -> io::Result<Child> {
        use std::os::windows::process::CommandExt;
        let mut command = Command::new(std::env::current_exe()?);
        command
            .arg("console-attach")
            .arg("--client-pid")
            .arg(client_pid.to_string())
            .arg("--executor")
            .arg(executor)
            .arg("--request")
            .arg(request)
            .arg("--log")
            .arg(log)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            // Console-free, not CREATE_NO_WINDOW: AttachConsole only works
            // from a process without a console, and CREATE_NO_WINDOW would
            // allocate a windowless one (lab AC-2, first run).
            .creation_flags(DETACHED_PROCESS);
        // In the daemon's job, so the helper and its box end with the daemon.
        crate::launch::host::windows::spawn_tied(command, DETACHED_PROCESS)
    }
}
