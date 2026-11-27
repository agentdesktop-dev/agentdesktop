//! The Windows client of a launch in a WSL distro: a byte pump between the
//! helper's stdio (a pair of pipes through interop) and one connection to
//! the launch's named pipe at the daemon.

// The client runs on Windows only; elsewhere the code is built for its
// tests.
#![cfg_attr(not(windows), allow(dead_code))]

use std::future::Future;
use std::io::{Read, Write};
use std::time::Duration;

use agentdesktop_core::model::WslLaunchGrant;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

/// What the client prints when the daemon's grant carries no channel.
pub(crate) const OLD_DAEMON_MESSAGE: &str =
    "the Windows agentdesktop daemon is older than this client; restart it after the update";

/// How long the client waits for a pipe that is busy.
pub(crate) const PIPE_BUSY_LIMIT: Duration = Duration::from_secs(5);

/// `ERROR_PIPE_BUSY`: every instance of the pipe is in use.
pub(crate) const ERROR_PIPE_BUSY: i32 = 231;

/// The channel version this client speaks.
const CHANNEL_VERSION: u32 = 1;

/// The size of one read on either side.
const CHUNK: usize = 64 * 1024;
/// Chunks in flight per direction: with the chunk size, what the client
/// holds is bounded at 2 x 4 x 64 KiB, plus per direction the chunk being
/// filled and one being written (at most twice the chunk size when joined).
const CHUNKS_IN_FLIGHT: usize = 4;
/// How long the other direction may still finish once one side ended:
/// stdout after the pipe ended, the pipe after stdin ended.
const CLOSE_GRACE: Duration = Duration::from_secs(1);
/// Pause between two attempts on a busy pipe.
const BUSY_RETRY: Duration = Duration::from_millis(50);

/// A refusal of the grant request: the status and the message the helper is
/// shown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GrantFailure {
    pub(crate) status: u16,
    pub(crate) message: String,
}

/// Opens the pipe with `open`. A busy pipe, and a name not found, are tried
/// again for up to [`PIPE_BUSY_LIMIT`]: the grant came after the pipe was
/// created, so a missing name is either a launch that is gone or the moment
/// in which the daemon replaces an instance that another process connected
/// to. `PermissionDenied` (the pipe is not ours) is not tried again.
pub(crate) async fn open_with_retry<P, F, Fut>(mut open: F) -> std::io::Result<P>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = std::io::Result<P>>,
{
    let deadline = tokio::time::Instant::now() + PIPE_BUSY_LIMIT;
    loop {
        match open().await {
            Err(error)
                if (error.raw_os_error() == Some(ERROR_PIPE_BUSY)
                    || error.kind() == std::io::ErrorKind::NotFound)
                    && tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(BUSY_RETRY).await;
            }
            other => return other,
        }
    }
}

/// Opens the launch's pipe with `open` and keeps it only when the process
/// serving it, as `server_pid` reads it, is `daemon_pid`: the daemon that
/// granted the launch. Another process (one that took the name while the
/// daemon rebound it) gets no byte; the pipe is dropped at once.
pub(crate) async fn open_from_daemon<P, F, Fut, S>(
    open: F,
    daemon_pid: Option<u32>,
    server_pid: S,
) -> std::io::Result<P>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = std::io::Result<P>>,
    S: FnOnce(&P) -> std::io::Result<u32>,
{
    let pipe = open().await?;
    let Some(daemon_pid) = daemon_pid else {
        return Err(std::io::Error::other(
            "the process id of the daemon is unknown; its pipe cannot be checked",
        ));
    };
    match server_pid(&pipe) {
        Ok(pid) if pid == daemon_pid => Ok(pipe),
        Ok(pid) => Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("the pipe is served by process {pid}, not by the daemon ({daemon_pid})"),
        )),
        Err(error) => Err(std::io::Error::new(
            error.kind(),
            format!("the process serving the pipe is unknown: {error}"),
        )),
    }
}

/// Moves bytes between `stdin` and `pipe`, and `pipe` and `stdout`, until
/// one side ends; returns the exit code: 0 when stdin ended (what was read
/// is written to the pipe first, for at most [`CLOSE_GRACE`]; the stdout
/// thread is never waited for), 3 when the pipe ended or failed (what was
/// read is written to stdout, for at most [`CLOSE_GRACE`]).
///
/// The two directions share nothing: a blocked write in one never stops the
/// other. The blocking stdio calls run on threads of their own, which are
/// never joined: the caller ends the process while one may still be blocked
/// in a read or a write.
pub(crate) async fn pump<I, O, P>(stdin: I, stdout: O, pipe: P) -> i32
where
    I: Read + Send + 'static,
    O: Write + Send + 'static,
    P: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (mut pipe_in, mut pipe_out) = tokio::io::split(pipe);

    let (to_pipe, mut from_stdin) = mpsc::channel::<Vec<u8>>(CHUNKS_IN_FLIGHT);
    let (stdin_done, stdin_ended) = tokio::sync::oneshot::channel::<()>();
    std::thread::spawn(move || {
        read_stdin(stdin, to_pipe);
        let _ = stdin_done.send(());
    });

    let (to_stdout, from_pipe) = mpsc::channel::<Vec<u8>>(CHUNKS_IN_FLIGHT);
    let (stdout_done, stdout_drained) = tokio::sync::oneshot::channel::<()>();
    std::thread::spawn(move || {
        write_stdout(stdout, from_pipe);
        let _ = stdout_done.send(());
    });

    let mut upstream = tokio::spawn(async move {
        while let Some(chunk) = from_stdin.recv().await {
            // Chunks that wait already go out in one write.
            let chunk = coalesce(chunk, || from_stdin.try_recv().ok());
            if pipe_out.write_all(&chunk).await.is_err() {
                return false;
            }
        }
        // Stdin ended: what it delivered is on the pipe; close it.
        let _ = pipe_out.flush().await;
        let _ = pipe_out.shutdown().await;
        true
    });
    let mut downstream = tokio::spawn(async move {
        // A read of the pipe returns a few KiB at a time; while the stdout
        // thread is busy, reads go on filling one chunk, so what it gets
        // next is one write instead of many.
        // At the pipe's end, what is left goes back with the sender, so the
        // pump bounds its last write by the grace.
        let mut buffer = vec![0u8; CHUNK];
        let mut filled = 0;
        loop {
            if filled == 0 {
                match pipe_in.read(&mut buffer).await {
                    Ok(0) | Err(_) => return (to_stdout, Vec::new()),
                    Ok(n) => filled = n,
                }
                continue;
            }
            let read = tokio::select! {
                biased;
                permit = to_stdout.reserve() => match permit {
                    Ok(permit) => {
                        permit.send(buffer[..filled].to_vec());
                        filled = 0;
                        continue;
                    }
                    Err(_) => None,
                },
                read = pipe_in.read(&mut buffer[filled..]), if filled < CHUNK => Some(read),
            };
            match read {
                Some(Ok(n)) if n > 0 => filled += n,
                // The stdout thread is gone: nothing more can be written.
                None => return (to_stdout, Vec::new()),
                Some(_) => return (to_stdout, buffer[..filled].to_vec()),
            }
        }
    });

    let code = tokio::select! {
        upstream_end = &mut upstream => {
            if matches!(upstream_end, Ok(true)) {
                0
            } else {
                // The pipe refused a write: it is gone.
                3
            }
        }
        _ = stdin_ended => {
            // What stdin delivered gets the grace to reach the pipe; a pipe
            // that takes nothing does not hold the client.
            match tokio::time::timeout(CLOSE_GRACE, &mut upstream).await {
                Ok(Ok(false)) => 3,
                _ => 0,
            }
        }
        end = &mut downstream => {
            // Once the sender is dropped, the stdout thread ends when it has
            // written what it holds.
            let _ = tokio::time::timeout(CLOSE_GRACE, async {
                if let Ok((to_stdout, rest)) = end
                    && !rest.is_empty()
                {
                    let _ = to_stdout.send(rest).await;
                }
                let _ = stdout_drained.await;
            })
            .await;
            3
        }
    };
    // Dropping the halves closes the pipe; neither task is waited for.
    upstream.abort();
    downstream.abort();
    code
}

fn read_stdin<I: Read>(mut stdin: I, to_pipe: mpsc::Sender<Vec<u8>>) {
    let mut buffer = vec![0u8; CHUNK];
    loop {
        match stdin.read(&mut buffer) {
            Ok(0) => return,
            Ok(n) => {
                if to_pipe.blocking_send(buffer[..n].to_vec()).is_err() {
                    return;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            // A broken stdin is its end.
            Err(_) => return,
        }
    }
}

/// `first` with the chunks `next` has ready appended, up to [`CHUNK`]
/// bytes in all (one chunk over that may be taken).
fn coalesce(first: Vec<u8>, mut next: impl FnMut() -> Option<Vec<u8>>) -> Vec<u8> {
    let mut joined = first;
    while joined.len() < CHUNK {
        let Some(more) = next() else { break };
        joined.extend_from_slice(&more);
    }
    joined
}

fn write_stdout<O: Write>(mut stdout: O, mut from_pipe: mpsc::Receiver<Vec<u8>>) {
    while let Some(chunk) = from_pipe.blocking_recv() {
        // Chunks that wait already go out in one write.
        let chunk = coalesce(chunk, || from_pipe.try_recv().ok());
        if stdout.write_all(&chunk).is_err() || stdout.flush().is_err() {
            return;
        }
    }
}

fn error_line(status: u16, message: &str) -> String {
    format!(
        "{}\n",
        serde_json::json!({"error": {"status": status, "message": message}})
    )
}

/// The whole client: asks for the grant, checks it names a channel, opens
/// the pipe `open_pipe(launch_id)`, and only then prints the grant line on
/// `stdout`; after it only channel bytes pass. A refusal, an older daemon or
/// a pipe that cannot be opened prints `{"error":{"status":..,"message":..}}`
/// instead and returns 1. Otherwise the code of [`pump`].
pub(crate) async fn launch<G, GF, O, OF, P, I, W>(
    request_grant: G,
    open_pipe: O,
    stdin: I,
    mut stdout: W,
) -> i32
where
    G: FnOnce() -> GF,
    GF: Future<Output = Result<WslLaunchGrant, GrantFailure>>,
    O: FnOnce(String) -> OF,
    OF: Future<Output = std::io::Result<P>>,
    P: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    I: Read + Send + 'static,
    W: Write + Send + 'static,
{
    let mut say = |line: String| {
        let _ = stdout.write_all(line.as_bytes());
        let _ = stdout.flush();
    };
    let grant = match request_grant().await {
        Ok(grant) => grant,
        Err(failure) => {
            say(error_line(failure.status, &failure.message));
            return 1;
        }
    };
    if grant.channel != Some(CHANNEL_VERSION) {
        // An older daemon: no pipe is touched.
        say(error_line(0, OLD_DAEMON_MESSAGE));
        return 1;
    }
    let pipe = match open_pipe(grant.launch_id.clone()).await {
        Ok(pipe) => pipe,
        Err(error) => {
            say(error_line(
                0,
                &format!(
                    "the launch's channel to the Windows agentdesktop daemon could not be opened: {error}"
                ),
            ));
            return 1;
        }
    };
    // The one place the pairing is written: a pipe to the helper.
    let Ok(line) = serde_json::to_string(&grant) else {
        return 1;
    };
    say(format!("{line}\n"));
    pump(stdin, stdout, pipe).await
}

/// Opens the launch's pipe, overlapped (a blocked read and a write on one
/// synchronous handle would be serialised by Windows).
#[cfg(windows)]
async fn open_channel_pipe(
    launch_id: String,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    let name = crate::launch::wsl_channel::channel_pipe_name(&launch_id);
    open_with_retry(|| {
        let name = name.clone();
        async move { tokio::net::windows::named_pipe::ClientOptions::new().open(&name) }
    })
    .await
}

/// The process's own stdin and stdout as files on their raw handles: the
/// grant line and then channel bytes go out unbuffered (the standard
/// library's stdout is line buffered).
#[cfg(windows)]
fn raw_stdio() -> std::io::Result<(std::fs::File, std::fs::File)> {
    use std::os::windows::io::{FromRawHandle, RawHandle};
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Console::{GetStdHandle, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE};

    let handle = |which| {
        // SAFETY: plain system call.
        let handle = unsafe { GetStdHandle(which) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            Err(std::io::Error::other("a standard handle is missing"))
        } else {
            Ok(handle)
        }
    };
    let input = handle(STD_INPUT_HANDLE)?;
    let output = handle(STD_OUTPUT_HANDLE)?;
    // SAFETY: both are open handles of this process that nothing else in it
    // uses from here on (the client writes only through these files); each
    // is owned by exactly one file and closed with it.
    let files = unsafe {
        (
            std::fs::File::from_raw_handle(input as RawHandle),
            std::fs::File::from_raw_handle(output as RawHandle),
        )
    };
    Ok(files)
}

/// The process at the server end of the launch's pipe
/// (`GetNamedPipeServerProcessId`).
#[cfg(windows)]
fn pipe_server_pid(
    pipe: &tokio::net::windows::named_pipe::NamedPipeClient,
) -> std::io::Result<u32> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;

    let mut pid = 0u32;
    // SAFETY: the handle is a connected client pipe; `pid` is a valid
    // out-parameter.
    let ok = unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle() as _, &mut pid) };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(pid)
}

/// Ends the client's process with `code`, without running the process's
/// teardown. On Windows it calls `TerminateProcess` on the own process, so no
/// runtime or library cleanup runs while a stdio thread may still be blocked
/// on a handle whose WSL side has gone; elsewhere it is `std::process::exit`.
/// Nothing is flushed here: the pipe and stdout are written through raw
/// handles and hold no buffer.
///
/// The call does not wait for those threads and does not shorten what
/// Windows does after it: the process can stay visible for about 5 seconds
/// while a pending read on the inherited stdin completes.
pub(crate) fn exit_now(code: i32) -> ! {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, TerminateProcess};
        // SAFETY: plain system calls on the pseudo handle of this process.
        unsafe {
            TerminateProcess(GetCurrentProcess(), code as u32);
        }
    }
    std::process::exit(code)
}

/// The `wsl-launch` command: asks the daemon at `socket` for the grant and
/// pumps the channel. Returns 0 when stdin ended, 1 when the launch was
/// refused or has no pipe, 3 when the pipe ended.
pub(crate) async fn run(
    socket: &std::path::Path,
    request: agentdesktop_core::model::WslLaunchRequest,
) -> i32 {
    // The terminal's Ctrl+C belongs to the helper and its box.
    crate::launch::console::ignore_ctrl_c();
    // The daemon that granted the launch: the launch's pipe must be its.
    let daemon_pid = std::sync::OnceLock::new();
    let request_grant = || async {
        crate::cli::request_wsl_grant(socket, &request)
            .await
            .map(|(grant, pid)| {
                if let Some(pid) = pid {
                    let _ = daemon_pid.set(pid);
                }
                grant
            })
            .map_err(|(status, message)| GrantFailure { status, message })
    };
    #[cfg(windows)]
    {
        let (stdin, stdout) = match raw_stdio() {
            Ok(files) => files,
            Err(error) => {
                print!("{}", error_line(0, &format!("{error}")));
                return 1;
            }
        };
        let open_pipe = |launch_id: String| {
            open_from_daemon(
                || open_channel_pipe(launch_id),
                daemon_pid.get().copied(),
                pipe_server_pid,
            )
        };
        launch(request_grant, open_pipe, stdin, stdout).await
    }
    #[cfg(not(windows))]
    {
        let open_pipe = |_launch_id: String| async {
            Err::<tokio::io::DuplexStream, _>(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "wsl-launch runs on Windows",
            ))
        };
        launch(
            request_grant,
            open_pipe,
            std::io::stdin(),
            std::io::stdout(),
        )
        .await
    }
}

#[cfg(test)]
mod tests;
