//! Git's ssh launcher inside the box: the agentdesktop executable started as
//! the `#!` interpreter of the per-launch `GIT_SSH` script.
//!
//! Git runs `GIT_SSH` without a shell but passes it no arguments of ours, and
//! Windows OpenSSH takes its client configuration only from `-F` or the
//! user's profile. Git for Windows starts a `GIT_SSH` script as
//! `<interpreter> <script> <git's ssh arguments>` with no shell in between;
//! this module turns that into
//! `%SystemRoot%\System32\OpenSSH\ssh.exe -F <script dir>\ssh_config <git's ssh arguments>`,
//! the arguments passed through unchanged.

use std::{
    ffi::{OsStr, OsString},
    path::PathBuf,
};

use super::{GIT_SSH_FILE, SSH_CONFIG_FILE};

/// The ssh program and arguments for a launcher invocation, or `None` when
/// `args` (the full argv, program first) is not one: the first argument must
/// be an absolute Windows path whose file name is the launcher script's.
pub(crate) fn ssh_invocation(
    args: &[OsString],
    system_root: Option<&OsStr>,
) -> Option<(PathBuf, Vec<OsString>)> {
    let script = args.get(1)?.to_str()?;
    let (dir, name) = script.rsplit_once(['\\', '/'])?;
    if name != GIT_SSH_FILE || !is_absolute_windows(script) {
        return None;
    }
    let system_root = system_root
        .and_then(OsStr::to_str)
        .filter(|root| !root.is_empty())
        .unwrap_or(r"C:\Windows")
        .trim_end_matches('\\');
    let program = PathBuf::from(format!(r"{system_root}\System32\OpenSSH\ssh.exe"));
    let mut ssh_args = vec![
        OsString::from("-F"),
        OsString::from(format!(r"{dir}\{SSH_CONFIG_FILE}")),
    ];
    ssh_args.extend(args[2..].iter().cloned());
    Some((program, ssh_args))
}

/// `X:\...` or a UNC path (`\\server\...`).
fn is_absolute_windows(path: &str) -> bool {
    let bytes = path.as_bytes();
    path.starts_with(r"\\")
        || (bytes.len() > 2
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'\\' | b'/'))
}

/// Runs ssh when this process was started as git's ssh launcher and returns
/// its exit code (255, ssh's own error code, when ssh cannot start); `None`
/// otherwise, and always off Windows. Stdio is inherited: git talks to ssh
/// through it.
pub fn run_if_invoked() -> Option<i32> {
    #[cfg(unix)]
    if let Some(code) = connect_if_invoked() {
        return Some(code);
    }
    if let Some(code) = relay_if_invoked() {
        return Some(code);
    }
    if !cfg!(windows) {
        return None;
    }
    let args: Vec<OsString> = std::env::args_os().collect();
    let system_root = std::env::var_os("SystemRoot");
    let (program, ssh_args) = ssh_invocation(&args, system_root.as_deref())?;
    Some(
        match std::process::Command::new(&program)
            .args(&ssh_args)
            .status()
        {
            Ok(status) => status.code().unwrap_or(255),
            Err(error) => {
                eprintln!("agentdesktop: cannot start {}: {error}", program.display());
                255
            }
        },
    )
}

/// The socket a connector invocation names, or `None` when `args` (the full
/// argv, program first) is not one: exactly `<program> --box-ssh-connect
/// <absolute socket path>`, optionally followed by the port ssh was asked
/// for (digits only).
#[cfg(unix)]
pub(crate) fn connect_invocation(args: &[OsString]) -> Option<PathBuf> {
    match args {
        [_, flag, socket] if flag == super::BOX_SSH_CONNECT_ARG => {
            let socket = PathBuf::from(socket);
            socket.is_absolute().then_some(socket)
        }
        [_, flag, socket, port] if flag == super::BOX_SSH_CONNECT_ARG => {
            let port = port.to_str()?;
            let digits = (1..=5).contains(&port.len()) && port.bytes().all(|b| b.is_ascii_digit());
            let socket = PathBuf::from(socket);
            (digits && socket.is_absolute()).then_some(socket)
        }
        _ => None,
    }
}

/// Why the connector does not connect: the box's ssh was asked for a port
/// other than 22; `None` for 22.
pub(crate) fn port_refusal(port: &str) -> Option<String> {
    (port != "22")
        .then(|| format!("git over ssh in the box reaches port 22 only; port {port} was asked for"))
}

/// Connects standard input and output to a Unix socket when this process was
/// started as the box's ssh connector (`ProxyCommand` in the generated
/// `ssh_config`), and returns the exit code; `None` otherwise.
#[cfg(unix)]
fn connect_if_invoked() -> Option<i32> {
    let args: Vec<OsString> = std::env::args_os().collect();
    let socket = connect_invocation(&args)?;
    if let Some(message) = args
        .get(3)
        .and_then(|port| port_refusal(&port.to_string_lossy()))
    {
        eprintln!("agentdesktop: {message}");
        return Some(255);
    }
    let stream = match std::os::unix::net::UnixStream::connect(&socket) {
        Ok(stream) => stream,
        Err(error) => {
            eprintln!("agentdesktop: cannot connect {}: {error}", socket.display());
            return Some(255);
        }
    };
    let Ok(mut to_socket) = stream.try_clone() else {
        return Some(255);
    };
    // The raw descriptors, unbuffered: ssh's stream is binary, and the
    // standard handles buffer by line.
    // SAFETY: descriptors 0 and 1 are open for the life of the process; the
    // files are never dropped, so they are never closed.
    let (mut input, mut output) = unsafe {
        use std::os::fd::FromRawFd;
        (
            std::mem::ManuallyDrop::new(std::fs::File::from_raw_fd(0)),
            std::mem::ManuallyDrop::new(std::fs::File::from_raw_fd(1)),
        )
    };
    // Input to the socket on its own thread; the socket's end of stream ends
    // the process, whatever standard input still holds.
    std::thread::spawn(move || {
        let _ = pump(&mut *input, &mut to_socket);
        let _ = to_socket.shutdown(std::net::Shutdown::Write);
    });
    let mut from_socket = stream;
    Some(if pump(&mut from_socket, &mut *output).is_ok() {
        0
    } else {
        255
    })
}

/// Copies `from` to `to` until end of stream, writing each chunk at once.
#[cfg(any(unix, windows))]
fn pump(from: &mut impl std::io::Read, to: &mut impl std::io::Write) -> std::io::Result<()> {
    let mut buffer = [0u8; 16 * 1024];
    loop {
        match from.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(read) => {
                to.write_all(&buffer[..read])?;
                // Standard output buffers by line; ssh waits for every byte.
                to.flush()?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

/// The launch listener and leg a relay connector invocation names, or `None`
/// when `args` (the full argv, program first) is not one: exactly
/// `<program> --box-ssh-relay <listener ip:port> <leg>`. The listener is a
/// loopback address (`127.0.0.0/8` or `[::1]`), or exactly `10.0.2.2`, the
/// address under which a box in a WSL distro reaches the helper's
/// forwarder. IPv4 addresses written as IPv6 are refused; port 0 too.
pub(crate) fn relay_invocation(args: &[OsString]) -> Option<(std::net::SocketAddr, String)> {
    match args {
        [_, flag, listener, leg] if flag == super::BOX_SSH_RELAY_ARG => {
            let listener: std::net::SocketAddr = listener.to_str()?.parse().ok()?;
            let leg = leg.to_str()?;
            let plain =
                !leg.is_empty() && !leg.contains(|c: char| c.is_whitespace() || c.is_control());
            (relay_listener_ok(listener) && plain).then(|| (listener, leg.to_owned()))
        }
        _ => None,
    }
}

/// The box's gateway address: the helper's forwarder in a WSL distro.
const BOX_GATEWAY: std::net::Ipv4Addr = std::net::Ipv4Addr::new(10, 0, 2, 2);

fn relay_listener_ok(listener: std::net::SocketAddr) -> bool {
    use std::net::SocketAddr;
    listener.port() != 0
        && match listener {
            SocketAddr::V4(v4) => v4.ip().is_loopback() || *v4.ip() == BOX_GATEWAY,
            // Only `::1` itself: no mapped or compatible IPv4 form, no scope.
            SocketAddr::V6(v6) => *v6.ip() == std::net::Ipv6Addr::LOCALHOST && v6.scope_id() == 0,
        }
}

/// What the connector says when it is called with the flag but not with a
/// listener and a leg it accepts; it then connects nowhere.
pub(crate) const RELAY_REFUSAL: &str = "--box-ssh-relay takes a listener (a loopback address or 10.0.2.2, with a port) and a leg without spaces; refused";

/// Why the connector does not ask for `leg`: a port other than 22, which
/// the box's ssh was asked for (`ssh -p`, `ssh://host:port/`). Legs reach
/// port 22 only; `None` for port 22.
pub(crate) fn relay_port_refusal(leg: &str) -> Option<String> {
    let Some((_, port)) = leg.rsplit_once(':') else {
        return Some("git over ssh in the box reaches port 22 only; no port was given".to_owned());
    };
    port_refusal(port)
}

/// The request that asks the launch listener for a leg.
pub(crate) fn relay_leg_request(leg: &str) -> String {
    format!("CONNECT {leg} HTTP/1.1\r\nHost: {leg}\r\n\r\n")
}

/// The longest response head the connector reads from the launch listener.
const RELAY_HEAD_MAX: usize = 8 * 1024;

/// Asks the launch listener at `listener` for `leg` and returns the stream
/// once it answers `200`; otherwise the reason, with the listener's status
/// line and message. The head is read byte by byte, so nothing of the leg's
/// own stream is consumed.
pub(crate) fn open_relay_leg(
    listener: std::net::SocketAddr,
    leg: &str,
) -> Result<std::net::TcpStream, String> {
    open_relay_leg_within(listener, leg, RELAY_ANSWER_WAIT)
}

/// How long the connector waits for the launch listener's answer: the relay
/// dials the host first (at most 10 seconds) and answers then.
const RELAY_ANSWER_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// [`open_relay_leg`] with the time the answer may take; a listener that
/// accepts and never answers is an error once it has passed.
pub(crate) fn open_relay_leg_within(
    listener: std::net::SocketAddr,
    leg: &str,
    answer_wait: std::time::Duration,
) -> Result<std::net::TcpStream, String> {
    use std::io::{Read, Write};
    let mut stream =
        std::net::TcpStream::connect_timeout(&listener, std::time::Duration::from_secs(10))
            .map_err(|error| format!("cannot connect the launch listener {listener}: {error}"))?;
    stream
        .write_all(relay_leg_request(leg).as_bytes())
        .map_err(|error| format!("cannot ask the launch listener for {leg}: {error}"))?;
    let deadline = std::time::Instant::now() + answer_wait;
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() || stream.set_read_timeout(Some(left)).is_err() {
            return Err(format!(
                "the launch listener did not answer for {leg} within {} seconds",
                answer_wait.as_secs()
            ));
        }
        if head.len() >= RELAY_HEAD_MAX {
            return Err("the launch listener's answer is too long".to_owned());
        }
        match stream.read(&mut byte) {
            Ok(0) => {
                return Err(format!(
                    "the launch listener closed the connection for {leg} without an answer"
                ));
            }
            Ok(_) => head.push(byte[0]),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err(format!(
                    "the launch listener did not answer for {leg} within {} seconds",
                    answer_wait.as_secs()
                ));
            }
            Err(error) => return Err(format!("cannot read the launch listener's answer: {error}")),
        }
    }
    let head = String::from_utf8_lossy(&head);
    let status_line = head.lines().next().unwrap_or_default();
    let status = status_line
        .strip_prefix("HTTP/1.")
        .and_then(|rest| rest.get(2..5));
    if status == Some("200") {
        // The leg's own stream has no time limit.
        stream
            .set_read_timeout(None)
            .map_err(|error| format!("cannot use the leg for {leg}: {error}"))?;
        return Ok(stream);
    }
    // The listener explains a refusal in its body; best effort, bounded.
    let length = head
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse::<usize>().ok())
        .unwrap_or(0)
        .min(4096);
    let mut body = vec![0u8; length];
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
    // The relay's refusals are `{"error":{"message":..}}`: the message is
    // what the user needs; anything else is shown as it came.
    let message = match stream.read_exact(&mut body) {
        Ok(()) => {
            let text = String::from_utf8_lossy(&body).trim().to_owned();
            let named = serde_json::from_str::<serde_json::Value>(&text)
                .ok()
                .and_then(|json| json["error"]["message"].as_str().map(str::to_owned));
            format!(": {}", named.unwrap_or(text))
        }
        Err(_) => String::new(),
    };
    Err(format!(
        "the launch listener refused the ssh leg {leg}: {status_line}{message}"
    ))
}

/// Connects standard input and output to an ssh leg through the launch
/// listener when this process was started as a box's ssh connector
/// (`ProxyCommand` of a Windows box under `egress: gateway`, or of a box in
/// a WSL distro, through the helper's forwarder); `None` otherwise.
fn relay_if_invoked() -> Option<i32> {
    let args: Vec<OsString> = std::env::args_os().collect();
    if args
        .get(1)
        .is_none_or(|flag| flag != super::BOX_SSH_RELAY_ARG)
    {
        return None;
    }
    let Some((listener, leg)) = relay_invocation(&args) else {
        eprintln!("agentdesktop: {RELAY_REFUSAL}");
        return Some(2);
    };
    if let Some(message) = relay_port_refusal(&leg) {
        eprintln!("agentdesktop: {message}");
        return Some(255);
    }
    let stream = match open_relay_leg(listener, &leg) {
        Ok(stream) => stream,
        Err(message) => {
            eprintln!("agentdesktop: {message}");
            return Some(255);
        }
    };
    let Ok(mut to_socket) = stream.try_clone() else {
        return Some(255);
    };
    #[cfg(windows)]
    {
        // A pipe on both sides: the standard handles pass bytes unchanged
        // (no console translation); `pump` flushes each chunk.
        std::thread::spawn(move || {
            let _ = pump(&mut std::io::stdin(), &mut to_socket);
            let _ = to_socket.shutdown(std::net::Shutdown::Write);
        });
        let mut from_socket = stream;
        Some(if pump(&mut from_socket, &mut std::io::stdout()).is_ok() {
            0
        } else {
            255
        })
    }
    #[cfg(unix)]
    {
        // The raw descriptors, unbuffered, as for the socket connector.
        // SAFETY: descriptors 0 and 1 are open for the life of the process;
        // the files are never dropped, so they are never closed.
        let (mut input, mut output) = unsafe {
            use std::os::fd::FromRawFd;
            (
                std::mem::ManuallyDrop::new(std::fs::File::from_raw_fd(0)),
                std::mem::ManuallyDrop::new(std::fs::File::from_raw_fd(1)),
            )
        };
        std::thread::spawn(move || {
            let _ = pump(&mut *input, &mut to_socket);
            let _ = to_socket.shutdown(std::net::Shutdown::Write);
        });
        let mut from_socket = stream;
        Some(if pump(&mut from_socket, &mut *output).is_ok() {
            0
        } else {
            255
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    #[test]
    fn git_ssh_launcher_runs_windows_openssh_with_the_launch_config_and_git_args_verbatim() {
        let script = r"C:\Users\dev\.local\state\agentdesktop\launches\0123456789abcdef\git_ssh";
        // What Git for Windows passes for a protocol-v2 fetch: options, the
        // destination, and the remote command as one argument. Characters a
        // shell would act on stay as they are.
        let git_args = [
            "-o",
            "SendEnv=GIT_PROTOCOL",
            "git@github.com",
            "git-upload-pack 'org/re po&x%PATH%\"q'",
        ];
        let mut args = vec!["agentdesktop", script];
        args.extend(git_args);

        let (program, ssh_args) =
            ssh_invocation(&argv(&args), Some(OsStr::new(r"D:\Win"))).expect("a launcher call");

        assert_eq!(program, PathBuf::from(r"D:\Win\System32\OpenSSH\ssh.exe"));
        let mut expected = argv(&[
            "-F",
            r"C:\Users\dev\.local\state\agentdesktop\launches\0123456789abcdef\ssh_config",
        ]);
        expected.extend(argv(&git_args));
        assert_eq!(ssh_args, expected);
    }

    #[test]
    fn git_ssh_launcher_defaults_system_root_and_keeps_a_unc_launch_dir() {
        let args = argv(&[
            "agentdesktop",
            r"\\server\share\launches\id\git_ssh",
            "git@github.com",
            "git-receive-pack 'org/repo.git'",
        ]);

        let (program, ssh_args) = ssh_invocation(&args, None).expect("a launcher call");

        assert_eq!(
            program,
            PathBuf::from(r"C:\Windows\System32\OpenSSH\ssh.exe")
        );
        assert_eq!(
            ssh_args,
            argv(&[
                "-F",
                r"\\server\share\launches\id\ssh_config",
                "git@github.com",
                "git-receive-pack 'org/repo.git'",
            ])
        );
        assert_eq!(
            ssh_invocation(&args, Some(OsStr::new(""))).map(|(program, _)| program),
            Some(PathBuf::from(r"C:\Windows\System32\OpenSSH\ssh.exe")),
            "an empty SystemRoot falls back too"
        );
    }

    #[test]
    fn ordinary_command_lines_are_not_launcher_calls() {
        for args in [
            vec!["agentdesktop"],
            vec!["agentdesktop", "status"],
            vec!["agentdesktop", "git_ssh", "host"],
            vec!["agentdesktop", r"launches\id\git_ssh", "host"],
            vec!["agentdesktop", r"C:\launches\id\git_ssh.cmd", "host"],
            vec!["agentdesktop", r"C:\launches\id\ssh_config", "host"],
            vec!["agentdesktop", "--socket", r"C:\launches\id\git_ssh"],
        ] {
            assert_eq!(
                ssh_invocation(&argv(&args), None),
                None,
                "{args:?} is not a launcher call"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_connector_takes_exactly_the_flag_and_an_absolute_socket_path() {
        let socket = "/home/dev/.local/state/agentdesktop/launches/0123456789abcdef/ssh/leg-0.sock";
        assert_eq!(
            connect_invocation(&argv(&["agentdesktop", "--box-ssh-connect", socket])),
            Some(PathBuf::from(socket))
        );
        assert_eq!(
            connect_invocation(&argv(&["agentdesktop", "--box-ssh-connect", socket, "22"])),
            Some(PathBuf::from(socket))
        );
        assert_eq!(
            connect_invocation(&argv(&[
                "agentdesktop",
                "--box-ssh-connect",
                socket,
                "2222"
            ])),
            Some(PathBuf::from(socket))
        );
        assert_eq!(port_refusal("22"), None);
        assert_eq!(
            port_refusal("2222").as_deref(),
            Some("git over ssh in the box reaches port 22 only; port 2222 was asked for")
        );
        for other in [
            vec!["agentdesktop", "--box-ssh-connect", socket, "22x"],
            vec!["agentdesktop", "--box-ssh-connect", socket, ""],
            vec!["agentdesktop", "--box-ssh-connect", socket, "123456"],
            vec!["agentdesktop", "--box-ssh-connect"],
            vec!["agentdesktop", "--box-ssh-connect", "relative.sock"],
            vec!["agentdesktop", "--box-ssh-connect", socket, "extra"],
            vec!["agentdesktop", "run", socket],
        ] {
            assert_eq!(connect_invocation(&argv(&other)), None, "{other:?}");
        }
    }

    #[test]
    fn the_relay_connector_takes_exactly_the_flag_a_loopback_listener_and_a_leg() {
        let leg = "ssh-leg-0.agentdesktop.invalid:22";
        assert_eq!(
            relay_invocation(&argv(&[
                "agentdesktop",
                "--box-ssh-relay",
                "127.0.0.1:51834",
                leg
            ])),
            Some(("127.0.0.1:51834".parse().unwrap(), leg.to_owned()))
        );
        for other in [
            vec!["agentdesktop", "--box-ssh-relay", "127.0.0.1:51834"],
            vec!["agentdesktop", "--box-ssh-relay", "10.0.0.1:51834", leg],
            vec!["agentdesktop", "--box-ssh-relay", "localhost:51834", leg],
            vec!["agentdesktop", "--box-ssh-relay", "127.0.0.1:51834", ""],
            vec!["agentdesktop", "--box-ssh-relay", "127.0.0.1:51834", "a b"],
            vec![
                "agentdesktop",
                "--box-ssh-relay",
                "127.0.0.1:51834",
                leg,
                "extra",
            ],
            vec!["agentdesktop", "--box-ssh-connect", "127.0.0.1:51834", leg],
        ] {
            assert_eq!(relay_invocation(&argv(&other)), None, "{other:?}");
        }
        assert_eq!(
            relay_leg_request(leg),
            "CONNECT ssh-leg-0.agentdesktop.invalid:22 HTTP/1.1\r\nHost: ssh-leg-0.agentdesktop.invalid:22\r\n\r\n"
        );
    }

    #[test]
    fn the_relay_connector_takes_a_loopback_listener_or_exactly_the_boxs_gateway_address() {
        let leg = "ssh-leg-0.agentdesktop.invalid:22";
        for listener in [
            "127.0.0.1:51834",
            "127.1.2.3:51834",
            "[::1]:51834",
            "10.0.2.2:51834",
        ] {
            assert_eq!(
                relay_invocation(&argv(&["agentdesktop", "--box-ssh-relay", listener, leg])),
                Some((listener.parse().unwrap(), leg.to_owned())),
                "{listener}"
            );
        }
        for listener in [
            "10.0.2.3:51834",
            "10.0.2.20:51834",
            "10.0.2.1:51834",
            "10.0.0.1:51834",
            "10.0.2.2",
            "10.0.2.2:0x1000",
            "10.0.2.2:99999",
            "10.0.2.02:51834",
            "010.0.2.2:51834",
            "localhost:51834",
            "10.0.2.2.example.com:51834",
            "[::ffff:10.0.2.3]:51834",
            "[::ffff:10.0.0.1]:51834",
            "[::]:51834",
            "[fe80::1]:51834",
            "[fe80::1%eth0]:51834",
            "0.0.0.0:51834",
            "192.168.1.1:51834",
            "",
        ] {
            assert_eq!(
                relay_invocation(&argv(&["agentdesktop", "--box-ssh-relay", listener, leg])),
                None,
                "{listener:?}"
            );
        }
    }

    #[test]
    fn a_leg_for_another_port_than_22_is_refused_with_a_message_naming_the_port() {
        assert_eq!(
            relay_port_refusal("ssh-leg-0.agentdesktop.invalid:22"),
            None
        );
        assert_eq!(
            relay_port_refusal("ssh-leg-0.agentdesktop.invalid").as_deref(),
            Some("git over ssh in the box reaches port 22 only; no port was given")
        );
        for (leg, port) in [
            ("ssh-leg-0.agentdesktop.invalid:2222", "2222"),
            ("ssh-leg-1.agentdesktop.invalid:443", "443"),
            ("ssh-leg-1.agentdesktop.invalid:022", "022"),
        ] {
            let message = relay_port_refusal(leg).expect("a refusal");
            assert!(message.contains("port 22 only"), "{message}");
            assert!(
                message.contains(&format!("port {port} was asked for")),
                "{message}"
            );
        }
    }

    #[test]
    fn the_relay_connector_refuses_ipv4_addresses_written_as_ipv6_a_scope_and_port_zero() {
        let leg = "ssh-leg-0.agentdesktop.invalid:22";
        for listener in [
            "[::ffff:127.0.0.1]:51834",
            "[::ffff:10.0.2.2]:51834",
            "[::ffff:7f00:1]:51834",
            "[::ffff:a00:202]:51834",
            "[::127.0.0.1]:51834",
            "[::10.0.2.2]:51834",
            "[64:ff9b::a00:202]:51834",
            "[::1%1]:51834",
            "127.0.0.1:0",
            "10.0.2.2:0",
            "[::1]:0",
        ] {
            assert_eq!(
                relay_invocation(&argv(&["agentdesktop", "--box-ssh-relay", listener, leg])),
                None,
                "{listener:?}"
            );
        }
    }

    #[test]
    fn the_relay_connector_refuses_a_leg_with_whitespace_or_control_characters_for_the_boxs_gateway_too()
     {
        for leg in ["a b", "a\tb", "a\nb", "a\r\nHost: x", "a\0b", ""] {
            assert_eq!(
                relay_invocation(&argv(&[
                    "agentdesktop",
                    "--box-ssh-relay",
                    "10.0.2.2:51834",
                    leg
                ])),
                None,
                "{leg:?}"
            );
        }
    }

    /// A one-shot listener that answers the first request with `answer` and
    /// returns what it read.
    fn answering_listener(
        answer: &'static [u8],
    ) -> (std::net::SocketAddr, std::thread::JoinHandle<Vec<u8>>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let served = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut seen = Vec::new();
            let mut byte = [0u8; 1];
            while !seen.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap() == 1 {
                seen.push(byte[0]);
            }
            if answer.is_empty() {
                return seen;
            }
            stream.write_all(answer).unwrap();
            // The leg's first bytes, right behind the head.
            let mut rest = [0u8; 4];
            if stream.read_exact(&mut rest).is_ok() {
                seen.extend_from_slice(&rest);
            }
            seen
        });
        (address, served)
    }

    #[test]
    fn the_relay_connector_sends_the_leg_request_and_keeps_the_stream_after_200() {
        use std::io::{Read, Write};
        let leg = "ssh-leg-1.agentdesktop.invalid:22";
        let (address, served) = answering_listener(b"HTTP/1.1 200 OK\r\n\r\nSSH-2.0-stand-in\r\n");
        let mut stream = open_relay_leg(address, leg).unwrap();
        // Nothing of the leg's stream was consumed with the head.
        let mut banner = [0u8; 18];
        stream.read_exact(&mut banner).unwrap();
        assert_eq!(&banner, b"SSH-2.0-stand-in\r\n");
        stream.write_all(b"\0\x01\r\n").unwrap();
        let seen = served.join().unwrap();
        let mut expected = relay_leg_request(leg).into_bytes();
        expected.extend_from_slice(b"\0\x01\r\n");
        assert_eq!(seen, expected);
    }

    #[test]
    fn a_listener_that_accepts_and_never_answers_is_an_error_after_the_wait() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let held = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            std::thread::sleep(std::time::Duration::from_secs(3));
            drop(stream);
        });
        let started = std::time::Instant::now();
        let error = open_relay_leg_within(
            address,
            "ssh-leg-0.agentdesktop.invalid:22",
            std::time::Duration::from_millis(300),
        )
        .unwrap_err();
        assert!(error.contains("did not answer"), "{error}");
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        held.join().unwrap();
    }

    #[test]
    fn the_relay_connector_shows_the_message_of_a_refusal_from_the_relay() {
        let (address, _served) = answering_listener(
            b"HTTP/1.1 502 Bad Gateway\r\ncontent-type: application/json\r\ncontent-length: 99\r\n\r\n{\"error\":{\"code\":\"ssh_leg_unreachable\",\"message\":\"cannot connect to h:22: no such host here\"}}     ",
        );
        let error = open_relay_leg(address, "ssh-leg-0.agentdesktop.invalid:22").unwrap_err();
        assert!(error.contains("HTTP/1.1 502"), "{error}");
        assert!(
            error.ends_with(": cannot connect to h:22: no such host here"),
            "{error}"
        );
    }

    #[test]
    fn the_relay_connector_reports_a_refusal_with_the_listeners_answer() {
        let (address, _served) = answering_listener(
            b"HTTP/1.1 403 Forbidden\r\ncontent-type: application/json\r\ncontent-length: 18\r\n\r\n{\"code\":\"no such\"}",
        );
        let error = open_relay_leg(address, "ssh-leg-7.agentdesktop.invalid:22").unwrap_err();
        assert!(error.contains("HTTP/1.1 403 Forbidden"), "{error}");
        assert!(error.contains("no such"), "{error}");

        let (address, _served) = answering_listener(b"");
        let error = open_relay_leg(address, "ssh-leg-0.agentdesktop.invalid:22").unwrap_err();
        assert!(error.contains("without an answer"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn the_pump_passes_binary_data_through_unchanged() {
        let data: Vec<u8> = (0..=255u8).cycle().take(70_000).collect();
        let mut out = Vec::new();
        pump(&mut data.as_slice(), &mut out).unwrap();
        assert_eq!(out, data);
    }
}
