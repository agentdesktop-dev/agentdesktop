//! The ssh connector of a box in a distro, as the box's ssh runs it: the
//! agentdesktop executable started as `--box-ssh-relay <listener> <leg>`
//! joins its standard input and output to the leg the launch's relay opens
//! with a `CONNECT`. On Linux it must work the way it does on Windows.
#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// The longest any step of these tests may take; a step that takes longer
/// fails the test instead of holding it.
const STEP: Duration = Duration::from_secs(20);

/// Runs `work` on a thread of its own and returns its result, or fails the
/// test after [`STEP`]. A blocked read is released when the test's child is
/// killed on the way out.
fn within<T: Send + 'static>(what: &str, work: impl FnOnce() -> T + Send + 'static) -> T {
    let (done, result) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = done.send(work());
    });
    result
        .recv_timeout(STEP)
        .unwrap_or_else(|_| panic!("{what} did not happen within {STEP:?}"))
}

/// The output of a connector run with `args`, killed after [`STEP`].
fn run_connector(args: &[&str]) -> std::process::Output {
    let child = Command::new(env!("CARGO_BIN_EXE_agentdesktop-headless"))
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id();
    let (done, result) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = done.send(child.wait_with_output());
    });
    match result.recv_timeout(STEP) {
        Ok(output) => output.unwrap(),
        Err(_) => {
            // SAFETY: kill on the pid of our own child, which has not been
            // reaped (its wait is still pending).
            unsafe { libc::kill(pid as i32, libc::SIGKILL) };
            panic!("the connector did not end within {STEP:?}");
        }
    }
}

/// Kills the child when the test ends, however it ends.
struct Killed(Child);

impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn the_connector_asks_for_the_leg_and_passes_bytes_both_ways_until_stdin_ends() {
    let leg = "ssh-leg-1.agentdesktop.invalid:22";
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let stand_in = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if stream.read(&mut byte).unwrap() == 0 {
                return head;
            }
            head.push(byte[0]);
        }
        stream
            .write_all(b"HTTP/1.1 200 OK\r\n\r\nSSH-2.0-stand-in\r\n")
            .unwrap();
        // Echo until the connector half-closes.
        let mut buffer = [0u8; 256];
        loop {
            match stream.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(n) => stream.write_all(&buffer[..n]).unwrap(),
            }
        }
        head
    });

    let mut connector = Killed(
        Command::new(env!("CARGO_BIN_EXE_agentdesktop-headless"))
            .args(["--box-ssh-relay", &address.to_string(), leg])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut to_leg = connector.0.stdin.take().unwrap();
    let mut from_leg = BufReader::new(connector.0.stdout.take().unwrap());

    let (banner, from_leg) = within("the banner", move || {
        let mut banner = String::new();
        from_leg.read_line(&mut banner).unwrap();
        (banner, from_leg)
    });
    let mut from_leg = from_leg;
    assert_eq!(
        banner, "SSH-2.0-stand-in\r\n",
        "nothing of the head may come out"
    );
    to_leg.write_all(b"\0\x01 binary \xff\n").unwrap();
    to_leg.flush().unwrap();
    let echoed = within("the echo", move || {
        let mut echoed = Vec::new();
        from_leg.read_until(b'\n', &mut echoed).unwrap();
        echoed
    });
    assert_eq!(echoed, b"\0\x01 binary \xff\n");
    drop(to_leg);

    let end = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(status) = connector.0.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < end,
            "the connector did not end after its input did"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(status.code(), Some(0));
    let head = String::from_utf8(within("the stand-in's end", move || {
        stand_in.join().unwrap()
    }))
    .unwrap();
    assert_eq!(
        head,
        format!("CONNECT {leg} HTTP/1.1\r\nHost: {leg}\r\n\r\n")
    );
}

#[test]
fn the_connector_refuses_a_listener_that_is_not_loopback_or_the_boxs_gateway() {
    // Never reaches the network: the address is refused before any connect.
    let output = run_connector(&[
        "--box-ssh-relay",
        "10.0.2.3:1",
        "ssh-leg-0.agentdesktop.invalid:22",
    ]);
    assert!(!output.status.success());
    // It is not the connector (which would try to connect and say so).
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("cannot connect the launch listener"),
        "{stderr}"
    );
    // The connector's own refusal of the listener, not another error.
    assert_eq!(output.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains("--box-ssh-relay takes a listener") && stderr.contains("refused"),
        "{stderr}"
    );
    assert!(output.stdout.is_empty());
}

#[test]
fn the_connector_refuses_another_port_than_22_without_connecting() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let output = run_connector(&[
        "--box-ssh-relay",
        &address.to_string(),
        "ssh-leg-0.agentdesktop.invalid:2222",
    ]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(255), "{stderr}");
    assert!(
        stderr.contains("port 22 only") && stderr.contains("port 2222 was asked for"),
        "{stderr}"
    );
    assert!(listener.accept().is_err(), "the connector connected");
}

#[test]
fn the_socket_connector_of_a_linux_box_refuses_another_port_than_22() {
    let dir = std::env::temp_dir().join(format!("connector-port-{}", std::process::id()));
    let socket = dir.join("leg-0.sock");
    let output = run_connector(&["--box-ssh-connect", socket.to_str().unwrap(), "2222"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(255), "{stderr}");
    assert!(
        stderr.contains("port 22 only") && stderr.contains("port 2222 was asked for"),
        "{stderr}"
    );
    // Refused before it tried the socket.
    assert!(!stderr.contains("cannot connect"), "{stderr}");
}
