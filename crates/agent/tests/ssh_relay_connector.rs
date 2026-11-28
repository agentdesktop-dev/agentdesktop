//! The ssh connector of a box in a distro, as the box's ssh runs it: the
//! agentdesktop executable started as `--box-ssh-relay <listener> <leg>`
//! joins its standard input and output to the leg the launch's relay opens
//! with a `CONNECT`. On Linux it must work the way it does on Windows.
#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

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

    let mut banner = String::new();
    from_leg.read_line(&mut banner).unwrap();
    assert_eq!(
        banner, "SSH-2.0-stand-in\r\n",
        "nothing of the head may come out"
    );
    to_leg.write_all(b"\0\x01 binary \xff\n").unwrap();
    to_leg.flush().unwrap();
    let mut echoed = Vec::new();
    from_leg.read_until(b'\n', &mut echoed).unwrap();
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
    let head = String::from_utf8(stand_in.join().unwrap()).unwrap();
    assert_eq!(
        head,
        format!("CONNECT {leg} HTTP/1.1\r\nHost: {leg}\r\n\r\n")
    );
}

#[test]
fn the_connector_refuses_a_listener_that_is_not_loopback_or_the_boxs_gateway() {
    // Never reaches the network: the address is refused before any connect.
    let output = Command::new(env!("CARGO_BIN_EXE_agentdesktop-headless"))
        .args([
            "--box-ssh-relay",
            "10.0.2.3:1",
            "ssh-leg-0.agentdesktop.invalid:22",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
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
