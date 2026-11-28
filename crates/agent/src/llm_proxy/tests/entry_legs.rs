//! The ssh legs of a WSL launch's relay entry: a box's `CONNECT` for a
//! reserved leg name arrives as a stream of the launch's channel, is dialled
//! by the daemon to the host of that leg only, and counts against the leg's
//! own budget. Legs work under `deny` and under `gateway`, and a leg is
//! never sent to the egress gateway.

use super::*;

/// An entry with legs for `hosts`, a stand-in ssh host behind them (it
/// greets, then echoes), and the entry reached through a TCP front.
struct LegEntry {
    proxy: SocketAddr,
    session: sessions::Session,
    sessions: SessionRegistry,
    dialled: Arc<std::sync::atomic::AtomicUsize>,
    gateway: Option<GatewayStub>,
    _front: tokio::task::JoinHandle<anyhow::Result<()>>,
    _dir: tempfile::TempDir,
}

async fn leg_entry(hosts: &[&str], gateway: bool) -> LegEntry {
    let (upstream, _seen, _upstream_task) = recording_upstream().await;
    let (mut listeners, session, dir) = listeners_for(upstream).await;
    let stub = if gateway {
        Some(gateway_stub(vec![StubReply::Tunnel]).await)
    } else {
        None
    };
    listeners.config.egress = stub.as_ref().map(|stub| EgressGateway {
        proxy: url::Url::parse(&format!("http://{}/", stub.address)).unwrap(),
    });
    let stand_in = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = stand_in.local_addr().unwrap().port();
    let dialled = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = dialled.clone();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = stand_in.accept().await.unwrap();
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::spawn(async move {
                let _ = socket.write_all(STAND_IN_BANNER).await;
                let (mut read, mut write) = socket.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    let legs = crate::launch::ssh::RelaySshLegs::with_port(
        hosts.iter().map(|host| (*host).to_owned()).collect(),
        "00c0ffee00c0ffee".to_owned(),
        port,
    );
    let spec = ListenerSpec {
        ssh_legs: Some(Arc::new(legs)),
        ..entry_spec()
    };
    let entry = listeners.relay_entry(&session.id, spec).unwrap();
    let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = front.local_addr().unwrap();
    LegEntry {
        proxy,
        sessions: listeners.config.sessions.clone(),
        session,
        dialled,
        gateway: stub,
        _front: serve_entry_on(front, entry),
        _dir: dir,
    }
}

impl LegEntry {
    fn dialled(&self) -> usize {
        self.dialled.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// A stream through leg `index`: its `200` and the stand-in's banner
    /// read.
    async fn open_leg(&self, index: usize) -> TcpStream {
        let mut stream = TcpStream::connect(self.proxy).await.unwrap();
        let target = crate::launch::ssh::relay_leg_authority(index);
        stream
            .write_all(connect_request(&target, "").as_bytes())
            .await
            .unwrap();
        let head = tokio::time::timeout(Duration::from_secs(5), read_head_bytes(&mut stream))
            .await
            .expect("no response in time")
            .expect("the connection was closed");
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        let mut banner = vec![0u8; STAND_IN_BANNER.len()];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut banner))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(banner, STAND_IN_BANNER);
        stream
    }

    fn assert_gateway_untouched(&self) {
        if let Some(stub) = &self.gateway {
            assert_eq!(
                stub.connections.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "a leg was sent to the egress gateway"
            );
        }
    }
}

#[tokio::test]
async fn a_leg_through_the_entry_is_pumped_to_the_ssh_host_under_deny_and_under_gateway() {
    for gateway in [false, true] {
        tokio::time::timeout(Duration::from_secs(20), async {
            let entry = leg_entry(&["127.0.0.1"], gateway).await;
            let mut stream = entry.open_leg(0).await;
            echo_through(&mut stream, b"\0\x01\r\n\xff binary").await;
            assert_eq!(entry.dialled(), 1, "gateway: {gateway}");
            entry.assert_gateway_untouched();
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn a_name_that_is_not_exactly_a_configured_leg_is_refused_with_403_and_dials_nothing() {
    for gateway in [false, true] {
        tokio::time::timeout(Duration::from_secs(30), async {
            let entry = leg_entry(&["127.0.0.1", "localhost"], gateway).await;
            for target in [
                // One past the last leg.
                "ssh-leg-2.agentdesktop.invalid:22",
                "ssh-leg-00.agentdesktop.invalid:22",
                "ssh-leg-+0.agentdesktop.invalid:22",
                "ssh-leg-18446744073709551616.agentdesktop.invalid:22",
                // Another case.
                "SSH-LEG-0.agentdesktop.invalid:22",
                "Ssh-Leg-1.agentdesktop.invalid:22",
                "ssh-leg-0.AGENTDESKTOP.INVALID:22",
                // Another port.
                "ssh-leg-0.agentdesktop.invalid:23",
                "ssh-leg-0.agentdesktop.invalid:2222",
                "ssh-leg-1.agentdesktop.invalid:80",
                // A trailing dot.
                "ssh-leg-0.agentdesktop.invalid.:22",
            ] {
                let (status, text) = raw_http(entry.proxy, connect_request(target, "")).await;
                assert_eq!(status, 403, "{target}: {text}");
                assert!(text.contains("ssh_leg_unknown"), "{target}: {text}");
            }
            // None of these went to the gateway. A name with a suffix is an
            // ordinary name: refused under deny and, under gateway, left to
            // the gateway; it is never the leg.
            entry.assert_gateway_untouched();
            for target in ["ssh-leg-0.agentdesktop.invalid.example.com:22"] {
                let (status, text) = raw_http(entry.proxy, connect_request(target, "")).await;
                if !gateway {
                    assert_eq!(status, 403, "{target}: {text}");
                }
            }
            assert_eq!(entry.dialled(), 0, "gateway: {gateway}");
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn the_ninth_connection_to_a_leg_is_refused_and_each_leg_has_its_own_budget() {
    use crate::launch::ssh::MAX_LEG_CONNECTIONS;
    for gateway in [false, true] {
        tokio::time::timeout(Duration::from_secs(60), async {
            let entry = leg_entry(&["127.0.0.1", "localhost"], gateway).await;
            let mut open = Vec::new();
            for index in 0..MAX_LEG_CONNECTIONS {
                open.push(entry.open_leg(0).await);
                assert_eq!(entry.dialled(), index + 1);
            }
            let target = crate::launch::ssh::relay_leg_authority(0);
            let (status, text) = raw_http(entry.proxy, connect_request(&target, "")).await;
            assert_eq!(status, 429, "gateway {gateway}: {text}");
            assert!(text.contains("ssh_leg_over_cap"), "{text}");
            assert_eq!(entry.dialled(), MAX_LEG_CONNECTIONS);
            // The other leg is not held up by it.
            let _other = entry.open_leg(1).await;
            // A closed leg connection frees its place.
            drop(open.pop());
            let mut reopened = false;
            for _ in 0..100 {
                let mut stream = TcpStream::connect(entry.proxy).await.unwrap();
                stream
                    .write_all(connect_request(&target, "").as_bytes())
                    .await
                    .unwrap();
                let head = read_head_bytes(&mut stream).await.unwrap_or_default();
                if head.starts_with("HTTP/1.1 200") {
                    reopened = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(reopened, "a place came free");
            entry.assert_gateway_untouched();
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn revoking_the_session_ends_a_leg_through_the_entry() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let entry = leg_entry(&["127.0.0.1"], false).await;
        let mut stream = entry.open_leg(0).await;
        entry.sessions.revoke(&entry.session.id);
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut rest))
            .await
            .expect("the leg ends with its session")
            .ok();
        assert!(rest.is_empty(), "{rest:?}");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn the_connector_of_the_box_gets_its_leg_from_the_entry() {
    let entry = leg_entry(&["127.0.0.1"], false).await;
    let address = entry.proxy;
    let leg = crate::launch::ssh::relay_leg_authority(0);
    let banner = tokio::task::spawn_blocking(move || {
        use std::io::Read;
        let mut stream = crate::launch::git_ssh::open_relay_leg(address, &leg)?;
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(|error| error.to_string())?;
        let mut banner = vec![0u8; STAND_IN_BANNER.len()];
        stream
            .read_exact(&mut banner)
            .map_err(|error| error.to_string())?;
        Ok::<_, String>(banner)
    })
    .await
    .unwrap();
    assert_eq!(banner.unwrap(), STAND_IN_BANNER);
    assert_eq!(entry.dialled(), 1);
}

#[tokio::test]
async fn a_leg_whose_host_cannot_be_reached_is_refused_with_the_reason_and_logged_as_failed() {
    let (logs, _guard) = capture_logs();
    tokio::time::timeout(Duration::from_secs(30), async {
        // A name under .invalid never resolves.
        let entry = leg_entry(&["unreachable.agentdesktop-test.invalid"], false).await;
        let mut stream = TcpStream::connect(entry.proxy).await.unwrap();
        let target = crate::launch::ssh::relay_leg_authority(0);
        stream
            .write_all(connect_request(&target, "Connection: close\r\n").as_bytes())
            .await
            .unwrap();
        let mut answer = Vec::new();
        let _ =
            tokio::time::timeout(Duration::from_secs(20), stream.read_to_end(&mut answer)).await;
        let answer = String::from_utf8_lossy(&answer);
        assert!(answer.starts_with("HTTP/1.1 502"), "{answer}");
        assert!(answer.contains("ssh_leg_unreachable"), "{answer}");
        assert!(
            answer.contains("unreachable.agentdesktop-test.invalid:22"),
            "{answer}"
        );
        assert!(
            answer.contains("resolved where the agentdesktop daemon runs"),
            "{answer}"
        );
        let line = logs
            .text()
            .lines()
            .find(|line| line.contains("ssh leg connection"))
            .map(str::to_owned)
            .expect("no leg line");
        assert_eq!(log_field(&line, "outcome"), "failed", "{line}");
        assert!(!log_field(&line, "reason").is_empty(), "{line}");
        assert_eq!(entry.dialled(), 0);
    })
    .await
    .unwrap();
}
