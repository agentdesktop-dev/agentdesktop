//! Git over ssh in a WSL launch, the daemon's part: what the grant carries,
//! the legs of the relay entry, and the agent streams of the launch's
//! channel.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::channel::wire::LAUNCH;
use crate::channel::{Mux, Role, StreamKind};
use crate::launch::ssh::test_support::*;
use crate::launch::ssh::{RelayLegTarget, relay_leg_authority};
use crate::llm_proxy::REVOCATION_POLL;

const SECOND: Duration = Duration::from_secs(1);
const KEY_FIRST: &str = "SHA256:first";
const KEY_SECOND: &str = "SHA256:second";

/// A WSL daemon whose configuration has `ssh` (hosts, keys), under `egress`,
/// with the relay it opens entries on.
fn ssh_wsl_setup(
    egress: agentdesktop_core::config::ContainmentEgress,
    relay: &Arc<FakeRelay>,
    ssh: Option<(&[&str], &[&str])>,
) -> Setup {
    let base = ssh_setup(ssh);
    Setup {
        git: base.git,
        known_hosts: base.known_hosts,
        ..channel_setup(egress, relay)
    }
}

async fn granted(
    ssh: Option<(&[&str], &[&str])>,
) -> (Harness, Arc<FakeRelay>, WslLaunchGrant, String) {
    let relay = Arc::new(FakeRelay::new(Ok(relay_address())));
    let h = Harness::start(ssh_wsl_setup(
        agentdesktop_core::config::ContainmentEgress::Deny,
        &relay,
        ssh,
    ))
    .await;
    let (status, body) = h.wsl_launch(DISTRO, "claude-code").await;
    assert_eq!(status, 200, "{body}");
    let grant = serde_json::from_str(&body).unwrap();
    (h, relay, grant, body)
}

// --- The grant

#[tokio::test(start_paused = true)]
async fn the_grant_names_the_ssh_hosts_in_config_order_the_keys_as_configured_and_the_seeds_of_those_hosts()
 {
    let (_h, _relay, grant, _body) =
        granted(Some((&[SSH_HOST_B, SSH_HOST_A], &[KEY_FIRST, KEY_SECOND]))).await;
    assert_eq!(grant.ssh_hosts, vec![SSH_HOST_B, SSH_HOST_A]);
    assert_eq!(
        grant.ssh_keys,
        Some(vec![KEY_FIRST.to_owned(), KEY_SECOND.to_owned()])
    );
    // The seed of the https-only host is not the box's business.
    let mut seeds = grant.ssh_known_hosts.clone();
    seeds.sort();
    let mut expected = vec![SEED_A.to_owned(), SEED_B.to_owned()];
    expected.sort();
    assert_eq!(seeds, expected);
}

#[tokio::test(start_paused = true)]
async fn the_grant_carries_the_keys_verbatim_for_the_wildcard_the_empty_list_and_a_mix() {
    for keys in [
        vec!["*"],
        vec![],
        vec![KEY_FIRST, "*"],
        vec![KEY_SECOND, KEY_FIRST],
    ] {
        let (_h, _relay, grant, body) = granted(Some((&[SSH_HOST_A], &keys))).await;
        let expected: Vec<String> = keys.iter().map(|key| (*key).to_owned()).collect();
        assert_eq!(grant.ssh_keys, Some(expected), "{keys:?}: {body}");
    }
}

#[tokio::test(start_paused = true)]
async fn without_ssh_hosts_the_grant_has_none_of_the_ssh_fields() {
    for ssh in [None, Some((&[][..], &[KEY_FIRST][..]))] {
        let (_h, _relay, grant, body) = granted(ssh).await;
        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        for field in ["sshHosts", "sshKeys", "sshKnownHosts"] {
            assert!(json.get(field).is_none(), "{field}: {body}");
        }
        assert!(grant.ssh_hosts.is_empty() && grant.ssh_keys.is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn the_grant_carries_no_private_key_material() {
    let (h, _relay, _grant, body) = granted(Some((&[SSH_HOST_A], &["*"]))).await;
    let json: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(
        json.get("sshKeys").is_some(),
        "the ssh setup is carried: {body}"
    );
    let mut names: Vec<&String> = json.as_object().unwrap().keys().collect();
    names.sort();
    let allowed = [
        "channel",
        "egress",
        "executor",
        "gitAllow",
        "launchId",
        "managedOnly",
        "model",
        "linuxExecutable",
        "pairing",
        "program",
        "relay",
        "sessionId",
        "sshHosts",
        "sshKeys",
        "sshKnownHosts",
    ];
    for name in names {
        assert!(allowed.contains(&name.as_str()), "unexpected field {name}");
    }
    assert!(!body.contains("PRIVATE KEY"), "{body}");
    // The only key material the daemon holds for ssh is the Windows agent's:
    // it was never asked for anything while the grant was made.
    assert_eq!(h.fake_wsl().agent.calls(), 0);
}

// --- The legs of the entry

#[tokio::test(start_paused = true)]
async fn the_relay_entry_gets_its_legs_from_the_same_snapshot_as_the_grant() {
    for egress in channel_egresses() {
        let relay = Arc::new(FakeRelay::new(Ok(relay_address())));
        let h = Harness::start(ssh_wsl_setup(
            egress,
            &relay,
            Some((&[SSH_HOST_A, SSH_HOST_B], &["*"])),
        ))
        .await;
        let grant = h.wsl_grant().await;
        let entries = relay.entries.lock().unwrap();
        assert_eq!(entries.len(), 1, "{egress:?}");
        let legs = entries[0]
            .1
            .ssh_legs
            .as_ref()
            .unwrap_or_else(|| panic!("{egress:?}: the entry has no legs"));
        assert_eq!(legs.hosts(), grant.ssh_hosts.as_slice(), "{egress:?}");
        assert_eq!(legs.target(&relay_leg_authority(1)), RelayLegTarget::Leg(1));
        assert_eq!(
            legs.target(&relay_leg_authority(2)),
            RelayLegTarget::Unknown
        );
        assert!(format!("{legs:?}").contains(&grant.launch_id), "{egress:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn without_ssh_hosts_the_relay_entry_has_no_legs() {
    for ssh in [None, Some((&[][..], &["*"][..]))] {
        let (_h, relay, _grant, _body) = granted(ssh).await;
        assert!(relay.entries.lock().unwrap()[0].1.ssh_legs.is_none());
    }
}

// --- The agent streams of the channel

/// A helper end and the daemon end of a launch's channel, the daemon end
/// served by the streams the launch handed over.
async fn helper_on(h: &Harness) -> Arc<Mux> {
    let streams = h.fake_wsl().channels.lock().unwrap()[0].streams.clone();
    let (a, b) = tokio::io::duplex(1 << 20);
    let helper = Arc::new(Mux::start(a, Role::Helper, LAUNCH));
    let daemon = Mux::start(b, Role::Daemon, LAUNCH);
    tokio::spawn(async move {
        while let Some((kind, stream)) = daemon.accept().await {
            streams.serve(kind, stream);
        }
    });
    tokio::time::timeout(5 * SECOND, helper.ready())
        .await
        .expect("no HELLO")
        .expect("the channel ended");
    helper
}

async fn frame_from(stream: &mut (impl AsyncReadExt + Unpin)) -> Option<Vec<u8>> {
    let mut header = [0u8; 4];
    tokio::time::timeout(5 * SECOND, stream.read_exact(&mut header))
        .await
        .ok()?
        .ok()?;
    let mut out = header.to_vec();
    out.resize(4 + u32::from_be_bytes(header) as usize, 0);
    stream.read_exact(&mut out[4..]).await.ok()?;
    Some(out)
}

#[tokio::test(start_paused = true)]
async fn the_launchs_channel_serves_agent_streams_under_the_keys_the_configuration_names() {
    let allowed = fingerprint(&key(2));
    let (h, _relay, _grant, _body) = granted(Some((&[SSH_HOST_A], &[allowed.as_str()]))).await;
    h.fake_wsl()
        .agent
        .set_keys(&[(key(1), "a"), (key(2), "b"), (key(3), "c")]);
    let helper = helper_on(&h).await;
    let mut stream = helper.open(StreamKind::Agent).unwrap();

    stream.write_all(&list_request()).await.unwrap();
    let reply = frame_from(&mut stream)
        .await
        .expect("no answer to the list");
    let keys: Vec<Vec<u8>> = parse_identities(&reply)
        .unwrap()
        .into_iter()
        .map(|(blob, _)| blob)
        .collect();
    assert_eq!(keys, vec![key(2)]);

    stream.write_all(&sign_request(&key(1))).await.unwrap();
    assert_eq!(frame_from(&mut stream).await.as_deref(), Some(&FAILURE[..]));
    assert!(h.fake_wsl().agent.signed().is_empty());
}

#[tokio::test(start_paused = true)]
async fn the_channel_of_a_launch_without_ssh_hosts_refuses_agent_streams() {
    let (h, _relay, _grant, _body) = granted(None).await;
    h.fake_wsl().agent.set_keys(&[(key(1), "a")]);
    let helper = helper_on(&h).await;
    let mut stream = helper.open(StreamKind::Agent).unwrap();
    let _ = stream.write_all(&list_request()).await;
    assert_eq!(frame_from(&mut stream).await, None);
    assert_eq!(h.fake_wsl().agent.calls(), 0);
}

#[tokio::test(start_paused = true)]
async fn the_agent_streams_of_a_launch_end_when_its_session_is_revoked() {
    let (h, _relay, grant, _body) = granted(Some((&[SSH_HOST_A], &["*"]))).await;
    h.fake_wsl().agent.set_keys(&[(key(1), "a")]);
    let helper = helper_on(&h).await;
    let mut stream = helper.open(StreamKind::Agent).unwrap();
    stream.write_all(&list_request()).await.unwrap();
    assert!(
        frame_from(&mut stream).await.is_some(),
        "the stream was not served"
    );

    assert!(h.sessions.revoke(&grant.session_id));
    let revoked_at = tokio::time::Instant::now();
    let mut rest = Vec::new();
    let ended = tokio::time::timeout(5 * SECOND, stream.read_to_end(&mut rest)).await;
    assert!(ended.is_ok(), "the stream outlived the session");
    assert!(revoked_at.elapsed() <= REVOCATION_POLL + SECOND);
    assert!(rest.is_empty());
}
