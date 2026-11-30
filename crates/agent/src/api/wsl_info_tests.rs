//! `daemon-info` and the WSL distros the daemon scans.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentdesktop_core::model::{ContainmentInfo, DaemonInfo, DaemonScope, Discovery};
use axum::extract::State;

use crate::launch::wrap::ViolationLedger;
use crate::launch::wsl_scan::{WslProgramFacts, WslScanRecord, WslViolation};

const CONFIG: &str = concat!(
    "containment:\n  programs:\n    claudeCode:\n      linuxExecutable: /opt/anthropic/claude-code/claude\n",
    "      executable: 'C:\\Program Files\\Anthropic\\ClaudeCode\\claude.exe'\n",
);

fn state(ledger: Option<Arc<Mutex<ViolationLedger>>>, containment: bool) -> super::AppState {
    let (_, discovery) = tokio::sync::watch::channel(Arc::new(Discovery {
        agents: vec![],
        model_runtimes: vec![],
    }));
    super::AppState {
        config: agentdesktop_core::config::parse_daemon(CONFIG).unwrap(),
        daemon_info: DaemonInfo {
            version: "test".into(),
            scope: DaemonScope::User,
            config_path: String::new(),
            state_directory: String::new(),
            inventory_interval: Duration::from_secs(60),
            controller: None,
            llm_proxy: None,
            usage_receiver: None,
            containment: containment.then(|| ContainmentInfo {
                executor: "wxc-exec.exe".into(),
                engine: "mxc".to_owned(),
                available: true,
                error: None,
                managed_settings_source: None,
                managed_hooks_locked: false,
                managed_mcp_locked: false,
                managed_settings_error: None,
                programs: BTreeMap::new(),
                wsl_distros: BTreeMap::new(),
            }),
        },
        discovery,
        enrollment: crate::enrollment::EnrollmentState::new(false),
        controller_status: None,
        state_dir: std::env::temp_dir(),
        oidc_callback_listen: None,
        telemetry: None,
        logout: None,
        usage: None,
        programs: None,
        violation_ledger: ledger,
    }
}

fn scanned_ledger() -> Arc<Mutex<ViolationLedger>> {
    let mut ledger = ViolationLedger::new();
    ledger.record_wsl_scan(
        "Ubuntu-24.04",
        WslScanRecord {
            wsl_version: 2,
            scanner: agentdesktop_core::model::WslScannerState::Ok,
            error: None,
            agentdesktop_version: Some("0.9.0".to_owned()),
            programs: BTreeMap::from([(
                "claude-code".to_owned(),
                WslProgramFacts {
                    watched: true,
                    paths: vec![],
                    launcher_present: None,
                    launcher_names_executable: None,
                },
            )]),
            violations: vec![WslViolation {
                program: "claude-code".to_owned(),
                pid: 10,
                start_ticks: 100,
                uid: 1000,
            }],
        },
        1_700_000_000,
    );
    Arc::new(Mutex::new(ledger))
}

async fn containment_json(state: super::AppState) -> serde_json::Value {
    let info = super::daemon_info(State(state)).await.0;
    serde_json::to_value(info).unwrap()["containment"].clone()
}

#[tokio::test]
async fn daemon_info_reports_the_wsl_distros_after_a_scan() {
    let containment = containment_json(state(Some(scanned_ledger()), true)).await;
    let ubuntu = &containment["wslDistros"]["Ubuntu-24.04"];
    assert_eq!(ubuntu["wslVersion"], 2);
    assert_eq!(ubuntu["scannedAtUnixSeconds"], 1_700_000_000u64);
    assert_eq!(ubuntu["scanner"], "ok");
    assert_eq!(ubuntu["agentdesktopVersion"], "0.9.0");
    assert_eq!(ubuntu["programs"]["claude-code"]["watched"], true);
    assert_eq!(ubuntu["programs"]["claude-code"]["violations"], 1);
}

#[tokio::test]
async fn the_programs_of_daemon_info_keep_their_windows_meaning_whatever_the_distros_report() {
    let with_scan = containment_json(state(Some(scanned_ledger()), true)).await;
    let without_scan = containment_json(state(
        Some(Arc::new(Mutex::new(ViolationLedger::new()))),
        true,
    ))
    .await;
    assert_eq!(with_scan["programs"], without_scan["programs"]);
    let claude = &with_scan["programs"]["claude-code"];
    assert_eq!(claude["mode"], "wrap");
    assert_eq!(claude["violations"], 0);
    assert!(claude.get("lastViolationUnixSeconds").is_none(), "{claude}");
}

#[tokio::test]
async fn daemon_info_has_no_wsl_distros_before_a_scan_or_without_a_ledger() {
    for ledger in [Some(Arc::new(Mutex::new(ViolationLedger::new()))), None] {
        let containment = containment_json(state(ledger, true)).await;
        assert!(
            containment.get("wslDistros").is_none(),
            "an empty result is not serialized: {containment}"
        );
        assert_eq!(containment["engine"], "mxc");
    }
}

#[tokio::test]
async fn daemon_info_without_containment_has_no_wsl_distros_either() {
    let containment = containment_json(state(Some(scanned_ledger()), false)).await;
    assert!(containment.is_null(), "{containment}");
}
