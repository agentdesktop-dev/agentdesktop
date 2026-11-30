//! MXC engine: request generation for the Windows process container and,
//! on a POSIX host, the bubblewrap backend.

use std::net::SocketAddr;

use anyhow::{Context, Result, bail};
use serde::Serialize;

use super::Engine;
use crate::launch::plan::{ConsolePlan, LaunchPlan, PathStyle};
use crate::launch::win;

/// MXC sandbox engine.
pub(crate) struct MxcEngine;

impl Engine for MxcEngine {
    fn name(&self) -> &'static str {
        "mxc"
    }

    fn container_id(&self, launch_id: &str) -> String {
        format!("agentdesktop-{}", launch_id)
    }

    fn box_relay(&self, style: PathStyle, host_relay: SocketAddr) -> SocketAddr {
        match style {
            // The process container shares host loopback.
            PathStyle::Windows => host_relay,
            // A bubblewrap box has a private network; the host is its gateway.
            PathStyle::Posix => SocketAddr::new(
                crate::llm_proxy::BUBBLEWRAP_HOST_GATEWAY
                    .parse()
                    .expect("the gateway constant is an IP address"),
                host_relay.port(),
            ),
        }
    }

    fn request(&self, plan: &LaunchPlan, launch_id: &str) -> Result<Vec<u8>> {
        match plan.style {
            // Without its listener a `gateway` box would get a request with
            // no proxy at all: an error, not a quieter box.
            PathStyle::Windows
                if plan.egress == agentdesktop_core::config::ContainmentEgress::Gateway
                    && plan.host_proxy.is_none() =>
            {
                bail!("a Windows launch under egress: gateway needs its relay listener")
            }
            PathStyle::Windows => serde_json::to_vec_pretty(&self.to_request(plan, launch_id)),
            PathStyle::Posix => {
                serde_json::to_vec_pretty(&self.to_bubblewrap_request(plan, launch_id)?)
            }
        }
        .context("encode MXC request")
    }
}

impl MxcEngine {
    /// Wraps a resolved plan in the MXC request envelope. Pure: the plan is
    /// final, nothing is read from the host.
    pub(crate) fn to_request(&self, plan: &LaunchPlan, launch_id: &str) -> MxcRequest {
        let cwd = win(&plan.cwd);
        let mut command_line = match plan.console {
            ConsolePlan::Window => format!(
                "cmd.exe /d /v:off /c start \"{}\" /WAIT /D \"{cwd}\" \"{}\"",
                plan.window_title,
                win(&plan.program)
            ),
            // Same-terminal hosting: no `start`, so the boxed program runs on
            // the executor's console (the client's) and cmd returns the
            // program's own exit code.
            ConsolePlan::Attach { .. } => {
                format!("cmd.exe /d /v:off /c \"\"{}\"", win(&plan.program))
            }
        };
        for arg in &plan.args {
            command_line.push(' ');
            command_line.push_str(arg);
        }
        if matches!(plan.console, ConsolePlan::Attach { .. }) {
            command_line.push('"');
        }
        MxcRequest {
            version: "1.0.0".into(),
            containment: "processcontainer".into(),
            container_id: self.container_id(launch_id),
            ui: MxcUi {
                disable: false,
                clipboard: "none".into(),
                injection: false,
            },
            process: MxcProcess {
                command_line,
                cwd,
                inherit_default_env: false,
                env: plan
                    .env
                    .iter()
                    .map(|(key, value)| format!("{key}={value}"))
                    .collect(),
            },
            filesystem: MxcFilesystem {
                readwrite_paths: plan.readwrite.iter().map(|path| win(path)).collect(),
                readonly_paths: plan.readonly.iter().map(|path| win(path)).collect(),
                denied_paths: plan.denied.iter().map(|path| win(path)).collect(),
            },
            network: MxcNetwork {
                egress: MxcEgress {
                    default: match plan.egress {
                        agentdesktop_core::config::ContainmentEgress::Allow => "allow".into(),
                        agentdesktop_core::config::ContainmentEgress::Deny
                        | agentdesktop_core::config::ContainmentEgress::Gateway => "deny".into(),
                    },
                },
                ingress: MxcIngress {
                    default: "allow".into(),
                    host_loopback: "allow".into(),
                },
            },
            // Under `gateway` the launch's listener is the box's one way
            // out: the executor admits that one loopback address and port
            // and nothing else, and sets the box's proxy variables to it.
            // The address must be the literal `127.0.0.1`.
            runtime_config: match (plan.egress, plan.host_proxy) {
                (agentdesktop_core::config::ContainmentEgress::Gateway, Some(relay)) => {
                    Some(MxcRuntimeConfig {
                        network_proxy: format!("http://{relay}"),
                    })
                }
                _ => None,
            },
        }
    }
}

impl MxcEngine {
    /// Wraps a resolved POSIX plan in the MXC request for the bubblewrap
    /// backend. The box gets a private network whose only destination is the
    /// relay, named as `runtimeConfig.networkProxy`; MXC points the box's
    /// proxy variables at it and drops everything else, so there is no
    /// "egress allow" form of this request.
    pub(crate) fn to_bubblewrap_request(
        &self,
        plan: &LaunchPlan,
        launch_id: &str,
    ) -> Result<BubblewrapRequest> {
        let Some(relay) = plan.host_proxy else {
            bail!("a bubblewrap launch needs the relay address");
        };
        if plan.egress == agentdesktop_core::config::ContainmentEgress::Allow {
            bail!(
                "daemon.containment.egress: allow is not available on this operating system: the box reaches the relay only"
            );
        }
        let render = |path: &std::path::PathBuf| plan.style.render(path);
        // `exec` so the program replaces the backend's `sh -c` shell and its
        // exit code is the box's.
        let mut command_line = format!("exec {}", crate::launch::sh_quote(&render(&plan.program)));
        for arg in &plan.args {
            command_line.push(' ');
            command_line.push_str(arg);
        }
        // The backend hands `env` to bwrap as `--setenv` arguments, readable
        // by every local user in `/proc/<pid>/cmdline`. The environment
        // carries the session pairing, so the box's shell reads it from the
        // plan's file instead; a missing file ends the shell before the
        // program starts.
        let env = match &plan.env_file {
            Some(file) => {
                command_line = format!(
                    ". {} && {command_line}",
                    crate::launch::sh_quote(&render(file))
                );
                Vec::new()
            }
            None => plan
                .env
                .iter()
                .map(|(key, value)| format!("{key}={value}"))
                .collect(),
        };
        Ok(BubblewrapRequest {
            version: "1.0.0".into(),
            containment: "bubblewrap".into(),
            container_id: self.container_id(launch_id),
            process: MxcProcess {
                command_line,
                cwd: render(&plan.cwd),
                inherit_default_env: false,
                env,
            },
            filesystem: MxcFilesystem {
                readwrite_paths: plan.readwrite.iter().map(render).collect(),
                readonly_paths: plan.readonly.iter().map(render).collect(),
                denied_paths: plan.denied.iter().map(render).collect(),
            },
            network: MxcNetwork {
                egress: MxcEgress {
                    default: "deny".into(),
                },
                ingress: MxcIngress {
                    default: "deny".into(),
                    host_loopback: "deny".into(),
                },
            },
            runtime_config: MxcRuntimeConfig {
                network_proxy: format!("http://{relay}"),
            },
        })
    }
}

/// Reads the executor's `--available-backends` answer: `Ok` when the
/// bubblewrap backend is there and can confine a box to its proxy
/// (`proxyEnforcement`); otherwise the reason, the backend's own warning when
/// it gives one (a missing `slirp4netns`, or user namespaces the host refuses).
#[cfg(any(test, target_os = "linux"))]
pub(crate) fn bubblewrap_ready(available_backends: &[u8]) -> Result<(), String> {
    backend_enforces_proxy(available_backends, "bubblewrap", "proxyEnforcement")
}

/// The Windows executor tier whose network shape (the box reaches only its
/// `networkProxy` on host loopback) the `gateway` launch relies on.
pub(crate) const WINDOWS_GATEWAY_TIER: &str = "base-container";
/// The probe that says the tier honours `hostLoopback: allow` next to the
/// proxy, which a `gateway` request sets.
pub(crate) const WINDOWS_GATEWAY_PROBE: &str = "baseContainerSupportsIngressHostLoopbackAllow";

/// Reads the Windows executor's `--probe` answer: `Ok` with the report's
/// `warnings` (they do not refuse the launch) when it runs boxes on the
/// `base-container` tier and that tier allows host loopback ingress;
/// otherwise the reason, naming what the executor reported.
pub(crate) fn windows_probe_allows_gateway(probe: &[u8]) -> Result<Vec<String>, String> {
    let report: serde_json::Value = serde_json::from_slice(probe)
        .map_err(|error| format!("the executor's probe report is not JSON: {error}"))?;
    match report.get("tier") {
        Some(serde_json::Value::String(tier)) if tier == WINDOWS_GATEWAY_TIER => {}
        Some(serde_json::Value::String(tier)) => {
            return Err(format!(
                "the executor reports tier {tier:?}; only {WINDOWS_GATEWAY_TIER:?} confines a box to its proxy"
            ));
        }
        Some(other) => {
            return Err(format!(
                "the executor reports a tier that is not a string: {other}"
            ));
        }
        None => return Err("the executor's probe report names no tier".to_owned()),
    }
    match report
        .get("probes")
        .and_then(|probes| probes.get(WINDOWS_GATEWAY_PROBE))
    {
        Some(serde_json::Value::Bool(true)) => Ok(report["warnings"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|warning| match warning {
                serde_json::Value::String(text) => text.clone(),
                other => other.to_string(),
            })
            .collect()),
        Some(found) => Err(format!(
            "the executor reports probes.{WINDOWS_GATEWAY_PROBE} = {found}"
        )),
        None => Err(format!(
            "the executor's probe report has no probes.{WINDOWS_GATEWAY_PROBE}"
        )),
    }
}

/// Reads the executor's `--available-backends` answer: `Ok` when `backend`
/// is there and reports `capability`; otherwise the reason, the backend's
/// own warnings when it gives some.
#[cfg(any(test, target_os = "linux"))]
pub(crate) fn backend_enforces_proxy(
    available_backends: &[u8],
    backend: &str,
    capability: &str,
) -> Result<(), String> {
    let backends: serde_json::Value = serde_json::from_slice(available_backends)
        .map_err(|error| format!("the executor's backend report is not JSON: {error}"))?;
    let Some(found) = backends
        .as_array()
        .into_iter()
        .flatten()
        .find(|entry| entry["backend"] == backend)
    else {
        return Err(format!(
            "the executor reports no {backend} backend on this host"
        ));
    };
    let enforces = found["capabilities"]
        .as_array()
        .is_some_and(|capabilities| capabilities.iter().any(|c| c == capability));
    if enforces {
        return Ok(());
    }
    let warnings: Vec<&str> = found["warnings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_str)
        .collect();
    Err(if warnings.is_empty() {
        format!("the {backend} backend cannot confine a box to the relay on this host")
    } else {
        warnings.join("; ")
    })
}

// No Debug: the request's environment carries the session pairing.
#[derive(Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct BubblewrapRequest {
    pub version: String,
    pub containment: String,
    pub container_id: String,
    pub process: MxcProcess,
    pub filesystem: MxcFilesystem,
    pub network: MxcNetwork,
    pub runtime_config: MxcRuntimeConfig,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MxcRuntimeConfig {
    /// The relay on host loopback: the box's only destination.
    pub network_proxy: String,
}

// No Debug: the request's environment carries the session pairing.
#[derive(Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MxcRequest {
    pub version: String,
    pub containment: String,
    pub container_id: String,
    pub ui: MxcUi,
    pub process: MxcProcess,
    pub filesystem: MxcFilesystem,
    pub network: MxcNetwork,
    /// Present under `egress: gateway`: the launch listener as the box's
    /// only way out. Absent otherwise, so the request bytes do not change.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime_config: Option<MxcRuntimeConfig>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MxcUi {
    pub disable: bool,
    pub clipboard: String,
    pub injection: bool,
}

// No Debug: the env list carries the session pairing.
#[derive(Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MxcProcess {
    pub command_line: String,
    pub cwd: String,
    pub inherit_default_env: bool,
    /// `KEY=VALUE` entries: MXC 1.0.0 rejects an object here (lab-verified).
    pub env: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub(crate) struct MxcFilesystem {
    #[serde(rename = "readwritePaths")]
    pub readwrite_paths: Vec<String>,
    #[serde(rename = "readonlyPaths")]
    pub readonly_paths: Vec<String>,
    #[serde(rename = "deniedPaths")]
    pub denied_paths: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub(crate) struct MxcNetwork {
    pub egress: MxcEgress,
    pub ingress: MxcIngress,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub(crate) struct MxcEgress {
    pub default: String,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MxcIngress {
    pub default: String,
    pub host_loopback: String,
}

/// Builds the MXC request from a launch input: the resolved plan through the
/// MXC envelope as one call.
#[cfg(test)]
pub(crate) fn build_request(input: &crate::launch::LaunchInput) -> MxcRequest {
    MxcEngine.to_request(
        &crate::launch::plan(input, &crate::launch::profile::CLAUDE_CODE),
        &input.launch_id,
    )
}
