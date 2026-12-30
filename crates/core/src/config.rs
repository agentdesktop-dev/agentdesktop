//! Agentdesktop daemon and controller-managed configuration.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::Context;
use serde::{Deserialize, Serialize};
use url::Url;

/// Configuration for an Agentdesktop daemon.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DaemonConfig {
    /// Local daemon startup settings. Not accepted in controller-delivered policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon: Option<DaemonStartupConfig>,
    /// Controller connection settings. Omit this field to run without fleet management.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller: Option<ControllerConnectionConfig>,
    /// LLM gateway used by managed developer tools.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llm_gateway: Option<LlmGatewayConfig>,
    /// Local execution sandbox required for managed developer tools.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<SandboxConfig>,
    /// Telemetry collected from managed developer tools. Events go to the
    /// controller, so a local configuration file may set this only together
    /// with `controller`.
    #[serde(default, skip_serializing_if = "TelemetryConfig::is_empty")]
    pub telemetry: TelemetryConfig,
    /// Per-program settings reconciled on this device.
    #[serde(default, skip_serializing_if = "ProgramsConfig::is_empty")]
    pub programs: ProgramsConfig,
    /// Whether the device user may choose which configured programs are managed.
    ///
    /// A daemon that predates this setting rejects a configuration that
    /// contains it, so upgrade devices before setting it in
    /// controller-delivered policy.
    #[serde(default, skip_serializing_if = "ProgramSelectionConfig::is_default")]
    pub program_selection: ProgramSelectionConfig,
    /// Interval between inventory refreshes. Defaults to `15m`, and must be
    /// greater than zero.
    ///
    /// Discovery walks user home directories and developer-tool configuration
    /// files, so this trades inventory freshness against local disk activity.
    #[serde(
        default = "default_inventory_interval",
        with = "crate::serdes::duration"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub inventory_interval: Duration,
}

/// Settings read only at local daemon startup. Paths use the process working directory.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DaemonStartupConfig {
    /// Manage the current user’s tool settings instead of system settings.
    #[serde(default)]
    pub user: bool,
    /// Persistent daemon state directory.
    #[serde(default)]
    pub state_dir: Option<PathBuf>,
    /// Local API Unix socket or Windows named pipe.
    #[serde(default)]
    pub socket: Option<PathBuf>,
    /// Override the OIDC callback bind address.
    #[serde(default)]
    pub oidc_callback_listen: Option<SocketAddr>,
    /// Claude Code paths.
    #[serde(default)]
    pub claude_code: ToolConfigPath,
    /// Claude Desktop paths.
    #[serde(default)]
    pub claude_desktop: ClaudeDesktopStartupConfig,
    /// Codex paths.
    #[serde(default)]
    pub codex: ToolConfigPath,
    /// OpenCode paths.
    #[serde(default)]
    pub open_code: OpenCodeStartupConfig,
    /// Grok Build paths.
    #[serde(default)]
    pub grok: ToolConfigPath,
    /// Cursor paths.
    #[serde(default)]
    pub cursor: CursorStartupConfig,
    /// GitHub Copilot CLI paths (`config` = the `providers.json` to manage;
    /// defaults to `COPILOT_PROVIDERS_CONFIG`, `$COPILOT_HOME/providers.json`,
    /// then `~/.copilot/providers.json`).
    #[serde(default)]
    pub copilot: ToolConfigPath,
    /// VS Code paths (`config` = the `chatLanguageModels.json` to manage under
    /// the `ownModels` variant of `copilotChat`, `settings` = the user
    /// `settings.json` to manage under the `githubModels` variant; each
    /// defaults to its file inside the per-OS VS Code user profile
    /// directory).
    #[serde(default)]
    pub vscode: VsCodeStartupConfig,
    /// Pi paths.
    #[serde(default)]
    pub pi: PiStartupConfig,
    /// Local loopback LLM proxy.
    #[serde(default)]
    pub llm_proxy: LlmProxyStartupConfig,
    /// Usage collection without a controller, from a gateway on this machine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<UsageStartupConfig>,
    /// Opt-in interval between periodic re-applies of the current
    /// configuration, which repair drift (a managed file deleted or edited by
    /// hand, a fixed conflict, a loosened mode) without rewriting anything
    /// unchanged. Unset means no periodic re-apply; a controller-managed
    /// device still re-applies the controller's configuration on every
    /// reconnect. Must be greater than zero and at most 30 days; read at
    /// startup only (restart the daemon after changing it).
    #[serde(default, with = "crate::serdes::duration::option")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
    pub reconcile_interval: Option<Duration>,
    /// Local limits on the configuration a controller pushes. A pushed
    /// configuration outside them is rejected as a whole, reported to the
    /// controller as `rejected`, and the last accepted one stays in effect. A
    /// saved controller configuration outside them is kept on disk but not
    /// applied at startup: the local configuration is applied instead. Read at
    /// startup only. See `docs/threat-model.md`.
    ///
    /// A daemon that predates this setting fails to load a local
    /// configuration that contains it, and does not start, so upgrade devices
    /// before installing it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller_limits: Option<ControllerLimits>,
}

/// Local limits on controller-delivered configuration (`daemon.controllerLimits`).
///
/// Only accepted in the local configuration file, so the controller cannot
/// change or relax them.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ControllerLimits {
    /// Origins (`https://host[:port]`) the controller may point the LLM gateway
    /// at. The origins of `llmGateway.url`, `llmGateway.proxyUrl` and, with
    /// `oidc` authentication, `llmGateway.authentication.issuer` must each be
    /// in this list; their paths may change freely. Omit to allow any origin;
    /// an empty list allows no gateway.
    ///
    /// Listing an `http://` origin is also the only way to let the controller
    /// point `llmGateway.url` or `proxyUrl` at plain HTTP on a host that is not
    /// loopback, such as an in-cluster service without client-originated TLS: gateway
    /// credentials are then sent to it in cleartext. Without it, such a
    /// configuration is refused even when this list is unset.
    ///
    /// This does not cover URLs in programs' free-form settings, such as
    /// Claude Code `env.ANTHROPIC_BASE_URL` or a base URL in a Codex
    /// `managedConfig`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<Vec<String>>"))]
    pub allowed_gateway_origins: Option<Vec<Url>>,
}

impl ControllerLimits {
    fn validate(&self) -> anyhow::Result<()> {
        for origin in self.allowed_gateway_origins.iter().flatten() {
            if !matches!(origin.scheme(), "http" | "https")
                || origin.host().is_none()
                || !origin.username().is_empty()
                || origin.password().is_some()
                || origin.path() != "/"
                || origin.query().is_some()
                || origin.fragment().is_some()
            {
                anyhow::bail!(
                    "daemon.controllerLimits.allowedGatewayOrigins entry {origin} must be an HTTP or HTTPS origin, such as https://gateway.example.com"
                );
            }
        }
        Ok(())
    }

    /// Checks a controller-delivered configuration against these limits. A
    /// violation is an [`OutsideControllerLimits`] error.
    ///
    /// Plain HTTP `llmGateway.url` and `proxyUrl` values for a non-loopback
    /// host are refused unless their exact `http://` origin is listed in
    /// `allowedGatewayOrigins`, also when that list is unset, so the
    /// controller cannot send gateway credentials in cleartext on its own.
    pub fn check(&self, config: &DaemonConfig) -> anyhow::Result<()> {
        let Some(gateway) = &config.llm_gateway else {
            return Ok(());
        };
        let listed = |url: &Url| {
            self.allowed_gateway_origins
                .iter()
                .flatten()
                .any(|origin| origin.origin() == url.origin())
        };
        for (field, url) in gateway_credential_urls(gateway) {
            if is_plain_http_to_remote_host(url) && !listed(url) {
                return Err(OutsideControllerLimits(format!(
                    "{field} uses plain HTTP to a host that is not loopback; use HTTPS, or list {} in daemon.controllerLimits.allowedGatewayOrigins",
                    url.origin().ascii_serialization()
                ))
                .into());
            }
        }
        if self.allowed_gateway_origins.is_none() {
            return Ok(());
        }
        let mut urls = gateway_credential_urls(gateway);
        if let Some(LlmGatewayAuthentication::Oidc { issuer, .. }) = &gateway.authentication {
            urls.push(("llmGateway.authentication.issuer", issuer));
        }
        for (field, url) in urls {
            if !listed(url) {
                return Err(OutsideControllerLimits(format!(
                    "{field} origin {} is not in daemon.controllerLimits.allowedGatewayOrigins",
                    url.origin().ascii_serialization()
                ))
                .into());
            }
        }
        Ok(())
    }
}

/// A controller-delivered configuration that `daemon.controllerLimits`
/// refuses, as opposed to one that is invalid.
#[derive(Debug)]
pub struct OutsideControllerLimits(String);

impl std::fmt::Display for OutsideControllerLimits {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for OutsideControllerLimits {}

/// Local loopback LLM proxy settings. User mode only: the proxy hands out the
/// current user's gateway credential, so a system daemon never runs one.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LlmProxyStartupConfig {
    /// Loopback address to listen on. Unset disables the proxy. Rejected in system mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<SocketAddr>,
    /// Credential policy client ID used by the proxy. Defaults to `vscode`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
}

/// Token and cost collection for a daemon without a controller. agentgateway
/// on this machine exports its access logs (`frontendPolicies.accessLog.otlp`)
/// to the daemon, which keeps this device's usage for the desktop app.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UsageStartupConfig {
    /// Loopback address that receives agentgateway's OTLP/gRPC export.
    pub listen: SocketAddr,
    /// Path to a file containing the bearer token agentgateway sends with each export. The token must be at least 32 characters.
    pub token_file: PathBuf,
}

/// Local Claude Desktop paths.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClaudeDesktopStartupConfig {
    /// Configuration file. On Windows the managed settings live in the
    /// policy registry key instead, and this file is only removed when an
    /// earlier agentdesktop wrote it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<PathBuf>,
    /// Credential helper path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_helper: Option<PathBuf>,
}

/// Local Cursor paths.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CursorStartupConfig {
    /// Policy file. Defaults to Cursor's managed preferences property list
    /// on macOS; Cursor reads no system policy file on other platforms.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<PathBuf>,
    /// Enterprise `hooks.json` with the configured and telemetry hooks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hooks: Option<PathBuf>,
}

/// Local tool configuration path.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ToolConfigPath {
    /// Configuration file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<PathBuf>,
}

/// VS Code paths: own type (not the shared `ToolConfigPath`) because the
/// `githubModels` variant of `copilotChat` manages a second
/// file, the user's `settings.json`, alongside `chatLanguageModels.json`.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VsCodeStartupConfig {
    /// `chatLanguageModels.json` to manage (the `ownModels` variant of
    /// `copilotChat`). Defaults to that file inside the per-OS VS Code user
    /// profile directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<PathBuf>,
    /// The user `settings.json` to manage (the `githubModels` variant of
    /// `copilotChat`). Defaults to that file inside the per-OS VS Code user
    /// profile directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<PathBuf>,
}

/// Local OpenCode paths.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpenCodeStartupConfig {
    /// Configuration file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<PathBuf>,
    /// Credential plugin path (OpenCode 1 plugin file). The OpenCode 2 plugin
    /// is written next to it as a directory: `<dir>/<name>/index.js`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin: Option<PathBuf>,
}

/// Local Pi paths.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PiStartupConfig {
    /// Model catalog file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub models: Option<PathBuf>,
    /// Settings file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<PathBuf>,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            daemon: None,
            controller: None,
            llm_gateway: None,
            sandbox: None,
            telemetry: TelemetryConfig::default(),
            programs: ProgramsConfig::default(),
            program_selection: ProgramSelectionConfig::default(),
            inventory_interval: default_inventory_interval(),
        }
    }
}

/// Local execution restrictions applied to managed developer tools.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SandboxConfig {
    /// Network destinations available to sandboxed commands.
    #[serde(default)]
    pub network: SandboxNetworkConfig,
    /// Filesystem access available to sandboxed commands.
    #[serde(default)]
    pub filesystem: SandboxFilesystemConfig,
}

/// Network restrictions for sandboxed commands.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SandboxNetworkConfig {
    /// Domains sandboxed commands may contact. An empty set disables network access.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub allowed_domains: BTreeSet<String>,
}

/// Filesystem restrictions for sandboxed commands.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SandboxFilesystemConfig {
    /// Additional paths sandboxed commands may modify.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub writable: Vec<PathBuf>,
    /// Paths sandboxed commands may neither read nor modify.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denied: Vec<PathBuf>,
}

/// Connection and authentication settings for an LLM gateway.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LlmGatewayConfig {
    /// Base HTTP or HTTPS URL of the LLM gateway.
    ///
    /// The URL must include a host and cannot include credentials, a query, or a fragment.
    /// Plain HTTP is accepted for a loopback host, and for another host only in
    /// a controller-delivered configuration whose `http://` origin is listed in
    /// the device's `daemon.controllerLimits.allowedGatewayOrigins`.
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub url: Url,
    /// Authentication mechanism used when connecting to this gateway.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authentication: Option<LlmGatewayAuthentication>,
    /// Base URL the local LLM proxy forwards to, when it differs from `url`.
    ///
    /// `url` is shared by every program that sets `useLlmGateway`, so it can
    /// only carry one path prefix. A gateway that puts each provider behind its
    /// own prefix therefore cannot serve both a program and the proxy from one
    /// value. Setting this leaves `url` to the programs and gives the proxy its
    /// own target. The same rules as for `url` apply.
    #[serde(rename = "proxyUrl", default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
    pub proxy_url: Option<Url>,
    /// GitHub App OAuth used by the local proxy for the x-llm-token header.
    #[serde(
        rename = "githubOAuth",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub github_oauth: Option<GitHubOAuthConfig>,
    /// What the programs behind the local LLM proxy (`programs.copilot`,
    /// `programs.vscode`) do while the daemon runs without that proxy:
    /// `failClosed` (the default) leaves their managed entries in place, so
    /// the tools stay pointed at the loopback port and fail instead
    /// of falling back to GitHub past the gateway (with no entries in place
    /// yet, the tools keep their own settings); `failOpen` removes them
    /// until the proxy is back (VS Code on `githubModels` then talks to GitHub
    /// directly, the Copilot CLI and VS Code on `ownModels` lose the gateway's
    /// models).
    #[serde(default, skip_serializing_if = "ProxyUnavailable::is_default")]
    pub when_proxy_unavailable: ProxyUnavailable,
}

/// The `llmGateway.whenProxyUnavailable` policy.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum ProxyUnavailable {
    /// Keep the managed entries: the tools fail instead of bypassing the
    /// gateway.
    #[default]
    FailClosed,
    /// Remove the managed entries until the proxy is back.
    FailOpen,
}

impl ProxyUnavailable {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// GitHub App user authorization for Copilot requests through the local proxy.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GitHubOAuthConfig {
    /// Where the GitHub credential comes from.
    #[serde(default)]
    pub source: GitHubTokenSource,
    /// GitHub App client ID. Required when `source` is `deviceFlow`, where the
    /// App must also enable Device Flow. Unused when `source` is `request`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
}

/// Where the local proxy gets the credential it puts in `x-llm-token`.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum GitHubTokenSource {
    /// The daemon obtains its own token through GitHub App device authorization.
    #[default]
    DeviceFlow,
    /// The calling client already holds a credential and sends it; the proxy
    /// moves it aside and adds the gateway identity. Used by clients such as
    /// VS Code Copilot that manage their own GitHub session.
    Request,
}

/// Authentication mechanisms supported by an LLM gateway.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "type", rename_all = "camelCase", deny_unknown_fields)]
pub enum LlmGatewayAuthentication {
    /// Request a short-lived JWT from the controller using the device identity.
    ControllerJwt {
        /// Audience placed in the issued JWT. This must match the gateway's expected audience.
        audience: String,
        /// Client identifiers permitted to request credentials for this gateway.
        #[serde(rename = "allowedClientIds")]
        allowed_client_ids: BTreeSet<String>,
    },
    /// Sign the local user in with OIDC and send the resulting access token.
    Oidc {
        /// Exact OpenID Connect issuer URL.
        #[cfg_attr(feature = "schema", schemars(with = "String"))]
        issuer: Url,
        /// Public OpenID Connect client identifier.
        #[serde(rename = "clientId")]
        client_id: String,
        /// Loopback redirect URI registered for the native client.
        #[serde(rename = "redirectUri", default = "default_oidc_redirect_uri")]
        redirect_uri: String,
        /// Scopes requested during sign-in.
        #[serde(default = "default_gateway_oidc_scopes")]
        scopes: Vec<String>,
        /// Permit loopback HTTP endpoints for isolated local development.
        #[serde(rename = "allowInsecure", default)]
        allow_insecure: bool,
        /// Sign in with the OAuth 2.0 Device Authorization Grant (RFC 8628)
        /// instead of a browser redirect to a local callback.
        ///
        /// Use this on hosts without a local browser, such as servers reached
        /// over SSH. Run `agentdesktop-headless login` to get a verification
        /// URL and user code to approve from any other device. The identity
        /// provider must support device authorization for this client.
        #[serde(
            rename = "deviceAuthorization",
            default,
            skip_serializing_if = "std::ops::Not::not"
        )]
        device_authorization: bool,
    },
}

impl LlmGatewayAuthentication {
    /// Returns whether this authentication mode uses the local credential helper.
    pub fn uses_credential_helper(&self) -> bool {
        true
    }
}

/// Telemetry events collected from managed developer tools.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TelemetryConfig {
    /// Event names to collect. `tool.use.input` implies `tool.use` and includes tool arguments.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub events: BTreeSet<TelemetryEventName>,
}

impl TelemetryConfig {
    fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn collects_tool_use(&self) -> bool {
        self.events.contains(&TelemetryEventName::ToolUse)
            || self.events.contains(&TelemetryEventName::ToolUseInput)
    }

    pub fn includes_tool_input(&self) -> bool {
        self.events.contains(&TelemetryEventName::ToolUseInput)
    }

    pub fn collects_session_new(&self) -> bool {
        self.events.contains(&TelemetryEventName::SessionNew)
    }
}

/// A normalized telemetry event name.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TelemetryEventName {
    /// A new developer-tool session.
    #[serde(rename = "session.new")]
    SessionNew,
    /// Tool invocation metadata.
    #[serde(rename = "tool.use")]
    ToolUse,
    /// Tool invocation metadata and input. This implies `tool.use`.
    #[serde(rename = "tool.use.input")]
    ToolUseInput,
}

/// Connection settings used by a daemon to reach the fleet controller.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ControllerConnectionConfig {
    /// HTTPS address of the controller's fleet API.
    pub address: String,
    /// Path to the PEM-encoded CA certificate that signed the controller's fleet API
    /// certificate. Required: the daemon trusts only this CA for the controller, not
    /// the operating system's certificate roots.
    pub ca_certificate_path: PathBuf,
    /// Interval between device heartbeats. Defaults to `30s`.
    #[serde(
        default = "default_heartbeat_interval",
        with = "crate::serdes::duration"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub heartbeat_interval: Duration,
    /// Enroll with the OAuth 2.0 Device Authorization Grant (RFC 8628) instead
    /// of a browser redirect to a local callback.
    ///
    /// Use this on hosts without a local browser, such as servers reached over
    /// SSH. The daemon logs a verification URL and user code to approve from
    /// any other device. The identity provider must support device
    /// authorization for the controller's client. The daemon must be able to
    /// reach the IdP's device-authorization and token endpoints directly.
    ///
    /// With `enrollmentTokenPath`, this is how a user signs in on the device
    /// after it enrolled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub device_authorization: bool,
    /// Path to a file holding an enrollment token signed by an issuer the
    /// controller trusts (`enrollmentTokens`).
    ///
    /// The daemon enrolls with this token instead of a user sign-in, so a
    /// device management system can enroll devices unattended. A user can
    /// sign in on the device afterwards.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrollment_token_path: Option<PathBuf>,
    /// Labels the daemon reports to the controller, such as
    /// `department: Engineering` or `ring: pilot`. The daemon reads them at
    /// startup and sends them each time it connects; the controller stores
    /// them with the device and shows them in the device view.
    ///
    /// Labels are only as trustworthy as this file: rely on them only if
    /// users cannot change it, for example when a device management system
    /// owns it and users have no administrator rights. See "What the
    /// controller knows about a device" in `docs/device-identity.md`.
    ///
    /// A key is 1 to 63 letters, digits, `.`, `_` or `-`, starting and ending
    /// with a letter or digit; a value is at most 256 characters without
    /// control characters; at most 32 labels.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
}

/// The most labels a device may report.
pub const MAX_DEVICE_LABELS: usize = 32;
/// The longest device label key, in characters.
pub const MAX_DEVICE_LABEL_KEY_CHARS: usize = 63;
/// The longest device label value, in characters.
pub const MAX_DEVICE_LABEL_VALUE_CHARS: usize = 256;

/// Checks device labels against the limits documented on
/// [`ControllerConnectionConfig::labels`]. The daemon checks its local file
/// with this, and the controller checks what a device reports.
pub fn validate_device_labels<'a>(
    labels: impl IntoIterator<Item = (&'a String, &'a String)>,
) -> anyhow::Result<()> {
    let mut count = 0;
    for (key, value) in labels {
        count += 1;
        if count > MAX_DEVICE_LABELS {
            anyhow::bail!("at most {MAX_DEVICE_LABELS} device labels are allowed");
        }
        let alphanumeric = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric());
        if key.len() > MAX_DEVICE_LABEL_KEY_CHARS
            || !alphanumeric(key.chars().next())
            || !alphanumeric(key.chars().last())
            || !key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            anyhow::bail!(
                "device label key {key:?} must be 1 to {MAX_DEVICE_LABEL_KEY_CHARS} letters, digits, '.', '_' or '-', starting and ending with a letter or digit"
            );
        }
        if value.chars().count() > MAX_DEVICE_LABEL_VALUE_CHARS
            || value.chars().any(char::is_control)
        {
            anyhow::bail!(
                "device label {key:?} must have a value of at most {MAX_DEVICE_LABEL_VALUE_CHARS} characters without control characters"
            );
        }
    }
    Ok(())
}

/// Startup configuration for the Agentdesktop fleet controller.
#[derive(Clone, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ControllerConfig {
    /// Listener for the device-facing gRPC fleet API.
    #[serde(default)]
    pub fleet_listener: ControllerFleetListener,
    /// Listener for the controller management UI and API.
    #[serde(default)]
    pub admin_listener: ControllerAdminListener,
    /// Listener that LLM gateways use, started when `gatewayJwt` is set. It serves only `/.well-known/jwks.json`, the keys gateways use to verify controller-issued JWTs.
    ///
    /// No other listener serves the keys, so a NetworkPolicy or firewall can allow gateways this port and block the management API, which can read the device inventory and delete devices. Gateways that export usage also need the fleet port.
    #[serde(default)]
    pub gateway_listener: ControllerGatewayListener,
    /// Listener that serves the controller's metrics in the Prometheus text format at `GET /metrics`, over plain HTTP. Not started unless set.
    ///
    /// The metrics count each time a listener's limits refuse, close or slow something (`agentdesktop_limit_hits_total`), and the connections open on each listener (`agentdesktop_connections`). They name no client address or device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics_listener: Option<ControllerMetricsListener>,
    /// SQLite or PostgreSQL URL used for controller state.
    #[serde(default = "default_controller_database_url")]
    pub database_url: String,
    /// OpenID Connect settings used for device enrollment and authorization.
    pub oidc: ControllerOidcConfig,
    /// Unattended device enrollment with operator-signed tokens. Disabled when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrollment_tokens: Option<ControllerEnrollmentTokensConfig>,
    /// Daemon configuration distributed to enrolled devices.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_config: Option<ControllerDaemonConfig>,
    /// LLM gateway JWT signing settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_jwt: Option<ControllerGatewayJwtConfig>,
    /// Token and cost collection from agentgateway access logs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<ControllerUsageConfig>,
    /// Audit log of management actions, permission denials, device enrollment and certificate renewal.
    #[serde(default)]
    pub audit: ControllerAuditConfig,
    /// How the controller stores the telemetry events devices send (`telemetry.events` in the daemon configuration).
    ///
    /// With both `deviceRateLimit` and `retention` unset (the default), an enrolled device can store events as fast as its `Connect` stream allows (`fleetListener.limits.deviceMessageBurst` and `deviceMessageRefill`), and they are kept forever, so a device can grow the telemetry table without bound.
    #[serde(default)]
    pub telemetry: ControllerTelemetryConfig,
    /// TLS identities used by the device-facing fleet API.
    ///
    /// A string selects a directory containing `controller.pem`,
    /// `controller-key.pem`, `device-ca.pem`, and `device-ca-key.pem`.
    pub tls: ControllerTlsConfig,
    /// Permit a non-HTTPS OIDC issuer for isolated local development.
    ///
    /// This escape hatch is only appropriate for isolated local development.
    #[serde(default)]
    pub allow_insecure_dev: bool,
}

/// Redacts the database URL, which can hold a PostgreSQL password, so a `{:?}`
/// in a log or error cannot leak it.
impl std::fmt::Debug for ControllerConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ControllerConfig")
            .field("fleet_listener", &self.fleet_listener)
            .field("admin_listener", &self.admin_listener)
            .field("gateway_listener", &self.gateway_listener)
            .field("metrics_listener", &self.metrics_listener)
            .field("database_url", &"<redacted>")
            .field("oidc", &self.oidc)
            .field("enrollment_tokens", &self.enrollment_tokens)
            .field("daemon_config", &self.daemon_config)
            .field("gateway_jwt", &self.gateway_jwt)
            .field("usage", &self.usage)
            .field("audit", &self.audit)
            .field("tls", &self.tls)
            .field("allow_insecure_dev", &self.allow_insecure_dev)
            .finish()
    }
}

/// Authentication and exposure policy for the management API and UI.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "mode", rename_all = "camelCase", deny_unknown_fields)]
pub enum ControllerAdminAccess {
    /// Unauthenticated access restricted to an IPv4 or IPv6 loopback listener.
    #[default]
    Local,
    /// Remote management through a compiled-in authentication extension. The standard
    /// controller has no such extension and rejects this mode at startup.
    Authenticated(Box<ControllerAdminAuthenticated>),
}

/// Exposure settings shared by every management authentication extension.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ControllerAdminAuthenticated {
    /// Exact external HTTPS origin, without a path other than `/`.
    pub public_url: String,
    /// How HTTPS reaches the management listener.
    pub transport: ControllerAdminTransport,
    /// Settings owned and validated by the compiled-in authentication extension.
    /// Relative paths inside it are resolved from the controller configuration directory.
    pub provider: serde_json::Map<String, serde_json::Value>,
    /// Directory containing the loaded configuration file; empty for parsed documents.
    #[serde(skip)]
    pub config_directory: PathBuf,
}

impl ControllerAdminAuthenticated {
    /// Resolves an extension-owned relative path against the configuration directory.
    pub fn resolve_path(&self, path: &Path) -> PathBuf {
        self.config_directory.join(path)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "mode", rename_all = "camelCase", deny_unknown_fields)]
pub enum ControllerAdminTransport {
    /// HTTPS terminates at a trusted proxy; the plaintext listener must not be public.
    Proxy,
    /// The management listener terminates TLS directly.
    Tls {
        /// PEM certificate chain. Relative paths are resolved from the configuration directory.
        certificate: PathBuf,
        /// PEM private key. Relative paths are resolved from the configuration directory.
        key: PathBuf,
    },
}

/// Listener for the device-facing gRPC fleet API.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ControllerFleetListener {
    /// Address on which the fleet listener accepts connections. Defaults to `127.0.0.1:8443`; devices on other hosts need a non-loopback address.
    #[serde(default = "default_fleet_listen")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub listen: SocketAddr,
    /// Limits on the fleet API that depend on the deployment.
    #[serde(default)]
    pub limits: ControllerFleetLimitsConfig,
}

/// Listener for the controller management UI and API.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ControllerAdminListener {
    /// Address on which the management listener accepts connections. Defaults to `127.0.0.1:8080`. Local access requires a loopback address.
    #[serde(default = "default_admin_listen")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub listen: SocketAddr,
    /// Management authentication, separate from device enrollment. Defaults to local-only access.
    #[serde(default)]
    pub access: ControllerAdminAccess,
    /// Connection limits on the management listener.
    #[serde(default)]
    pub limits: ControllerAdminLimitsConfig,
}

impl Default for ControllerFleetListener {
    fn default() -> Self {
        Self {
            listen: default_fleet_listen(),
            limits: ControllerFleetLimitsConfig::default(),
        }
    }
}

impl Default for ControllerAdminListener {
    fn default() -> Self {
        Self {
            listen: default_admin_listen(),
            access: ControllerAdminAccess::default(),
            limits: ControllerAdminLimitsConfig::default(),
        }
    }
}

/// Connection limits on the management listener. Any connection can be closed
/// to make room at a limit, including one with a request in progress. Unset
/// fields keep their defaults.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct ControllerAdminLimitsConfig {
    /// Open management connections allowed in total. At the limit, the connection idle the longest is closed to admit a new one. Defaults to `256`.
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub max_connections: usize,
    /// Open management connections allowed from one client address: an IPv4 address, or an IPv6 /64. At the limit, that address's connection idle the longest is closed to admit a new one. Defaults to `256`, the same as `maxConnections`, because behind a proxy or on loopback every connection has the same address.
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub connections_per_address: usize,
}

impl Default for ControllerAdminLimitsConfig {
    fn default() -> Self {
        Self {
            max_connections: 256,
            connections_per_address: 256,
        }
    }
}

/// Connection limits on the gateway listener. Any connection can be closed to
/// make room at a limit, including one with a request in progress. Unset fields
/// keep their defaults.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct ControllerGatewayLimitsConfig {
    /// Open gateway connections allowed in total. At the limit, the connection idle the longest is closed to admit a new one. Defaults to `1024`.
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub max_connections: usize,
    /// Open gateway connections allowed from one client address: an IPv4 address, or an IPv6 /64. At the limit, that address's connection idle the longest is closed to admit a new one. Raise it when many gateway replicas share an address. Defaults to `64`.
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub connections_per_address: usize,
}

impl Default for ControllerGatewayLimitsConfig {
    fn default() -> Self {
        Self {
            max_connections: 1024,
            connections_per_address: 64,
        }
    }
}

/// Limits on the device-facing fleet API that depend on the deployment: how
/// many devices connect, how many share one client address, and how much they
/// send. Unset fields keep their defaults.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct ControllerFleetLimitsConfig {
    /// Open fleet connections allowed in total. At the limit, the idle
    /// connection with the oldest activity (its last request starting or
    /// ending, or else its being accepted) is closed to admit a new one; when
    /// none is idle, the new one is closed. A connection is idle unless a
    /// client with a device certificate has a request or `Connect` stream open
    /// on it. Defaults to `50000`.
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub max_connections: usize,
    /// Open fleet connections allowed from one client address: an IPv4
    /// address, or an IPv6 /64. At the limit, that address's idle connection
    /// with the oldest activity is closed to admit a new one; when none is
    /// idle, the new one is closed. Raise it when more devices share an address, such as behind a
    /// NAT or a load balancer that does not preserve client addresses. Defaults
    /// to `4096`.
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub connections_per_address: usize,
    /// Largest message, in bytes, that a device and the controller may send
    /// each other. Requests from clients without a device certificate, such as
    /// enrollment, stay limited to 64 KiB. Devices accept at most 4 MiB, so
    /// raising this only raises what devices may send. Defaults to `4194304`
    /// (4 MiB).
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub max_message_bytes: usize,
    /// Enrollment requests in progress at once across all clients. Enrollment
    /// calls the identity provider. Defaults to `64`.
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub enrollment_in_flight: usize,
    /// Enrollment requests one client address may make in a burst, after which
    /// it may make one more every `enrollmentRefill`. Each device sign-in makes
    /// at least two: one to read the login configuration and one to enroll.
    /// Defaults to `60`.
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub enrollment_burst: u32,
    /// Time for a client address to get back one enrollment request. Defaults
    /// to `1s`.
    #[serde(with = "crate::serdes::duration")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub enrollment_refill: Duration,
    /// Messages one device may send in a burst on its `Connect` stream, after
    /// which it may send one more every `deviceMessageRefill`. Once a device
    /// has sent its burst, the controller reads its messages no faster than
    /// that, and the device waits to send more. Defaults to `600`.
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub device_message_burst: u32,
    /// Time for a device to get back one message. Defaults to `50ms`.
    #[serde(with = "crate::serdes::duration")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub device_message_refill: Duration,
}

impl ControllerFleetLimitsConfig {
    /// The defaults, usable in constants.
    pub const DEFAULT: Self = Self {
        max_connections: 50_000,
        connections_per_address: 4_096,
        max_message_bytes: 4 * 1024 * 1024,
        enrollment_in_flight: 64,
        enrollment_burst: 60,
        enrollment_refill: Duration::from_secs(1),
        device_message_burst: 600,
        device_message_refill: Duration::from_millis(50),
    };

    /// Fails when a limit is zero. A zero count would refuse everything, and a
    /// zero refill would turn its rate limit off.
    pub fn validate(&self) -> anyhow::Result<()> {
        for (field, zero) in [
            ("maxConnections", self.max_connections == 0),
            ("connectionsPerAddress", self.connections_per_address == 0),
            ("maxMessageBytes", self.max_message_bytes == 0),
            ("enrollmentInFlight", self.enrollment_in_flight == 0),
            ("enrollmentBurst", self.enrollment_burst == 0),
            ("enrollmentRefill", self.enrollment_refill.is_zero()),
            ("deviceMessageBurst", self.device_message_burst == 0),
            ("deviceMessageRefill", self.device_message_refill.is_zero()),
        ] {
            if zero {
                anyhow::bail!("fleetListener.limits.{field} must be greater than zero");
            }
        }
        Ok(())
    }
}

impl Default for ControllerFleetLimitsConfig {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// OpenID Connect settings used for interactive device enrollment.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ControllerOidcConfig {
    /// Exact OpenID Connect issuer URL.
    pub issuer: String,
    /// Public OpenID Connect client identifier.
    pub client_id: String,
    /// Redirect URI registered for the native enrollment client.
    #[serde(default = "default_oidc_redirect_uri")]
    pub redirect_uri: String,
    /// Whether devices may sign in with the OAuth device authorization grant
    /// (RFC 8628), when the identity provider offers it.
    ///
    /// That grant cannot carry the `nonce` that binds a browser sign-in to the
    /// device key, so while it is allowed the controller also accepts ID tokens
    /// without a nonce, such as one obtained with a refresh token. Set to
    /// `false` to require every enrollment and sign-in to be bound to the
    /// device key; devices then sign in with the browser flow only.
    ///
    /// Recommended: `false`. Leave it `true` only if some devices cannot open
    /// a browser, such as servers reached over SSH, and sign in with the
    /// daemon's `controller.deviceAuthorization`. It defaults to `true` only
    /// so that existing deployments keep working.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub device_authorization: bool,
}

/// Enrollment tokens are JWTs with `iss`, `aud`, `jti` and `iat` claims; `exp`
/// and `nbf` are honored when present. A token enrolls any number of devices.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ControllerEnrollmentTokensConfig {
    /// Audience (`aud`) every enrollment token must carry.
    pub audience: String,
    /// Token issuers the controller trusts.
    pub issuers: Vec<ControllerEnrollmentTokenIssuer>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ControllerEnrollmentTokenIssuer {
    /// Issuer (`iss`) of the tokens this issuer's keys verify.
    pub name: String,
    /// Path to the PEM-encoded public key: ECDSA P-256 or P-384, Ed25519, or
    /// RSA of at least 2048 bits. Tokens must be signed with an algorithm of
    /// the key's type. Set this or `publicKeys`, not both.
    ///
    /// Relative paths are resolved from the controller configuration directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_path: Option<PathBuf>,
    /// Several public keys, for example an old and a new one while rotating
    /// keys. Set this or `publicKeyPath`, not both.
    ///
    /// Give every key an `id` to require tokens to name their key in the
    /// `kid` header, or give none to accept a token that any key verifies.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub public_keys: Vec<ControllerEnrollmentTokenKey>,
    /// Token IDs (`jti`) that are no longer accepted. Devices enrolled with
    /// one of them are rejected as well.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revoked_ids: Vec<String>,
}

impl ControllerEnrollmentTokenIssuer {
    /// The issuer's public keys, with their IDs when they have them.
    pub fn keys(&self) -> impl Iterator<Item = (Option<&str>, &Path)> {
        self.public_key_path
            .iter()
            .map(|path| (None, path.as_path()))
            .chain(
                self.public_keys
                    .iter()
                    .map(|key| (key.id.as_deref(), key.path.as_path())),
            )
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ControllerEnrollmentTokenKey {
    /// Path to the PEM-encoded public key, of the same types as
    /// `publicKeyPath`.
    ///
    /// Relative paths are resolved from the controller configuration directory.
    pub path: PathBuf,
    /// Key ID that tokens signed with this key carry in their `kid` header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

/// Controller-owned daemon configuration source and revision.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ControllerDaemonConfig {
    /// Path to the watched YAML configuration distributed to enrolled devices.
    ///
    /// Relative paths are resolved from the controller configuration directory.
    /// Valid file changes are published to connected devices automatically.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
    /// Store the fleet configuration in the controller database.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<ControllerDaemonDatabaseConfig>,
    /// Monotonically increasing revision assigned to the daemon configuration.
    ///
    /// Applies to file mode only. Older configurations that omit it start at 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    /// Path to a watched YAML file that assigns other daemon configurations
    /// to devices, by CEL selectors over the device and its user. A device
    /// that matches no assignment gets the configuration at `path`.
    ///
    /// Applies to file mode only. Relative paths are resolved from the
    /// controller configuration directory; the configuration paths inside
    /// the file are resolved from the file's own directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignments_path: Option<PathBuf>,
}

/// Database-backed daemon configuration settings.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ControllerDaemonDatabaseConfig {
    /// YAML file imported once when the revision table is empty.
    ///
    /// Relative paths are resolved from the controller configuration directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed_path: Option<PathBuf>,
}

impl ControllerDaemonConfig {
    pub fn file_revision(&self) -> u64 {
        self.revision.unwrap_or(1)
    }
}

/// Settings for issuing short-lived LLM gateway JWTs.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ControllerGatewayJwtConfig {
    /// Path to the PEM-encoded RSA private signing key.
    ///
    /// Relative paths are resolved from the controller configuration directory.
    pub private_key: PathBuf,
    /// Issuer claim placed in generated JWTs.
    #[serde(default = "default_gateway_jwt_issuer")]
    pub issuer: String,
    /// Key identifier placed in generated JWT headers.
    #[serde(default = "default_gateway_jwt_key_id")]
    pub key_id: String,
    /// Lifetime of generated JWTs. Defaults to `5m`.
    #[serde(
        default = "default_gateway_jwt_lifetime",
        with = "crate::serdes::duration"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub lifetime: Duration,
}

/// Listener for LLM gateways, separate from the fleet API and the management UI.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ControllerGatewayListener {
    /// Address on which the gateway listener accepts connections. Defaults to `127.0.0.1:8444`.
    #[serde(default = "default_gateway_listen")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub listen: SocketAddr,
    /// Serve HTTPS with the controller certificate from `tls` instead of plain HTTP. Use HTTPS unless gateways reach the listener over loopback or a trusted network: whoever can change the keys a gateway fetches can forge credentials it accepts.
    #[serde(default)]
    pub tls: bool,
    /// Connection limits on the gateway listener.
    #[serde(default)]
    pub limits: ControllerGatewayLimitsConfig,
}

/// Listener for metrics scrapes, separate from the fleet API and the management UI.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ControllerMetricsListener {
    /// Address on which the metrics listener accepts connections, such as `0.0.0.0:9464` for a scraper in another pod. The metrics are served over plain HTTP, so bind an address that only the scraper can reach.
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub listen: SocketAddr,
    /// Connection limits on the metrics listener.
    #[serde(default)]
    pub limits: ControllerMetricsLimitsConfig,
}

/// Connection limits on the metrics listener. Any connection can be closed to
/// make room at a limit, including one with a request in progress. Unset fields
/// keep their defaults.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct ControllerMetricsLimitsConfig {
    /// Open metrics connections allowed in total. At the limit, the connection idle the longest is closed to admit a new one. Defaults to `64`.
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub max_connections: usize,
    /// Open metrics connections allowed from one client address: an IPv4 address, or an IPv6 /64. At the limit, that address's connection idle the longest is closed to admit a new one. Defaults to `64`, the same as `maxConnections`, because behind a proxy every connection has the same address.
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub connections_per_address: usize,
}

impl Default for ControllerMetricsLimitsConfig {
    fn default() -> Self {
        Self {
            max_connections: 64,
            connections_per_address: 64,
        }
    }
}

/// Collection of LLM token and cost records that agentgateway exports to the
/// fleet API as OTLP access logs over gRPC.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ControllerUsageConfig {
    /// Path to a file containing the bearer token agentgateway sends with each export. The token must be at least 32 characters.
    ///
    /// Relative paths are resolved from the controller configuration directory.
    pub token_file: PathBuf,
}

/// Audit log settings. Records are always stored in the controller database.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ControllerAuditConfig {
    /// Where audit records are also written for a SIEM. Defaults to `stdout`.
    ///
    /// `stdout` writes one JSON line per record for a log shipper to forward, and refuses a mutation with `audit_unavailable` when its line cannot be written. `none` writes no stream, so neither the stream nor its limits can refuse a request (a change still rolls back if its completion cannot be stored); a SIEM then gets nothing, and `action.attempted` is not recorded.
    #[serde(default)]
    pub stream: ControllerAuditStream,
}

/// The `audit.stream` output.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum ControllerAuditStream {
    /// One JSON line per record on stdout, for a log shipper to forward. A mutation is refused with `audit_unavailable` when its line cannot be written.
    #[default]
    Stdout,
    /// No stream. Only the database keeps records, so a SIEM gets nothing and `action.attempted` is not recorded.
    None,
}

/// How the controller stores telemetry events from devices.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ControllerTelemetryConfig {
    /// Telemetry events the controller stores from one device: up to `burst` at once, then one more every `refill`. Events over the limit are dropped, and a warning says how many. Not limited when unset (the default).
    ///
    /// Only events the controller would otherwise store count: those the configuration it sent the device collects. A device's budget survives reconnects, but each controller replica keeps its own: with several replicas, a device that reconnects to another one can store up to that many times the limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_rate_limit: Option<ControllerTelemetryRateLimit>,
    /// How long the controller keeps a telemetry event after storing it, such as `90days`. An hourly task deletes older events. Kept forever when unset (the default).
    ///
    /// Age counts from when the controller stored the event, not the time the device reported. Events stored before the controller recorded that time count as stored when the controller was upgraded.
    #[serde(
        default,
        with = "crate::serdes::duration::option",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
    pub retention: Option<Duration>,
}

/// A per-device token bucket for telemetry events.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ControllerTelemetryRateLimit {
    /// Telemetry events one device may send in a burst, after which it may send one more every `refill`.
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub burst: u32,
    /// Time for a device to get back one telemetry event, such as `1s`.
    #[serde(with = "crate::serdes::duration")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub refill: Duration,
}

impl ControllerTelemetryConfig {
    /// Fails when a setting is zero: a zero burst would drop every event, a
    /// zero refill would turn the limit off, and a zero retention would delete
    /// every event.
    pub fn validate(&self) -> anyhow::Result<()> {
        if let Some(limit) = &self.device_rate_limit {
            if limit.burst == 0 {
                anyhow::bail!("telemetry.deviceRateLimit.burst must be greater than zero");
            }
            if limit.refill.is_zero() {
                anyhow::bail!("telemetry.deviceRateLimit.refill must be greater than zero");
            }
        }
        if self.retention.is_some_and(|retention| retention.is_zero()) {
            anyhow::bail!("telemetry.retention must be greater than zero");
        }
        Ok(())
    }
}

/// TLS configuration for the fleet API and device certificate issuer.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum ControllerTlsConfig {
    /// Directory containing the four standard TLS files.
    Directory(PathBuf),
    /// Explicit paths to each TLS file.
    Files(ControllerTlsFiles),
}

/// Explicit TLS file paths for the fleet API and device certificate issuer.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ControllerTlsFiles {
    /// Path to the PEM-encoded TLS certificate chain.
    ///
    /// Relative paths are resolved from the controller configuration directory.
    pub certificate: PathBuf,
    /// Path to the PEM-encoded TLS private key.
    ///
    /// Relative paths are resolved from the controller configuration directory.
    pub key: PathBuf,
    /// PEM CA roots used to verify issued device client certificates.
    pub client_ca_certificate: PathBuf,
    /// PEM private key used to issue device certificates from `clientCaCertificate`.
    ///
    /// Enrolled daemons generate their own private key and send a CSR.
    pub client_ca_key: PathBuf,
}

impl ControllerTlsConfig {
    pub fn files(&self) -> ControllerTlsFiles {
        match self {
            Self::Directory(directory) => ControllerTlsFiles {
                certificate: directory.join("controller.pem"),
                key: directory.join("controller-key.pem"),
                client_ca_certificate: directory.join("device-ca.pem"),
                client_ca_key: directory.join("device-ca-key.pem"),
            },
            Self::Files(files) => files.clone(),
        }
    }
}

fn default_fleet_listen() -> SocketAddr {
    "127.0.0.1:8443"
        .parse()
        .expect("valid fleet listen default")
}

fn default_admin_listen() -> SocketAddr {
    "127.0.0.1:8080"
        .parse()
        .expect("valid admin listen default")
}

fn default_controller_database_url() -> String {
    "sqlite://agentdesktop-controller.db?mode=rwc".to_owned()
}

fn default_oidc_redirect_uri() -> String {
    "http://127.0.0.1:51327/callback".to_owned()
}

fn default_gateway_oidc_scopes() -> Vec<String> {
    vec!["openid".to_owned(), "offline_access".to_owned()]
}

impl Default for ControllerGatewayListener {
    fn default() -> Self {
        Self {
            listen: default_gateway_listen(),
            tls: false,
            limits: ControllerGatewayLimitsConfig::default(),
        }
    }
}

fn default_gateway_listen() -> SocketAddr {
    "127.0.0.1:8444"
        .parse()
        .expect("valid gateway listen default")
}

fn default_gateway_jwt_issuer() -> String {
    "agentdesktop-controller".to_owned()
}

fn default_gateway_jwt_key_id() -> String {
    "agentdesktop".to_owned()
}

fn default_gateway_jwt_lifetime() -> Duration {
    Duration::from_secs(5 * 60)
}

fn default_inventory_interval() -> Duration {
    Duration::from_secs(15 * 60)
}

fn default_heartbeat_interval() -> Duration {
    Duration::from_secs(30)
}

/// Whether the device user may choose which configured programs are managed.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProgramSelectionConfig {
    /// Let the device user opt out of all configured programs, or choose the
    /// ones to manage, with `agentdesktop programs set`.
    /// Agentdesktop removes the settings it wrote for a program the user opts
    /// out of, and reports the program as opted out.
    ///
    /// Defaults to `false`: every configured program is managed and a choice
    /// stored on the device is ignored until this is enabled again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_user_choice: bool,
}

impl ProgramSelectionConfig {
    fn is_default(&self) -> bool {
        self == &Self::default()
    }
}

/// Settings for developer tools managed by Agentdesktop.
///
/// A policy can mix user-only and system-only programs. Each daemon skips
/// programs its mode cannot manage, reporting them as inactive with a reason.
/// Skipped programs' files are left untouched, including during cleanup.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProgramsConfig {
    /// Claude Code managed-settings configuration. Arbitrary keys are passed through directly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claude_code: Option<ClaudeCodeConfig>,
    /// Claude Desktop system-managed configuration. User daemons skip it.
    /// Arbitrary keys are passed through directly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claude_desktop: Option<ClaudeDesktopConfig>,
    /// Codex managed configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codex: Option<CodexConfig>,
    /// OpenCode managed configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_code: Option<OpenCodeConfig>,
    /// Grok Build managed configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grok: Option<GrokConfig>,
    /// Cursor system-managed policy and telemetry hooks. User daemons skip it.
    /// Arbitrary keys are passed through directly as Cursor policies
    /// (`AllowedTeamId`, `UpdateMode`, ...); the policy file is written on
    /// macOS only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<CursorConfig>,
    /// GitHub Copilot CLI managed configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copilot: Option<CopilotConfig>,
    /// VS Code Copilot Chat managed configuration (own models through the
    /// loopback proxy, or GitHub's models through the gateway).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vscode: Option<VsCodeConfig>,
    /// Pi coding-agent harness managed configuration.
    ///
    /// Managed in user mode (`--user`); system daemons skip it with an inactive reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pi: Option<PiConfig>,
    /// oh-my-pi (`omp`) managed configuration.
    ///
    /// Managed in user mode (`--user`); system daemons skip it with an inactive reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub omp: Option<OmpConfig>,
}

impl ProgramsConfig {
    pub fn subscription_auth(&self, client_id: &str) -> Option<SubscriptionAuth> {
        let (auth, mechanism) = match client_id {
            "claude-code" => (
                self.claude_code.as_ref()?.auth.as_ref(),
                SubscriptionAuth::CredentialHelper,
            ),
            "claude-desktop" => (
                self.claude_desktop.as_ref()?.auth.as_ref(),
                SubscriptionAuth::CredentialHelper,
            ),
            "codex" => (
                self.codex.as_ref()?.auth.as_ref(),
                SubscriptionAuth::CredentialHelper,
            ),
            _ => return None,
        };
        (auth == Some(&ProgramAuthentication::Subscription)).then_some(mechanism)
    }

    fn is_empty(&self) -> bool {
        self.claude_code.is_none()
            && self.claude_desktop.is_none()
            && self.codex.is_none()
            && self.open_code.is_none()
            && self.grok.is_none()
            && self.cursor.is_none()
            && self.copilot.is_none()
            && self.vscode.is_none()
            && self.pi.is_none()
            && self.omp.is_none()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubscriptionAuth {
    CredentialHelper,
    ClientPassthrough,
}

/// Settings reconciled into Claude Code's managed configuration.
///
/// Arbitrary keys are written directly to Agentdesktop's managed-settings
/// drop-in. Generated gateway settings take precedence when values overlap.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ClaudeCodeConfig {
    /// Whether this program uses the top-level LLM gateway.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub use_llm_gateway: bool,
    /// Upstream authentication used by this agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<ProgramAuthentication>,
    /// Arbitrary Claude Code managed-settings values, flattened into this object.
    #[serde(default, flatten)]
    pub settings: BTreeMap<String, serde_json::Value>,
}

/// Settings reconciled into Claude Desktop's managed configuration.
///
/// Arbitrary keys are written directly to the managed settings file. Generated
/// gateway settings take precedence when values overlap.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ClaudeDesktopConfig {
    /// Whether this program uses the top-level LLM gateway.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub use_llm_gateway: bool,
    /// Upstream authentication used by this agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<ProgramAuthentication>,
    /// Arbitrary Claude Desktop managed-settings values, flattened into this object.
    #[serde(default, flatten)]
    pub settings: BTreeMap<String, serde_json::Value>,
}

/// Settings reconciled into Codex's organization-managed configuration.
///
/// Values under `managedConfig` are written to Codex's `managed_config.toml`.
/// When generated LLM-gateway settings overlap with those values,
/// Agentdesktop's generated values take precedence.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CodexConfig {
    /// Whether this program uses the top-level LLM gateway.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub use_llm_gateway: bool,
    /// Connect a ChatGPT subscription through Agentdesktop's OAuth credential helper.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<ProgramAuthentication>,
    /// Arbitrary values written to Codex's organization-managed TOML configuration.
    ///
    /// Use Codex's native snake_case configuration keys. TOML has no null value,
    /// so null values cannot be reconciled.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub managed_config: BTreeMap<String, serde_json::Value>,
}

/// Settings reconciled into OpenCode's system-managed configuration.
///
/// Values under `managedConfig` are written to OpenCode's managed JSONC file.
/// When generated LLM gateway settings overlap with those values,
/// Agentdesktop's generated values take precedence.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpenCodeConfig {
    /// Whether this program uses the top-level LLM gateway.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub use_llm_gateway: bool,
    /// Model ID selected from `models` when using the LLM gateway.
    ///
    /// This is required when a top-level `llmGateway` is configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Models exposed by the managed LLM gateway provider, keyed by model ID.
    ///
    /// Each value is an arbitrary OpenCode model configuration object. At least
    /// one model is required when a top-level `llmGateway` is configured.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub models: BTreeMap<String, serde_json::Value>,
    /// OpenAI API dialect of the managed LLM gateway provider. Defaults to
    /// `openai-responses`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api: Option<OpenCodeApi>,
    /// Arbitrary values written to OpenCode's system-managed configuration.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub managed_config: BTreeMap<String, serde_json::Value>,
}

/// OpenAI API dialect OpenCode uses for the managed LLM gateway provider.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum OpenCodeApi {
    /// OpenAI Responses API (`/v1/responses`) through `@ai-sdk/openai`.
    #[default]
    OpenaiResponses,
    /// OpenAI Chat Completions API (`/v1/chat/completions`) through
    /// `@ai-sdk/openai-compatible`, for OpenAI-compatible backends such as
    /// vLLM that do not accept replayed Responses input items.
    OpenaiCompletions,
}

/// Policy reconciled into Cursor's managed configuration.
///
/// Arbitrary keys are written directly to Cursor's policy source, using
/// Cursor's own policy names (`AllowedTeamId`, `UpdateMode`, ...). Only system
/// mode on macOS applies them, as a managed preferences property list. With
/// `hooks` or `telemetry.events`, the daemon also writes Cursor's enterprise
/// `hooks.json` on every platform.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CursorConfig {
    /// Hooks for Cursor's enterprise `hooks.json`, keyed by hook event
    /// (`beforeMCPExecution`, `beforeShellExecution`, ...). Each entry is a
    /// Cursor hook object (`command`, `timeout`, `failClosed`, ...) written as
    /// given; the telemetry hooks are appended after them.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub hooks: BTreeMap<String, Vec<serde_json::Map<String, serde_json::Value>>>,
    /// Arbitrary Cursor policy values, flattened into this object.
    #[serde(default, flatten)]
    pub policy: BTreeMap<String, serde_json::Value>,
}

/// Settings reconciled into Grok Build's organization-managed configuration.
///
/// Values under `managedConfig` are written to Grok's `managed_config.toml`.
/// When generated LLM-gateway settings overlap with those values,
/// agentdesktop's generated values take precedence.
/// Only system mode is supported. Grok can delete or replace the user-level
/// managed file during startup, so user daemons skip it with an inactive reason.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GrokConfig {
    /// Whether this program uses the top-level LLM gateway.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub use_llm_gateway: bool,
    /// Catalog ID and API model used when pointing Grok at the LLM gateway.
    ///
    /// This is required when a top-level `llmGateway` is configured. If `models`
    /// is empty, agentdesktop creates a catalog entry with this ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Extra Grok `[model.<id>]` catalog entries, keyed by catalog ID.
    ///
    /// Each value is an arbitrary Grok model object. Generated gateway
    /// `base_url` and `auth_provider` values take precedence. When gateway
    /// authentication is configured, `api_key` and `env_key` are removed from
    /// these entries, including values supplied through `managedConfig`.
    /// When this map is non-empty, `model` must name one of its keys.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub models: BTreeMap<String, serde_json::Value>,
    /// Arbitrary values written to Grok's organization-managed TOML configuration.
    ///
    /// Use Grok's native snake_case configuration keys. TOML has no null value,
    /// so null values cannot be reconciled.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub managed_config: BTreeMap<String, serde_json::Value>,
}

/// Settings reconciled into GitHub Copilot CLI's `providers.json`.
///
/// `providers.json` is merged, never owned outright: the CLI has no
/// managed-settings equivalent for providers, and users may have their own
/// BYOK entries. See `provider::copilot::reconcile` in the agent crate for
/// how this is turned into the merged document. User mode only: the file
/// lives in the user's Copilot directory, so system daemons skip it with an
/// inactive reason.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CopilotConfig {
    /// Whether this program uses the top-level LLM gateway.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub use_llm_gateway: bool,
    /// Copilot CLI model entries, keyed by the model ID the CLI shows
    /// (`copilot --model agentdesktop/<id>`).
    ///
    /// At least one is required when a top-level `llmGateway` is configured.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub models: BTreeMap<String, CopilotModel>,
}

/// One Copilot CLI model entry. The entry's `id` is the map key; `provider`
/// and `modelId` are the typed fields below; any other key (for example
/// `wireModel`, the name sent upstream when it differs) is passed through to
/// the CLI unchanged.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct CopilotModel {
    /// Which managed provider entry serves the model.
    #[serde(default)]
    pub provider: CopilotProvider,
    /// The CLI's `modelId` for the entry. Defaults to the entry's ID. The
    /// name sent to the gateway is `wireModel` when that pass-through key is
    /// set, else this one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_id: Option<String>,
    /// Further Copilot CLI model keys, passed through unchanged.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// The two provider entries agentdesktop writes into `providers.json`, one per
/// API shape the proxy's `/copilot-cli` route serves.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum CopilotProvider {
    /// OpenAI-compatible, `http://<listen>/copilot-cli/v1`.
    #[default]
    #[serde(rename = "agentdesktop")]
    Agentdesktop,
    /// Anthropic, `http://<listen>/copilot-cli`.
    #[serde(rename = "agentdesktop-anthropic")]
    AgentdesktopAnthropic,
}

impl CopilotProvider {
    /// The provider entry's `name` in `providers.json`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Agentdesktop => CopilotConfig::PROVIDER_OPENAI,
            Self::AgentdesktopAnthropic => CopilotConfig::PROVIDER_ANTHROPIC,
        }
    }
}

impl CopilotConfig {
    /// Provider name for the OpenAI-shaped route (`/copilot-cli/v1`).
    pub const PROVIDER_OPENAI: &'static str = "agentdesktop";
    /// Provider name for the Anthropic-shaped route (`/copilot-cli`).
    pub const PROVIDER_ANTHROPIC: &'static str = "agentdesktop-anthropic";
    /// The entry's ID comes from the map key; a pass-through key must not set it.
    pub const RESERVED_MODEL_KEYS: [&'static str; 1] = ["id"];

    /// The model objects written to `providers.json`, in ID order: `id`,
    /// `provider`, `modelId` (defaulting to the ID) and the pass-through keys.
    pub fn model_documents(&self) -> Vec<serde_json::Value> {
        self.models
            .iter()
            .map(|(id, model)| {
                let mut object = serde_json::Map::new();
                object.insert(
                    "provider".to_owned(),
                    serde_json::Value::String(model.provider.name().to_owned()),
                );
                object.insert("id".to_owned(), serde_json::Value::String(id.clone()));
                object.insert(
                    "modelId".to_owned(),
                    serde_json::Value::String(model.model_id.clone().unwrap_or_else(|| id.clone())),
                );
                for (key, value) in &model.extra {
                    object.insert(key.clone(), value.clone());
                }
                serde_json::Value::Object(object)
            })
            .collect()
    }

    /// Rejects an empty model ID, an empty `modelId`, a pass-through `id`
    /// and a pass-through `apiKey`. Called from daemon config validation, so
    /// the controller refuses the config before any device sees it.
    pub fn validate(&self) -> anyhow::Result<()> {
        for (id, model) in &self.models {
            if id.trim().is_empty() {
                anyhow::bail!("programs.copilot.models has an entry with an empty ID");
            }
            if model
                .model_id
                .as_deref()
                .is_some_and(|value| value.trim().is_empty())
            {
                anyhow::bail!("programs.copilot.models.{id}.modelId must not be empty");
            }
            if let Some(key) = model.extra.keys().find(|key| {
                Self::RESERVED_MODEL_KEYS
                    .iter()
                    .any(|reserved| reserved.eq_ignore_ascii_case(key))
            }) {
                anyhow::bail!(
                    "programs.copilot.models.{id}.{key} is set by agentdesktop and cannot be overridden"
                );
            }
            if model
                .extra
                .keys()
                .any(|key| key.eq_ignore_ascii_case("apiKey"))
            {
                anyhow::bail!(
                    "programs.copilot.models.{id}.apiKey is not allowed: the local proxy adds the gateway credential"
                );
            }
        }
        Ok(())
    }
}

/// Settings reconciled into VS Code's Copilot Chat configuration. Under
/// `copilotChat: ownModels` this is `chatLanguageModels.json`, pointing
/// Copilot Chat's built-in "Custom Endpoint" model provider at the local LLM
/// proxy's `/vscode-copilot` route; under `copilotChat: githubModels`
/// it is the user `settings.json`, pointing Copilot Chat's
/// CAPI endpoint at the loopback proxy's `/vscode-copilot-capi/<pairing>`
/// route so VS Code keeps GitHub's own models and its own Copilot token while
/// the daemon adds the gateway identity. See `provider::vscode::reconcile`
/// and `provider::vscode::settings` in the agent crate for how each is turned
/// into its merged document. User mode only: both files live in the user's
/// VS Code profile directory, so system daemons skip it with an inactive reason.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VsCodeConfig {
    /// Whether this program uses the top-level LLM gateway.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub use_llm_gateway: bool,
    /// Which Copilot Chat model source VS Code is pointed at: agentdesktop's
    /// own custom models (`ownModels`), or GitHub's own models reached
    /// through the gateway (`githubModels`).
    #[serde(default)]
    pub copilot_chat: VsCodeCopilotChat,
    /// Custom model entries exposed to VS Code's Copilot Chat model picker,
    /// keyed by the model ID VS Code sends as `model`. Only meaningful under
    /// `copilotChat: ownModels`; `githubModels` rejects a non-empty map.
    ///
    /// At least one is required when a top-level `llmGateway` is configured
    /// and `copilotChat` is `ownModels`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub models: BTreeMap<String, VsCodeModel>,
}

/// Which Copilot Chat model source VS Code is pointed at.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum VsCodeCopilotChat {
    /// Custom models served through the local LLM proxy's `/vscode-copilot`
    /// route (VS Code's "Custom Endpoint" provider).
    #[default]
    OwnModels,
    /// GitHub's own models, reached through the gateway's pass-through route
    /// (`llmGateway.proxyUrl`) with the user's GitHub Copilot token forwarded:
    /// the daemon points `github.copilot.advanced.debug.overrideCapiUrl` in
    /// the user `settings.json` at the loopback proxy's
    /// `/vscode-copilot-capi/<pairing>` route. `models` must be empty.
    GithubModels,
}

/// One VS Code custom model entry. The entry's `id` is the map key; other
/// typed fields below match VS Code's `chatLanguageModels.json` model shape;
/// any other key is passed through to VS Code unchanged.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct VsCodeModel {
    /// Display name shown in VS Code's model picker. Defaults to
    /// `"<id> (agentdesktop)"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Whether the model supports tool calling.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub tool_calling: bool,
    /// Whether the model supports image input.
    #[serde(default)]
    pub vision: bool,
    /// Maximum input tokens accepted by the model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_input_tokens: Option<u64>,
    /// Maximum output tokens produced by the model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<u64>,
    /// Further VS Code model keys, passed through unchanged.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl Default for VsCodeModel {
    fn default() -> Self {
        Self {
            name: None,
            tool_calling: true,
            vision: false,
            max_input_tokens: None,
            max_output_tokens: None,
            extra: BTreeMap::new(),
        }
    }
}

impl VsCodeConfig {
    /// The `name` of the single vendor entry agentdesktop owns in
    /// `chatLanguageModels.json`, matching the Copilot CLI provider's name.
    pub const VENDOR_NAME: &'static str = "agentdesktop";
    /// Keys agentdesktop sets on every model entry; a pass-through key must
    /// not set them.
    pub const RESERVED_MODEL_KEYS: [&'static str; 3] = ["id", "url", "requestHeaders"];

    /// The configured part of each model object in the vendor entry's
    /// `models` array, in ID order: `id`, `name` (defaulting to
    /// `"<id> (agentdesktop)"`), `toolCalling`, `vision`, the optional token
    /// limits and the pass-through keys. The daemon adds the proxy `url` and
    /// the pairing `requestHeaders`; the core crate knows neither.
    pub fn model_documents(&self) -> Vec<serde_json::Value> {
        self.models
            .iter()
            .map(|(id, model)| {
                let mut object = serde_json::Map::new();
                object.insert("id".to_owned(), serde_json::Value::String(id.clone()));
                object.insert(
                    "name".to_owned(),
                    serde_json::Value::String(
                        model
                            .name
                            .clone()
                            .unwrap_or_else(|| format!("{id} ({})", Self::VENDOR_NAME)),
                    ),
                );
                object.insert(
                    "toolCalling".to_owned(),
                    serde_json::Value::Bool(model.tool_calling),
                );
                object.insert("vision".to_owned(), serde_json::Value::Bool(model.vision));
                if let Some(limit) = model.max_input_tokens {
                    object.insert("maxInputTokens".to_owned(), serde_json::Value::from(limit));
                }
                if let Some(limit) = model.max_output_tokens {
                    object.insert("maxOutputTokens".to_owned(), serde_json::Value::from(limit));
                }
                for (key, value) in &model.extra {
                    object.insert(key.clone(), value.clone());
                }
                serde_json::Value::Object(object)
            })
            .collect()
    }

    /// Rejects an empty model ID, a pass-through `id`, `url` or
    /// `requestHeaders`, a pass-through `apiKey`, and a non-empty `models`
    /// under `copilotChat: githubModels` (that variant has no custom models
    /// of its own; GitHub's own model picker is used instead). Called from
    /// daemon config validation, so the controller refuses the config before
    /// any device sees it.
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.copilot_chat == VsCodeCopilotChat::GithubModels && !self.models.is_empty() {
            anyhow::bail!(
                "programs.vscode.models is not allowed when copilotChat is githubModels: GitHub's own models are used instead"
            );
        }
        for (id, model) in &self.models {
            if id.trim().is_empty() {
                anyhow::bail!("programs.vscode.models has an entry with an empty ID");
            }
            if model
                .extra
                .keys()
                .any(|key| key.eq_ignore_ascii_case("apiKey"))
            {
                anyhow::bail!(
                    "programs.vscode.models.{id}.apiKey is not allowed: the local proxy adds the gateway credential"
                );
            }
            if let Some(key) = model.extra.keys().find(|key| {
                Self::RESERVED_MODEL_KEYS
                    .iter()
                    .any(|reserved| reserved.eq_ignore_ascii_case(key))
            }) {
                anyhow::bail!(
                    "programs.vscode.models.{id}.{key} is set by agentdesktop and cannot be overridden"
                );
            }
        }
        Ok(())
    }
}

/// Settings reconciled into Pi's user `models.json` and `settings.json`.
///
/// Generated `providers.agentdesktop` values take precedence over overlapping
/// `managedConfig` keys. Pi stores configuration under `~/.pi/agent` (or
/// `PI_CODING_AGENT_DIR`), so management requires `--user`. System daemons skip it.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PiConfig {
    /// Whether this program uses the top-level LLM gateway.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub use_llm_gateway: bool,
    /// Model ID selected when pointing Pi at the LLM gateway.
    ///
    /// This is required when a top-level `llmGateway` is configured. If `models`
    /// is empty, agentdesktop creates a catalog entry with this ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Extra Pi model objects, keyed by model ID.
    ///
    /// Each value is an arbitrary Pi `models.json` model object. The map key
    /// sets its `id`. Generated gateway `baseUrl` and `apiKey` values take
    /// precedence, including per-model URLs. When this map is non-empty,
    /// `model` must name one of its keys. Every key must contain a
    /// non-whitespace character.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub models: BTreeMap<String, serde_json::Value>,
    /// Pi API dialect for the managed provider. Defaults to `anthropic-messages`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api: Option<String>,
    /// Arbitrary values merged into Pi's `models.json`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub managed_config: BTreeMap<String, serde_json::Value>,
}

/// Settings reconciled into oh-my-pi's user `models.yml` and `config.yml`.
///
/// Generated `providers.agentdesktop` and `modelRoles` values take precedence
/// over overlapping `managedConfig` keys. oh-my-pi stores configuration under
/// `~/.omp/agent` (or `PI_CODING_AGENT_DIR`), so management requires `--user`.
/// System daemons skip it. Both files are rewritten as plain YAML: comments
/// and key order are not kept.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OmpConfig {
    /// Whether this program uses the top-level LLM gateway.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub use_llm_gateway: bool,
    /// Model ID for each oh-my-pi model role (`default`, `smol`, `task`,
    /// `plan` and so on), written to `modelRoles` in `config.yml`.
    ///
    /// `default` is required when a top-level `llmGateway` is configured.
    /// Roles left out keep the user's own selection. If `models` is empty,
    /// agentdesktop creates a catalog entry for every model named here.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub model_roles: BTreeMap<String, String>,
    /// Extra oh-my-pi model objects, keyed by model ID.
    ///
    /// Each value is an arbitrary oh-my-pi `models.yml` model object. The map
    /// key sets its `id`. Generated gateway `baseUrl` and `apiKey` values take
    /// precedence, including per-model URLs. When this map is non-empty, every
    /// `modelRoles` value must name one of its keys. Every key must contain a
    /// non-whitespace character.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub models: BTreeMap<String, serde_json::Value>,
    /// oh-my-pi API dialect for the managed provider. Defaults to `anthropic-messages`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api: Option<OmpApi>,
    /// Arbitrary values merged into oh-my-pi's `config.yml`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub managed_config: BTreeMap<String, serde_json::Value>,
}

/// API dialect oh-my-pi uses for the managed LLM gateway provider.
///
/// oh-my-pi rejects the whole `models.yml`, including the user's own
/// providers, when it does not know a provider's `api`. These are its chat
/// dialects; the ones only some of its versions accept are left out.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum OmpApi {
    #[default]
    AnthropicMessages,
    OpenaiCompletions,
    OpenaiResponses,
    OpenaiCodexResponses,
    AzureOpenaiResponses,
    BedrockConverseStream,
    GoogleGenerativeAi,
    GoogleVertex,
}

impl OmpApi {
    /// The name oh-my-pi uses in `models.yml`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AnthropicMessages => "anthropic-messages",
            Self::OpenaiCompletions => "openai-completions",
            Self::OpenaiResponses => "openai-responses",
            Self::OpenaiCodexResponses => "openai-codex-responses",
            Self::AzureOpenaiResponses => "azure-openai-responses",
            Self::BedrockConverseStream => "bedrock-converse-stream",
            Self::GoogleGenerativeAi => "google-generative-ai",
            Self::GoogleVertex => "google-vertex",
        }
    }
}

/// Upstream authentication selected by a managed agent.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum ProgramAuthentication {
    /// Offer the model provider subscription associated with the local user.
    /// The user may skip it and continue with gateway identity only.
    Subscription,
}

/// Loads and validates a daemon YAML configuration file from `path`.
pub fn load_daemon(path: &Path) -> anyhow::Result<DaemonConfig> {
    let contents = std::fs::read_to_string(path)
        .with_context(|| format!("read configuration from {}", path.display()))?;
    parse_daemon_file(&contents)
        .with_context(|| format!("parse configuration from {}", path.display()))
}

/// The daemon's own configuration file. A document the controller sends has no
/// `controller` section, so the rule that ties telemetry to one applies only
/// here.
fn parse_daemon_file(contents: &str) -> anyhow::Result<DaemonConfig> {
    let config = parse_local_daemon(contents)?;
    // allowedGatewayOrigins limits the controller, so it cannot open up
    // plain HTTP for a gateway set here.
    if let Some(gateway) = &config.llm_gateway {
        for (field, url) in gateway_credential_urls(gateway) {
            if is_plain_http_to_remote_host(url) {
                anyhow::bail!(
                    "{field} in the local configuration must use HTTPS or a loopback host; plain HTTP to another host is not supported"
                );
            }
        }
    }
    if config.controller.is_none() && !config.telemetry.is_empty() {
        anyhow::bail!(
            "telemetry requires a controller; a daemon without one has nowhere to send the events"
        );
    }
    Ok(config)
}

/// Loads and validates a controller YAML configuration file from `path`.
pub fn load_controller(path: &Path) -> anyhow::Result<ControllerConfig> {
    let contents = std::fs::read_to_string(path)
        .with_context(|| format!("read controller configuration from {}", path.display()))?;
    let mut config = parse_controller(&contents)
        .with_context(|| format!("parse controller configuration from {}", path.display()))?;
    let directory = path.parent().unwrap_or_else(|| Path::new("."));
    if let Some(daemon) = &mut config.daemon_config {
        if let Some(path) = &mut daemon.path {
            resolve_relative(path, directory);
        }
        if let Some(path) = &mut daemon.assignments_path {
            resolve_relative(path, directory);
        }
        if let Some(seed) = daemon
            .database
            .as_mut()
            .and_then(|database| database.seed_path.as_mut())
        {
            resolve_relative(seed, directory);
        }
    }
    if let Some(tokens) = &mut config.enrollment_tokens {
        for issuer in &mut tokens.issuers {
            if let Some(path) = &mut issuer.public_key_path {
                resolve_relative(path, directory);
            }
            for key in &mut issuer.public_keys {
                resolve_relative(&mut key.path, directory);
            }
        }
    }
    if let Some(gateway) = &mut config.gateway_jwt {
        resolve_relative(&mut gateway.private_key, directory);
    }
    if let Some(usage) = &mut config.usage {
        resolve_relative(&mut usage.token_file, directory);
    }
    if let ControllerAdminAccess::Authenticated(admin) = &mut config.admin_listener.access {
        admin.config_directory = directory.to_path_buf();
        if let ControllerAdminTransport::Tls { certificate, key } = &mut admin.transport {
            resolve_relative(certificate, directory);
            resolve_relative(key, directory);
        }
    }
    match &mut config.tls {
        ControllerTlsConfig::Directory(path) => resolve_relative(path, directory),
        ControllerTlsConfig::Files(tls) => {
            resolve_relative(&mut tls.certificate, directory);
            resolve_relative(&mut tls.key, directory);
            resolve_relative(&mut tls.client_ca_certificate, directory);
            resolve_relative(&mut tls.client_ca_key, directory);
        }
    }
    Ok(config)
}

/// Parses and validates a controller YAML configuration document.
pub fn parse_controller(contents: &str) -> anyhow::Result<ControllerConfig> {
    let config: ControllerConfig =
        crate::serdes::yamlviajson::from_str(contents).context("parse controller configuration")?;
    match &config.admin_listener.access {
        ControllerAdminAccess::Local if !config.admin_listener.listen.ip().is_loopback() => {
            anyhow::bail!(
                "adminListener.listen must use a loopback address with local adminListener.access"
            );
        }
        ControllerAdminAccess::Local => {}
        ControllerAdminAccess::Authenticated(admin) => validate_admin_authenticated(admin)?,
    }
    let oidc = &config.oidc;
    if oidc.client_id.trim().is_empty() {
        anyhow::bail!("oidc.clientId cannot be empty");
    }
    let issuer = Url::parse(&oidc.issuer).context("parse oidc.issuer URL")?;
    match issuer.scheme() {
        "https" => {}
        "http" if config.allow_insecure_dev => {}
        "http" => anyhow::bail!(
            "oidc.issuer must use HTTPS; allowInsecureDev is only for isolated development"
        ),
        scheme => anyhow::bail!("oidc.issuer must use HTTPS, got {scheme}"),
    }
    Url::parse(&oidc.redirect_uri).context("parse oidc.redirectUri URL")?;
    if let Some(daemon) = &config.daemon_config {
        match (&daemon.path, &daemon.database) {
            (Some(_), None) => {
                if daemon.revision == Some(0) {
                    anyhow::bail!("daemonConfig.revision must be greater than zero");
                }
            }
            (None, Some(_)) => {
                if daemon.revision.is_some() {
                    anyhow::bail!("daemonConfig.revision is only valid with daemonConfig.path");
                }
                if daemon.assignments_path.is_some() {
                    anyhow::bail!(
                        "daemonConfig.assignmentsPath is only valid with daemonConfig.path"
                    );
                }
            }
            (Some(_), Some(_)) => {
                anyhow::bail!("daemonConfig.path and daemonConfig.database are mutually exclusive");
            }
            (None, None) => {
                anyhow::bail!("daemonConfig must contain either path or database");
            }
        }
    }
    if let Some(tokens) = &config.enrollment_tokens {
        if tokens.audience.trim().is_empty() {
            anyhow::bail!("enrollmentTokens.audience cannot be empty");
        }
        if tokens.issuers.is_empty() {
            anyhow::bail!("enrollmentTokens.issuers cannot be empty");
        }
        let mut names = std::collections::BTreeSet::new();
        for issuer in &tokens.issuers {
            if issuer.name.trim().is_empty() {
                anyhow::bail!("enrollmentTokens.issuers has an entry with an empty name");
            }
            if !names.insert(&issuer.name) {
                anyhow::bail!("enrollmentTokens.issuers.{} is defined twice", issuer.name);
            }
            validate_enrollment_token_keys(issuer)?;
        }
    }
    if let Some(gateway) = &config.gateway_jwt {
        if gateway.issuer.trim().is_empty() {
            anyhow::bail!("gatewayJwt.issuer cannot be empty");
        }
        if gateway.key_id.trim().is_empty() {
            anyhow::bail!("gatewayJwt.keyId cannot be empty");
        }
        if gateway.lifetime.is_zero() {
            anyhow::bail!("gatewayJwt.lifetime must be greater than zero");
        }
    }
    // Each listener needs its own port. The gateway listener starts only with
    // gatewayJwt, and the metrics listener only when it is set.
    let mut listeners = vec![
        (
            "fleetListener.listen",
            config.fleet_listener.listen,
            Some(default_fleet_listen()),
        ),
        (
            "adminListener.listen",
            config.admin_listener.listen,
            Some(default_admin_listen()),
        ),
    ];
    if config.gateway_jwt.is_some() {
        listeners.push((
            "gatewayListener.listen",
            config.gateway_listener.listen,
            Some(default_gateway_listen()),
        ));
    }
    if let Some(metrics) = &config.metrics_listener {
        listeners.push(("metricsListener.listen", metrics.listen, None));
    }
    let described = |field: &str, address: &SocketAddr, default: &Option<SocketAddr>| match default
    {
        Some(default) => format!("{field} ({address}, default {default})"),
        None => format!("{field} ({address})"),
    };
    for (index, (field, address, default)) in listeners.iter().enumerate() {
        for (other_field, other, other_default) in &listeners[index + 1..] {
            if address.port() == other.port() {
                anyhow::bail!(
                    "{} and {} use the same port; each listener needs its own port",
                    described(field, address, default),
                    described(other_field, other, other_default)
                );
            }
        }
    }
    config.fleet_listener.limits.validate()?;
    config.telemetry.validate()?;
    let admin = &config.admin_listener.limits;
    let gateway = &config.gateway_listener.limits;
    let metrics = config
        .metrics_listener
        .as_ref()
        .map(|listener| listener.limits);
    for (field, zero) in [
        (
            "adminListener.limits.maxConnections",
            admin.max_connections == 0,
        ),
        (
            "adminListener.limits.connectionsPerAddress",
            admin.connections_per_address == 0,
        ),
        (
            "gatewayListener.limits.maxConnections",
            gateway.max_connections == 0,
        ),
        (
            "gatewayListener.limits.connectionsPerAddress",
            gateway.connections_per_address == 0,
        ),
        (
            "metricsListener.limits.maxConnections",
            metrics.is_some_and(|limits| limits.max_connections == 0),
        ),
        (
            "metricsListener.limits.connectionsPerAddress",
            metrics.is_some_and(|limits| limits.connections_per_address == 0),
        ),
    ] {
        if zero {
            anyhow::bail!("{field} must be greater than zero");
        }
    }
    Ok(config)
}

fn validate_enrollment_token_keys(issuer: &ControllerEnrollmentTokenIssuer) -> anyhow::Result<()> {
    let name = &issuer.name;
    match (&issuer.public_key_path, issuer.public_keys.is_empty()) {
        (Some(_), false) => anyhow::bail!(
            "enrollmentTokens.issuers.{name} sets both publicKeyPath and publicKeys; set one"
        ),
        (None, true) => anyhow::bail!(
            "enrollmentTokens.issuers.{name} needs publicKeyPath or a non-empty publicKeys"
        ),
        _ => {}
    }
    let ids = issuer
        .public_keys
        .iter()
        .filter_map(|key| key.id.as_deref())
        .collect::<Vec<_>>();
    if !ids.is_empty() && ids.len() != issuer.public_keys.len() {
        anyhow::bail!(
            "enrollmentTokens.issuers.{name}.publicKeys must give every key an id, or none"
        );
    }
    let mut seen = std::collections::BTreeSet::new();
    for id in ids {
        if id.trim().is_empty() {
            anyhow::bail!("enrollmentTokens.issuers.{name}.publicKeys has an empty id");
        }
        if !seen.insert(id) {
            anyhow::bail!("enrollmentTokens.issuers.{name}.publicKeys uses id {id} twice");
        }
    }
    Ok(())
}

fn validate_admin_authenticated(admin: &ControllerAdminAuthenticated) -> anyhow::Result<()> {
    let public = validate_admin_https_url(&admin.public_url, "adminListener.access.publicUrl")?;
    if public.path() != "/"
        || admin.public_url.split_once("://").is_some_and(|(_, rest)| {
            rest.split_once('/')
                .is_some_and(|(_, path)| !path.is_empty())
        })
    {
        anyhow::bail!("adminListener.access.publicUrl must be an HTTPS origin without a path");
    }
    if let ControllerAdminTransport::Tls { certificate, key } = &admin.transport {
        require_admin_path(certificate, "adminListener.access.transport.certificate")?;
        require_admin_path(key, "adminListener.access.transport.key")?;
    }
    Ok(())
}

fn validate_admin_https_url(value: &str, field: &str) -> anyhow::Result<Url> {
    let url = Url::parse(value).with_context(|| format!("parse {field} URL"))?;
    if value
        .chars()
        .any(|character| character.is_whitespace() || character.is_control())
        || !value.starts_with("https://")
        || value.contains('\\')
        || url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || value.split("://").nth(1).is_some_and(|rest| {
            rest.split('/')
                .next()
                .is_some_and(|authority| authority.contains('@'))
        })
    {
        anyhow::bail!("{field} must use HTTPS without userinfo, query, or fragment");
    }
    Ok(url)
}

fn require_admin_text(value: &str, field: &str) -> anyhow::Result<()> {
    if value.trim().is_empty() {
        anyhow::bail!("{field} cannot be empty");
    }
    Ok(())
}

fn require_admin_path(value: &Path, field: &str) -> anyhow::Result<()> {
    require_admin_text(&value.to_string_lossy(), field)
}

fn resolve_relative(path: &mut PathBuf, directory: &Path) {
    if path.is_relative() {
        *path = directory.join(&*path);
    }
}

/// Parses and validates a daemon YAML configuration document.
pub fn parse_daemon(contents: &str) -> anyhow::Result<DaemonConfig> {
    let config = parse_local_daemon(contents)?;
    if config.daemon.is_some() {
        anyhow::bail!("daemon startup settings are only allowed in the local configuration file");
    }
    Ok(config)
}

/// The longest accepted `daemon.reconcileInterval`.
const MAX_RECONCILE_INTERVAL: Duration = Duration::from_secs(30 * 24 * 60 * 60);

fn parse_local_daemon(contents: &str) -> anyhow::Result<DaemonConfig> {
    let config: DaemonConfig =
        crate::serdes::yamlviajson::from_str(contents).context("parse daemon configuration")?;
    if let Some(controller) = &config.controller {
        if !controller.address.starts_with("https://") {
            anyhow::bail!("controller address must use HTTPS");
        }
        if controller.ca_certificate_path.as_os_str().is_empty() {
            anyhow::bail!("controller.caCertificatePath cannot be empty");
        }
        validate_device_labels(&controller.labels).context("controller.labels")?;
    }
    if config.inventory_interval.is_zero() {
        anyhow::bail!("inventoryInterval must be greater than zero");
    }
    if config
        .daemon
        .as_ref()
        .and_then(|daemon| daemon.reconcile_interval)
        .is_some_and(|interval| interval.is_zero() || interval > MAX_RECONCILE_INTERVAL)
    {
        anyhow::bail!(
            "daemon.reconcileInterval must be greater than zero and at most 30 days (leave it unset for no periodic re-apply)"
        );
    }
    if let Some(limits) = config
        .daemon
        .as_ref()
        .and_then(|daemon| daemon.controller_limits.as_ref())
    {
        limits.validate()?;
    }
    if let Some(usage) = config
        .daemon
        .as_ref()
        .and_then(|daemon| daemon.usage.as_ref())
    {
        if config.controller.is_some() {
            anyhow::bail!(
                "daemon.usage is for a daemon without a controller; the controller collects usage for enrolled devices"
            );
        }
        if !usage.listen.ip().is_loopback() {
            anyhow::bail!("daemon.usage.listen must be a loopback address");
        }
    }
    validate_daemon(
        config.llm_gateway.as_ref(),
        config.sandbox.as_ref(),
        &config.programs,
    )?;
    Ok(config)
}

impl DaemonConfig {
    /// `daemon.controllerLimits`, or no limits when unset.
    pub fn controller_limits(&self) -> ControllerLimits {
        self.daemon
            .as_ref()
            .and_then(|daemon| daemon.controller_limits.clone())
            .unwrap_or_default()
    }

    /// Returns whether this configuration manages no gateway or developer tools.
    pub fn is_empty(&self) -> bool {
        self.llm_gateway.is_none()
            && self.sandbox.is_none()
            && self.telemetry.is_empty()
            && self.programs.is_empty()
    }
}

fn validate_daemon(
    llm_gateway: Option<&LlmGatewayConfig>,
    sandbox: Option<&SandboxConfig>,
    programs: &ProgramsConfig,
) -> anyhow::Result<()> {
    if sandbox.is_some() {
        if programs.claude_desktop.is_some() {
            anyhow::bail!("sandbox is not supported for Claude Desktop");
        }
        if programs.open_code.is_some() {
            anyhow::bail!("sandbox is not supported for OpenCode");
        }
        if programs.grok.is_some() {
            anyhow::bail!("sandbox is not supported for Grok Build");
        }
        if programs.cursor.is_some() {
            anyhow::bail!("sandbox is not supported for Cursor");
        }
        if programs.copilot.is_some() {
            anyhow::bail!("sandbox is not supported for GitHub Copilot CLI");
        }
        if programs.vscode.is_some() {
            anyhow::bail!("sandbox is not supported for VS Code");
        }
        if programs.pi.is_some() {
            anyhow::bail!("sandbox is not supported for Pi");
        }
        if programs.omp.is_some() {
            anyhow::bail!("sandbox is not supported for oh-my-pi");
        }
    }
    if let Some(gateway) = llm_gateway {
        if !matches!(gateway.url.scheme(), "http" | "https") {
            anyhow::bail!(
                "LLM gateway URL must use HTTP or HTTPS, got {}",
                gateway.url.scheme()
            );
        }
        if gateway.url.host().is_none() {
            anyhow::bail!("LLM gateway URL must include a host");
        }
        if !gateway.url.username().is_empty() || gateway.url.password().is_some() {
            anyhow::bail!("LLM gateway URL cannot include credentials");
        }
        if gateway.url.query().is_some() || gateway.url.fragment().is_some() {
            anyhow::bail!("LLM gateway URL cannot include a query or fragment");
        }
        if let Some(proxy_url) = &gateway.proxy_url {
            if !matches!(proxy_url.scheme(), "http" | "https") {
                anyhow::bail!(
                    "LLM gateway proxyUrl must use HTTP or HTTPS, got {}",
                    proxy_url.scheme()
                );
            }
            if proxy_url.host().is_none() {
                anyhow::bail!("LLM gateway proxyUrl must include a host");
            }
            if !proxy_url.username().is_empty() || proxy_url.password().is_some() {
                anyhow::bail!("LLM gateway proxyUrl cannot include credentials");
            }
            if proxy_url.query().is_some() || proxy_url.fragment().is_some() {
                anyhow::bail!("LLM gateway proxyUrl cannot include a query or fragment");
            }
        }
        if let Some(github) = &gateway.github_oauth {
            match github.source {
                GitHubTokenSource::DeviceFlow => {
                    let client_id = github.client_id.as_deref().unwrap_or_default();
                    if client_id.trim().is_empty() {
                        anyhow::bail!(
                            "llmGateway.githubOAuth.clientId is required when source is deviceFlow"
                        );
                    }
                }
                // clientId is accepted and ignored here, so that switching
                // source back and forth does not require editing two fields.
                GitHubTokenSource::Request => {}
            }
            if gateway.authentication.is_none() {
                anyhow::bail!("llmGateway.githubOAuth requires gateway authentication");
            }
        }
        if let Some(authentication) = &gateway.authentication {
            match authentication {
                LlmGatewayAuthentication::ControllerJwt {
                    audience,
                    allowed_client_ids,
                } => {
                    if audience.trim().is_empty() {
                        anyhow::bail!("LLM gateway JWT audience cannot be empty");
                    }
                    if allowed_client_ids.is_empty() {
                        anyhow::bail!("LLM gateway JWT allowedClientIds cannot be empty");
                    }
                    if let Some(client_id) = allowed_client_ids
                        .iter()
                        .find(|client_id| !valid_client_id(client_id))
                    {
                        anyhow::bail!("invalid LLM gateway client ID {client_id}");
                    }
                }
                LlmGatewayAuthentication::Oidc {
                    issuer,
                    client_id,
                    redirect_uri,
                    scopes,
                    allow_insecure,
                    ..
                } => {
                    if issuer.host().is_none() {
                        anyhow::bail!("LLM gateway OIDC issuer must include a host");
                    }
                    match issuer.scheme() {
                        "https" => {}
                        "http" if *allow_insecure && issuer.host_str().is_some_and(is_loopback) => {
                        }
                        "http" if *allow_insecure => anyhow::bail!(
                            "LLM gateway OIDC allowInsecure only permits loopback issuers"
                        ),
                        "http" => anyhow::bail!(
                            "LLM gateway OIDC issuer must use HTTPS; allowInsecure is only for isolated loopback development"
                        ),
                        scheme => {
                            anyhow::bail!("LLM gateway OIDC issuer must use HTTPS, got {scheme}")
                        }
                    }
                    if !issuer.username().is_empty()
                        || issuer.password().is_some()
                        || issuer.query().is_some()
                        || issuer.fragment().is_some()
                    {
                        anyhow::bail!(
                            "LLM gateway OIDC issuer cannot contain credentials, a query, or a fragment"
                        );
                    }
                    if client_id.trim().is_empty() {
                        anyhow::bail!("LLM gateway OIDC clientId cannot be empty");
                    }
                    Url::parse(redirect_uri).context("parse LLM gateway OIDC redirectUri URL")?;
                    if scopes.is_empty() || scopes.iter().any(|scope| scope.trim().is_empty()) {
                        anyhow::bail!("LLM gateway OIDC scopes cannot be empty");
                    }
                }
            }
        }
    }

    for (name, subscription, uses_gateway) in
        [
            (
                "claudeCode",
                programs.claude_code.as_ref().is_some_and(|program| {
                    program.auth == Some(ProgramAuthentication::Subscription)
                }),
                programs
                    .claude_code
                    .as_ref()
                    .is_some_and(|program| program.use_llm_gateway),
            ),
            (
                "claudeDesktop",
                programs.claude_desktop.as_ref().is_some_and(|program| {
                    program.auth == Some(ProgramAuthentication::Subscription)
                }),
                programs
                    .claude_desktop
                    .as_ref()
                    .is_some_and(|program| program.use_llm_gateway),
            ),
            (
                "codex",
                programs.codex.as_ref().is_some_and(|program| {
                    program.auth == Some(ProgramAuthentication::Subscription)
                }),
                programs
                    .codex
                    .as_ref()
                    .is_some_and(|program| program.use_llm_gateway),
            ),
        ]
    {
        if subscription && (!uses_gateway || llm_gateway.is_none()) {
            anyhow::bail!(
                "programs.{name}.auth subscription requires that program to use an LLM gateway"
            );
        }
        if subscription && llm_gateway.is_some_and(|gateway| gateway.authentication.is_none()) {
            anyhow::bail!(
                "programs.{name}.auth subscription requires oidc or controllerJwt gateway authentication"
            );
        }
        if subscription
            && llm_gateway.is_some_and(|gateway| {
                matches!(
                    gateway.authentication,
                    Some(LlmGatewayAuthentication::Oidc {
                        device_authorization: true,
                        ..
                    })
                )
            })
        {
            anyhow::bail!(
                "programs.{name}.auth subscription requires a browser sign-in and cannot be combined with llmGateway OIDC deviceAuthorization"
            );
        }
    }

    if let Some(open_code) = &programs.open_code
        && llm_gateway.is_some()
        && open_code.use_llm_gateway
    {
        let model = open_code
            .model
            .as_deref()
            .filter(|model| !model.trim().is_empty())
            .context("OpenCode requires model when llmGateway is configured")?;
        if !open_code.models.contains_key(model) {
            anyhow::bail!("OpenCode model {model} is not declared in models");
        }
    }
    if let Some(grok) = &programs.grok
        && llm_gateway.is_some()
        && grok.use_llm_gateway
    {
        let model = grok
            .model
            .as_deref()
            .filter(|model| !model.trim().is_empty())
            .context("Grok Build requires model when llmGateway is configured")?;
        if !grok.models.is_empty() && !grok.models.contains_key(model) {
            anyhow::bail!("Grok Build model {model} is not declared in models");
        }
    }
    if let Some(copilot) = &programs.copilot {
        copilot.validate()?;
        if llm_gateway.is_some() && copilot.use_llm_gateway && copilot.models.is_empty() {
            anyhow::bail!(
                "GitHub Copilot CLI requires at least one entry in models when llmGateway is configured"
            );
        }
    }
    if let Some(vscode) = &programs.vscode {
        vscode.validate()?;
        // Matched, not defaulted: a new model source must decide its own rules.
        match vscode.copilot_chat {
            VsCodeCopilotChat::OwnModels => {
                if llm_gateway.is_some() && vscode.use_llm_gateway && vscode.models.is_empty() {
                    anyhow::bail!(
                        "VS Code requires at least one entry in models when llmGateway is configured"
                    );
                }
            }
            VsCodeCopilotChat::GithubModels => {
                if vscode.use_llm_gateway
                    && llm_gateway.is_some_and(|gateway| gateway.proxy_url.is_none())
                {
                    anyhow::bail!(
                        "VS Code copilotChat githubModels requires llmGateway.proxyUrl when the gateway is used"
                    );
                }
            }
        }
    }
    if let Some(pi) = &programs.pi
        && llm_gateway.is_some()
        && pi.use_llm_gateway
    {
        let model = pi
            .model
            .as_deref()
            .filter(|model| !model.trim().is_empty())
            .context("Pi requires model when llmGateway is configured")?;
        if pi.models.keys().any(|model| model.trim().is_empty()) {
            anyhow::bail!("Pi model IDs cannot be empty");
        }
        if !pi.models.is_empty() && !pi.models.contains_key(model) {
            anyhow::bail!("Pi model {model} is not declared in models");
        }
    }
    if let Some(omp) = &programs.omp
        && llm_gateway.is_some()
        && omp.use_llm_gateway
    {
        if !omp.model_roles.contains_key("default") {
            anyhow::bail!("oh-my-pi requires modelRoles.default when llmGateway is configured");
        }
        if omp.models.keys().any(|model| model.trim().is_empty()) {
            anyhow::bail!("oh-my-pi model IDs cannot be empty");
        }
        for (role, model) in &omp.model_roles {
            if role.trim().is_empty() {
                anyhow::bail!("oh-my-pi model role names cannot be empty");
            }
            if model.trim().is_empty() {
                anyhow::bail!("oh-my-pi model role {role} has no model");
            }
            if !omp.models.is_empty() && !omp.models.contains_key(model) {
                anyhow::bail!("oh-my-pi model {model} of role {role} is not declared in models");
            }
        }
    }
    Ok(())
}

fn is_loopback(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]")
}

/// The gateway URLs that gateway credentials (controller JWTs, OIDC tokens,
/// subscription and GitHub tokens) are sent to, with their field names.
fn gateway_credential_urls(gateway: &LlmGatewayConfig) -> Vec<(&'static str, &Url)> {
    let mut urls = vec![("llmGateway.url", &gateway.url)];
    if let Some(proxy_url) = &gateway.proxy_url {
        urls.push(("llmGateway.proxyUrl", proxy_url));
    }
    urls
}

/// Returns whether `url` sends gateway credentials in cleartext over the
/// network: plain HTTP to a host that is not loopback.
fn is_plain_http_to_remote_host(url: &Url) -> bool {
    url.scheme() == "http" && !url.host_str().is_some_and(is_loopback)
}

/// Returns whether a caller-provided LLM gateway client identifier is valid.
pub fn valid_client_id(client_id: &str) -> bool {
    !client_id.is_empty()
        && client_id.len() <= 64
        && client_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn default_true() -> bool {
    true
}

fn is_true(value: &bool) -> bool {
    *value
}

#[cfg(test)]
mod tests {
    use super::{
        DaemonConfig, LlmGatewayAuthentication, OmpApi, load_controller, parse_controller,
        parse_daemon,
    };

    fn admin_document() -> serde_json::Value {
        serde_json::json!({
            "oidc": {"issuer": "https://enrollment.example", "clientId": "devices"},
            "tls": "fleet-tls",
            "adminListener": {
                "listen": "0.0.0.0:8080",
                "access": {
                    "mode": "authenticated",
                    "publicUrl": "https://admin.example",
                    "transport": {"mode": "proxy"},
                    "provider": {
                        "oidc": {"issuer": "https://identity.example", "clientSecretFile": "admin-secret"}
                    }
                }
            }
        })
    }

    #[test]
    fn controller_config_debug_output_redacts_the_database_url() {
        let mut document = admin_document();
        document["databaseUrl"] =
            serde_json::json!("postgres://agentdesktop:db-secret@db.example/agentdesktop");
        let config = parse_controller(&document.to_string()).expect("controller config");
        let debug = format!("{config:?}");
        assert!(!debug.contains("db-secret"), "{debug}");
        assert!(debug.contains("enrollment.example"), "{debug}");
    }

    #[test]
    fn daemon_config_file_mode_keeps_the_legacy_revision_default() {
        let mut document = admin_document();
        document["daemonConfig"] = serde_json::json!({"path": "daemon.yaml"});
        let config = parse_controller(&document.to_string()).expect("file mode config");
        let daemon = config.daemon_config.expect("daemon config");
        assert_eq!(
            daemon.path.as_deref(),
            Some(std::path::Path::new("daemon.yaml"))
        );
        assert_eq!(daemon.file_revision(), 1);
    }

    #[test]
    fn daemon_config_database_mode_and_source_validation() {
        let mut document = admin_document();
        document["daemonConfig"] = serde_json::json!({"database": {"seedPath": "seed.yaml"}});
        let config = parse_controller(&document.to_string()).expect("database mode config");
        let daemon = config.daemon_config.expect("daemon config");
        assert!(daemon.path.is_none());
        assert_eq!(
            daemon.database.and_then(|database| database.seed_path),
            Some(std::path::PathBuf::from("seed.yaml"))
        );

        for daemon in [
            serde_json::json!({}),
            serde_json::json!({"path": "daemon.yaml", "database": {}}),
            serde_json::json!({"database": {}, "revision": 2}),
        ] {
            let mut document = admin_document();
            document["daemonConfig"] = daemon;
            assert!(
                parse_controller(&document.to_string()).is_err(),
                "accepted invalid source: {}",
                document["daemonConfig"]
            );
        }

        let mut document = admin_document();
        document["daemonConfig"] = serde_json::json!({"path": "daemon.yaml", "revision": 0});
        assert!(
            parse_controller(&document.to_string())
                .unwrap_err()
                .to_string()
                .contains("revision must be greater than zero")
        );
    }

    #[test]
    fn daemon_config_assignments_are_file_mode_only_and_resolved_relative() {
        let mut document = admin_document();
        document["daemonConfig"] = serde_json::json!({
            "database": {},
            "assignmentsPath": "assignments.yaml"
        });
        assert!(
            parse_controller(&document.to_string())
                .unwrap_err()
                .to_string()
                .contains("assignmentsPath is only valid with daemonConfig.path")
        );

        let directory = std::env::temp_dir().join(format!(
            "agentdesktop-controller-assignments-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory).expect("create config directory");
        let path = directory.join("controller.yaml");
        document["daemonConfig"] = serde_json::json!({
            "path": "daemon.yaml",
            "assignmentsPath": "fleet/assignments.yaml"
        });
        std::fs::write(&path, document.to_string()).expect("write controller config");
        let daemon = load_controller(&path)
            .expect("load controller config")
            .daemon_config
            .expect("daemon config");
        assert_eq!(
            daemon.assignments_path,
            Some(directory.join("fleet/assignments.yaml"))
        );
        std::fs::remove_dir_all(directory).expect("remove config directory");
    }

    #[test]
    fn daemon_config_seed_path_is_resolved_relative_to_controller_file() {
        let directory = std::env::temp_dir().join(format!(
            "agentdesktop-controller-config-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory).expect("create config directory");
        let path = directory.join("controller.yaml");
        let mut document = admin_document();
        document["daemonConfig"] =
            serde_json::json!({"database": {"seedPath": "seed/daemon.yaml"}});
        std::fs::write(&path, document.to_string()).expect("write controller config");

        let config = load_controller(&path).expect("load controller config");
        assert_eq!(
            config
                .daemon_config
                .and_then(|daemon| daemon.database)
                .and_then(|database| database.seed_path),
            Some(directory.join("seed/daemon.yaml"))
        );
        std::fs::remove_dir_all(directory).expect("remove config directory");
    }

    #[test]
    fn admin_local_default_is_loopback_only_including_ipv6() {
        let mut document = admin_document();
        document.as_object_mut().unwrap().remove("adminListener");
        let config = parse_controller(&document.to_string()).unwrap();
        assert!(matches!(
            config.admin_listener.access,
            super::ControllerAdminAccess::Local
        ));
        assert_eq!(
            config.admin_listener.listen,
            "127.0.0.1:8080".parse().unwrap()
        );
        for listen in ["127.0.0.1:8080", "127.12.34.56:8080", "[::1]:8080"] {
            document["adminListener"] = serde_json::json!({ "listen": listen });
            assert!(parse_controller(&document.to_string()).is_ok(), "{listen}");
        }
        for listen in [
            "0.0.0.0:8080",
            "[::]:8080",
            "192.0.2.1:8080",
            "[::ffff:127.0.0.1]:8080",
        ] {
            document["adminListener"] = serde_json::json!({ "listen": listen });
            assert!(parse_controller(&document.to_string()).is_err(), "{listen}");
        }
    }

    #[test]
    fn audit_stream_defaults_to_stdout_and_can_be_turned_off() {
        let mut document = admin_document();
        let config = parse_controller(&document.to_string()).unwrap();
        assert_eq!(config.audit.stream, super::ControllerAuditStream::Stdout);
        // YAML, not JSON: `none` must be the variant, not a null.
        document.as_object_mut().unwrap().remove("adminListener");
        let yaml = format!(
            "{}\naudit:\n  stream: none\n",
            crate::serdes::yamlviajson::to_string(&document).unwrap()
        );
        let config = parse_controller(&yaml).unwrap();
        assert_eq!(config.audit.stream, super::ControllerAuditStream::None);
    }

    #[test]
    fn admin_authenticated_keeps_provider_settings_opaque() {
        let config = parse_controller(&admin_document().to_string()).unwrap();
        let super::ControllerAdminAccess::Authenticated(admin) = &config.admin_listener.access
        else {
            panic!("expected authenticated");
        };
        assert_eq!(
            admin.provider["oidc"]["clientSecretFile"],
            serde_json::json!("admin-secret")
        );
        let serialized = serde_json::to_value(&config).unwrap();
        assert_eq!(
            serialized["adminListener"]["access"]["mode"],
            "authenticated"
        );
        assert_eq!(
            serialized["adminListener"]["access"]["publicUrl"],
            "https://admin.example"
        );
        assert!(
            serialized["adminListener"]["access"]
                .get("configDirectory")
                .is_none()
        );
        assert_eq!(
            serialized["adminListener"]["access"]["provider"],
            admin_document()["adminListener"]["access"]["provider"]
        );
        parse_controller(&serialized.to_string()).unwrap();
    }

    #[test]
    fn admin_authenticated_rejects_unsafe_exposure_even_in_dev_mode() {
        use serde_json::json;
        let cases = [
            (
                "/adminListener/access/publicUrl",
                json!("http://admin.example"),
            ),
            (
                "/adminListener/access/publicUrl",
                json!("https://admin.example/path"),
            ),
            (
                "/adminListener/access/publicUrl",
                json!("https://admin.example/a/.."),
            ),
            (
                "/adminListener/access/publicUrl",
                json!("https://admin.example/?a=1"),
            ),
            (
                "/adminListener/access/publicUrl",
                json!("https://admin.example/#fragment"),
            ),
            (
                "/adminListener/access/publicUrl",
                json!("https://@admin.example"),
            ),
            (
                "/adminListener/access/publicUrl",
                json!("https://user@admin.example"),
            ),
            (
                "/adminListener/access/publicUrl",
                json!("https://admin.exa\nmple"),
            ),
            (
                "/adminListener/access/transport",
                json!({"mode":"tls", "certificate":"", "key":"key.pem"}),
            ),
            (
                "/adminListener/access/transport",
                json!({"mode":"tls", "certificate":"cert.pem", "key":""}),
            ),
            (
                "/adminListener/access/transport",
                json!({"mode":"plaintext"}),
            ),
            ("/adminListener/access/provider", json!("settings")),
            ("/adminListener/access/provider", json!(["settings"])),
            ("/adminListener/access/configDirectory", json!("/etc")),
            ("/adminListener/access/unknownSetting", json!(true)),
        ];
        for (pointer, value) in cases {
            let mut document = admin_document();
            document["allowInsecureDev"] = true.into();
            let (parent, key) = pointer.rsplit_once('/').unwrap();
            document.pointer_mut(parent).unwrap()[key] = value.clone();
            assert!(
                parse_controller(&document.to_string()).is_err(),
                "accepted invalid {pointer}={value}"
            );
        }
        for field in ["publicUrl", "transport", "provider"] {
            let mut document = admin_document();
            document["adminListener"]["access"]
                .as_object_mut()
                .unwrap()
                .remove(field);
            assert!(parse_controller(&document.to_string()).is_err(), "{field}");
        }
    }

    #[test]
    fn admin_paths_resolve_from_config_directory() {
        let directory = std::env::current_dir()
            .unwrap()
            .join(format!(".admin-config-test-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let mut document = admin_document();
        document["adminListener"]["access"]["transport"] = serde_json::json!({
            "mode":"tls", "certificate":"admin-cert.pem", "key":"admin-key.pem"
        });
        let path = directory.join("controller.yaml");
        std::fs::write(&path, document.to_string()).unwrap();
        let result = load_controller(&path);
        std::fs::remove_dir_all(&directory).unwrap();
        let super::ControllerAdminAccess::Authenticated(admin) =
            result.unwrap().admin_listener.access
        else {
            panic!("expected authenticated");
        };
        assert_eq!(admin.config_directory, directory);
        assert_eq!(
            admin.resolve_path(std::path::Path::new("admin-secret")),
            directory.join("admin-secret")
        );
        assert_eq!(
            admin.resolve_path(std::path::Path::new("/run/secrets/admin")),
            std::path::Path::new("/run/secrets/admin")
        );
        let super::ControllerAdminTransport::Tls { certificate, key } = admin.transport else {
            panic!("expected tls");
        };
        assert_eq!(certificate, directory.join("admin-cert.pem"));
        assert_eq!(key, directory.join("admin-key.pem"));
    }

    #[test]
    fn startup_settings_are_local_only_and_reject_unknown_fields() {
        let yaml = "daemon:\n  user: true\n  stateDir: /tmp/device\n  socket: /tmp/device.sock\n";
        let config = super::parse_local_daemon(yaml).unwrap();
        let startup = config.daemon.unwrap();
        assert!(startup.user);
        assert_eq!(
            startup.state_dir.unwrap(),
            std::path::Path::new("/tmp/device")
        );
        assert_eq!(
            startup.socket.unwrap(),
            std::path::Path::new("/tmp/device.sock")
        );
        assert!(
            parse_daemon(yaml)
                .unwrap_err()
                .to_string()
                .contains("only allowed in the local")
        );
        assert!(super::parse_local_daemon("daemon: { stateDr: /tmp/device }").is_err());
    }

    #[test]
    fn pi_startup_paths_are_local_only() {
        let yaml = "daemon:\n  pi:\n    models: custom/pi-models.json\n    settings: custom/pi-settings.json\n";
        let config = super::parse_local_daemon(yaml).expect("local Pi paths are supported");
        let value = serde_json::to_value(config).unwrap();
        assert_eq!(value["daemon"]["pi"]["models"], "custom/pi-models.json");
        assert_eq!(value["daemon"]["pi"]["settings"], "custom/pi-settings.json");
        assert!(
            parse_daemon(yaml)
                .unwrap_err()
                .to_string()
                .contains("only allowed in the local")
        );
        assert!(super::parse_local_daemon("daemon: { pi: { model: wrong } }").is_err());
    }

    #[test]
    fn daemon_configuration_supports_local_and_managed_options() {
        let document = r#"
controller:
  address: https://127.0.0.1:8443
  caCertificatePath: controller-ca.pem
llmGateway:
  url: http://127.0.0.1:8080
programs: { claudeCode: { useLlmGateway: false } }
"#;

        let daemon = parse_daemon(document).expect("valid daemon configuration");
        assert!(daemon.controller.is_some());
        assert!(daemon.llm_gateway.is_some());
        assert!(!daemon.programs.claude_code.unwrap().use_llm_gateway);
    }

    #[test]
    fn user_program_choice_is_off_unless_the_policy_allows_it() {
        let default = parse_daemon("programs: {}").expect("valid daemon configuration");
        assert!(!default.program_selection.allow_user_choice);
        assert!(
            !serde_json::to_string(&default)
                .unwrap()
                .contains("programSelection"),
            "the default is not serialized"
        );

        let allowed = parse_daemon("programSelection: { allowUserChoice: true }")
            .expect("valid daemon configuration");
        assert!(allowed.program_selection.allow_user_choice);
        assert!(parse_daemon("programSelection: { allowUserChoise: true }").is_err());
    }

    #[test]
    fn daemon_inventory_interval_defaults_and_parses_durations() {
        let default = parse_daemon("programs: {}").expect("valid daemon configuration");
        assert_eq!(
            default.inventory_interval,
            std::time::Duration::from_secs(15 * 60)
        );
        assert_eq!(
            DaemonConfig::default().inventory_interval,
            default.inventory_interval
        );

        let configured = parse_daemon("inventoryInterval: 2m").expect("valid daemon configuration");
        assert_eq!(
            configured.inventory_interval,
            std::time::Duration::from_secs(120)
        );
    }

    #[test]
    fn daemon_inventory_interval_rejects_zero() {
        let error = parse_daemon("inventoryInterval: 0s")
            .expect_err("a zero inventory interval is not schedulable");
        assert!(
            error.to_string().contains("inventoryInterval"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn daemon_reconcile_interval_is_unset_by_default_and_parses_humantime() {
        let default =
            super::parse_local_daemon("programs: {}").expect("valid daemon configuration");
        assert!(default.daemon.is_none());

        let configured = super::parse_local_daemon("daemon:\n  reconcileInterval: 90s\n")
            .expect("valid daemon configuration");
        assert_eq!(
            configured.daemon.unwrap().reconcile_interval,
            Some(std::time::Duration::from_secs(90))
        );
    }

    #[test]
    fn daemon_reconcile_interval_rejects_zero() {
        let error = super::parse_local_daemon("daemon:\n  reconcileInterval: 0s\n")
            .expect_err("a zero reconcile interval is not schedulable");
        assert!(
            error.to_string().contains("daemon.reconcileInterval"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn daemon_reconcile_interval_rejects_more_than_thirty_days() {
        assert!(super::parse_local_daemon("daemon:\n  reconcileInterval: 30days\n").is_ok());
        let error = super::parse_local_daemon("daemon:\n  reconcileInterval: 31days\n")
            .expect_err("an interval beyond 30 days is refused");
        assert!(
            error.to_string().contains("daemon.reconcileInterval"),
            "{error}"
        );
    }

    #[test]
    fn daemon_reconcile_interval_is_rejected_in_pushed_configuration() {
        let error = parse_daemon("daemon:\n  reconcileInterval: 5m\nprograms: {}")
            .expect_err("daemon.* is local-only, like every other startup setting");
        assert!(
            error.to_string().contains("only allowed in the local"),
            "unexpected error: {error}"
        );
    }

    fn limits(origins: &str) -> super::ControllerLimits {
        let local = super::parse_local_daemon(&format!(
            "daemon:\n  controllerLimits:\n    allowedGatewayOrigins: {origins}\n"
        ))
        .expect("valid local configuration");
        local.daemon.unwrap().controller_limits.unwrap()
    }

    #[test]
    fn controller_limits_reject_an_entry_that_is_not_an_origin() {
        for entry in [
            "https://gateway.example.com/v1",
            "https://gateway.example.com/?a=b",
            "https://user@gateway.example.com",
            "file:///etc/gateway",
        ] {
            let error = super::parse_local_daemon(&format!(
                "daemon:\n  controllerLimits:\n    allowedGatewayOrigins: ['{entry}']\n"
            ))
            .expect_err(entry);
            assert!(
                error
                    .to_string()
                    .contains("must be an HTTP or HTTPS origin"),
                "{entry}: {error}"
            );
        }
    }

    #[test]
    fn controller_limits_check_the_origin_of_every_gateway_url() {
        let limits = limits("[https://gateway.example.com, 'https://login.example.com:8443']");
        let gateway = |extra: &str| {
            parse_daemon(&format!(
                "llmGateway:\n  url: https://gateway.example.com/anthropic\n{extra}"
            ))
            .unwrap()
        };
        let oidc = |issuer: &str| {
            format!(
                "  authentication:\n    type: oidc\n    issuer: {issuer}\n    clientId: agentdesktop\n"
            )
        };
        for accepted in [
            String::new(),
            "  proxyUrl: https://gateway.example.com:443/openai\n".to_owned(),
            oidc("https://login.example.com:8443/realms/dev"),
        ] {
            limits.check(&gateway(&accepted)).expect(&accepted);
        }
        for (rejected, field) in [
            (
                "  proxyUrl: https://evil.example.com/openai\n".to_owned(),
                "llmGateway.proxyUrl",
            ),
            (
                "  proxyUrl: http://gateway.example.com/openai\n".to_owned(),
                "llmGateway.proxyUrl",
            ),
            (
                oidc("https://login.example.com/realms/dev"),
                "llmGateway.authentication.issuer",
            ),
        ] {
            let error = limits.check(&gateway(&rejected)).expect_err(&rejected);
            assert!(error.to_string().starts_with(field), "{rejected}: {error}");
        }
        let elsewhere =
            parse_daemon("llmGateway:\n  url: https://gateway.example.com.evil.example/\n")
                .unwrap();
        assert!(limits.check(&elsewhere).is_err());
    }

    #[test]
    fn controller_limits_without_origins_allow_any_gateway_and_an_empty_list_allows_none() {
        let gateway = parse_daemon("llmGateway:\n  url: https://anywhere.example/\n").unwrap();
        super::ControllerLimits::default().check(&gateway).unwrap();
        assert!(limits("[]").check(&gateway).is_err());
        limits("[]")
            .check(&parse_daemon("programs: {}").unwrap())
            .unwrap();
    }

    #[test]
    fn telemetry_in_the_daemon_file_requires_a_controller() {
        let telemetry = "telemetry:\n  events: [tool.use]\n";
        let error = super::parse_daemon_file(telemetry).expect_err("no controller");
        assert!(
            error
                .to_string()
                .contains("telemetry requires a controller"),
            "{error}"
        );

        let with_controller = format!(
            "controller:\n  address: https://controller.example.com\n  caCertificatePath: controller-ca.pem\n{telemetry}"
        );
        super::parse_daemon_file(&with_controller).expect("telemetry with a controller");
        // A document pushed by the controller carries no controller section.
        super::parse_daemon(telemetry).expect("telemetry from the controller");
        super::parse_daemon_file("programs: {}").expect("no telemetry");
    }

    #[test]
    fn controller_labels_are_validated() {
        let controller =
            "controller:\n  address: https://controller.example.com\n  caCertificatePath: ca.pem\n";
        let config = super::parse_local_daemon(&format!(
            "{controller}  labels:\n    department: Engineering\n    ring: pilot\n    team.name_2-b: \"Platform & Tools\"\n"
        ))
        .expect("valid labels");
        let labels = config.controller.unwrap().labels;
        assert_eq!(labels["department"], "Engineering");
        assert_eq!(labels["ring"], "pilot");
        assert_eq!(labels["team.name_2-b"], "Platform & Tools");

        let too_many = (0..=super::MAX_DEVICE_LABELS)
            .map(|index| format!("    key{index}: value\n"))
            .collect::<String>();
        for labels in [
            "    \"\": value\n".to_owned(),
            "    -ring: pilot\n".to_owned(),
            "    ring.: pilot\n".to_owned(),
            "    \"ring pilot\": yes\n".to_owned(),
            "    \"ring/pilot\": yes\n".to_owned(),
            format!("    {}: value\n", "k".repeat(64)),
            format!("    ring: {}\n", "v".repeat(257)),
            "    ring: \"pilot\\nbeta\"\n".to_owned(),
            too_many,
        ] {
            let error =
                super::parse_local_daemon(&format!("{controller}  labels:\n{labels}")).unwrap_err();
            assert!(
                format!("{error:#}").contains("controller.labels"),
                "{labels}: {error:#}"
            );
        }
        super::parse_local_daemon(&format!(
            "{controller}  labels:\n    {}: {}\n    empty: \"\"\n",
            "k".repeat(63),
            "v".repeat(256)
        ))
        .expect("labels at the limits");
    }

    #[test]
    fn daemon_usage_listens_on_loopback_without_a_controller() {
        let config = super::parse_local_daemon(
            "daemon:\n  usage:\n    listen: 127.0.0.1:4319\n    tokenFile: /etc/agentdesktop/usage-token\n",
        )
        .expect("valid daemon configuration");
        let usage = config.daemon.unwrap().usage.unwrap();
        assert_eq!(usage.listen, "127.0.0.1:4319".parse().unwrap());
        assert_eq!(
            usage.token_file,
            std::path::Path::new("/etc/agentdesktop/usage-token")
        );

        for (yaml, reason) in [
            (
                "daemon:\n  usage:\n    listen: 0.0.0.0:4319\n    tokenFile: usage-token\n",
                "daemon.usage.listen must be a loopback address",
            ),
            (
                "controller:\n  address: https://controller.example.com\n  caCertificatePath: controller-ca.pem\ndaemon:\n  usage:\n    listen: 127.0.0.1:4319\n    tokenFile: usage-token\n",
                "daemon.usage is for a daemon without a controller",
            ),
        ] {
            let error = super::parse_local_daemon(yaml).expect_err(reason);
            assert!(error.to_string().contains(reason), "{error}");
        }
    }

    #[test]
    fn daemon_controller_requires_https() {
        let plaintext = r#"
controller:
  address: http://controller.example.com
  caCertificatePath: controller-ca.pem
"#;
        let error = parse_daemon(plaintext).expect_err("plaintext controller accepted");
        assert!(error.to_string().contains("must use HTTPS"), "{error}");

        let valid = r#"
controller:
  address: https://controller.example.com
  caCertificatePath: controller-ca.pem
"#;
        assert!(parse_daemon(valid).is_ok());
    }

    #[test]
    fn daemon_controller_requires_a_ca_certificate_path() {
        let missing = "controller:\n  address: https://controller.example.com\n";
        let error = parse_daemon(missing).expect_err("controller without a CA accepted");
        assert!(
            format!("{error:#}").contains("caCertificatePath"),
            "{error:#}"
        );

        let empty =
            "controller:\n  address: https://controller.example.com\n  caCertificatePath: ''\n";
        let error = parse_daemon(empty).expect_err("empty CA path accepted");
        assert!(
            error
                .to_string()
                .contains("controller.caCertificatePath cannot be empty"),
            "{error}"
        );
    }

    #[test]
    fn daemon_enrollment_token_replaces_user_sign_in() {
        let token = r#"
controller:
  address: https://controller.example.com
  caCertificatePath: controller-ca.pem
  enrollmentTokenPath: /etc/agentdesktop/enrollment-token
"#;
        let daemon = parse_daemon(token).expect("enrollment token path");
        assert_eq!(
            daemon.controller.unwrap().enrollment_token_path,
            Some(std::path::PathBuf::from(
                "/etc/agentdesktop/enrollment-token"
            ))
        );

        // Device authorization then selects how a user signs in afterwards.
        let daemon = parse_daemon(&format!("{token}  deviceAuthorization: true\n"))
            .expect("enrollment token with device authorization");
        assert!(daemon.controller.unwrap().device_authorization);
    }

    #[test]
    fn controller_enrollment_tokens_need_an_audience_and_distinct_issuers() {
        let controller = |enrollment_tokens: &str| {
            parse_controller(&format!(
                "tls: /etc/agentdesktop/tls\noidc:\n  issuer: https://idp.example.com\n  clientId: agentdesktop\nenrollmentTokens:\n{enrollment_tokens}"
            ))
        };
        let tokens = controller(
            "  audience: fleet\n  issuers:\n    - name: jamf\n      publicKeyPath: jamf.pub.pem\n      revokedIds: [batch-1]\n",
        )
        .expect("enrollment tokens")
        .enrollment_tokens
        .unwrap();
        assert_eq!(tokens.audience, "fleet");
        assert_eq!(tokens.issuers[0].revoked_ids, ["batch-1"]);

        for (invalid, message) in [
            (
                "  audience: ''\n  issuers:\n    - name: jamf\n      publicKeyPath: a.pem\n",
                "audience cannot be empty",
            ),
            (
                "  audience: fleet\n  issuers: []\n",
                "issuers cannot be empty",
            ),
            (
                "  audience: fleet\n  issuers:\n    - name: jamf\n      publicKeyPath: a.pem\n    - name: jamf\n      publicKeyPath: b.pem\n",
                "defined twice",
            ),
        ] {
            let error = controller(invalid).expect_err("invalid enrollment tokens accepted");
            assert!(error.to_string().contains(message), "{error}");
        }
    }

    #[test]
    fn controller_enrollment_token_issuers_take_one_key_or_a_list() {
        let issuer = |keys: &str| {
            parse_controller(&format!(
                "tls: /etc/agentdesktop/tls\noidc:\n  issuer: https://idp.example.com\n  clientId: agentdesktop\nenrollmentTokens:\n  audience: fleet\n  issuers:\n    - name: jamf\n{keys}"
            ))
        };
        let tokens = issuer(
            "      publicKeys:\n        - path: old.pem\n          id: '2026'\n        - path: new.pem\n          id: '2027'\n",
        )
        .expect("a list of keys with ids")
        .enrollment_tokens
        .unwrap();
        let keys: Vec<_> = tokens.issuers[0].keys().collect();
        assert_eq!(
            keys,
            [
                (Some("2026"), std::path::Path::new("old.pem")),
                (Some("2027"), std::path::Path::new("new.pem")),
            ]
        );
        issuer("      publicKeys:\n        - path: old.pem\n        - path: new.pem\n")
            .expect("a list of keys without ids");

        for (invalid, message) in [
            (
                "      publicKeyPath: a.pem\n      publicKeys:\n        - path: b.pem\n",
                "sets both publicKeyPath and publicKeys",
            ),
            ("      revokedIds: []\n", "needs publicKeyPath"),
            ("      publicKeys: []\n", "needs publicKeyPath"),
            (
                "      publicKeys:\n        - path: a.pem\n          id: a\n        - path: b.pem\n",
                "every key an id, or none",
            ),
            (
                "      publicKeys:\n        - path: a.pem\n          id: ' '\n",
                "has an empty id",
            ),
            (
                "      publicKeys:\n        - path: a.pem\n          id: a\n        - path: b.pem\n          id: a\n",
                "uses id a twice",
            ),
        ] {
            let error = issuer(invalid).expect_err("invalid issuer keys accepted");
            assert!(error.to_string().contains(message), "{error}");
        }
    }

    #[test]
    fn controller_tls_accepts_explicit_files_and_directory_shorthand() {
        let explicit = r#"
tls:
  certificate: /server.pem
  key: /server-key.pem
  clientCaCertificate: /device-ca.pem
  clientCaKey: /device-ca-key.pem
oidc:
  issuer: https://idp.example.com
  clientId: agentdesktop
"#;
        parse_controller(explicit).expect("explicit TLS files");

        let directory = r#"
tls: /etc/agentdesktop/tls
oidc:
  issuer: https://idp.example.com
  clientId: agentdesktop
"#;
        let controller = parse_controller(directory).expect("TLS directory shorthand");
        assert_eq!(
            controller.tls.files().certificate,
            std::path::PathBuf::from("/etc/agentdesktop/tls/controller.pem")
        );
    }

    #[test]
    fn controller_oidc_device_authorization_defaults_to_allowed() {
        let base = "tls: /etc/agentdesktop/tls\noidc:\n  issuer: https://idp.example.com\n  clientId: agentdesktop\n";
        assert!(parse_controller(base).unwrap().oidc.device_authorization);
        let disabled = parse_controller(&format!("{base}  deviceAuthorization: false\n")).unwrap();
        assert!(!disabled.oidc.device_authorization);
    }

    #[test]
    fn controller_gateway_listener_defaults_to_loopback_and_is_separate_from_other_listeners() {
        let base = r#"
tls: /etc/agentdesktop/tls
oidc:
  issuer: https://idp.example.com
  clientId: agentdesktop
gatewayJwt:
  privateKey: /gateway-jwt-key.pem
"#;
        let listener = parse_controller(base)
            .expect("gateway JWT without a gateway listener")
            .gateway_listener;
        assert_eq!(listener.listen, "127.0.0.1:8444".parse().unwrap());
        assert!(!listener.tls);

        let listener = parse_controller(&format!(
            "{base}gatewayListener:\n  listen: 0.0.0.0:9000\n  tls: true\n"
        ))
        .expect("HTTPS gateway listener")
        .gateway_listener;
        assert_eq!(listener.listen, "0.0.0.0:9000".parse().unwrap());
        assert!(listener.tls);

        // A configuration that moves another listener onto the default port names
        // the default, which the user did not set.
        let error = parse_controller(&format!("{base}adminListener:\n  listen: 127.0.0.1:8444\n"))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("default 127.0.0.1:8444") && error.contains("adminListener.listen"),
            "{error}"
        );
        let error = parse_controller(&format!(
            "{base}gatewayListener:\n  listen: 0.0.0.0:8443\nfleetListener:\n  listen: 0.0.0.0:8443\n"
        ))
        .unwrap_err()
        .to_string();
        assert!(error.contains("fleetListener.listen"), "{error}");

        // Without gatewayJwt the listener is not started, so its port is not checked.
        parse_controller(&format!(
            "{}adminListener:\n  listen: 127.0.0.1:8444\n",
            base.replace("gatewayJwt:\n  privateKey: /gateway-jwt-key.pem\n", "")
        ))
        .expect("no gateway listener without gatewayJwt");
        // The fleet and management listeners are always checked against each other.
        let without_gateway = base.replace("gatewayJwt:\n  privateKey: /gateway-jwt-key.pem\n", "");
        let error = parse_controller(&format!(
            "{without_gateway}fleetListener:\n  listen: 127.0.0.1:8080\n"
        ))
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("fleetListener.listen") && error.contains("adminListener.listen"),
            "{error}"
        );
        assert!(parse_controller(&format!("{base}gatewayListener:\n  path: /jwks\n")).is_err());
    }

    #[test]
    fn controller_metrics_listener_is_off_unless_set_and_needs_its_own_port() {
        let base = r#"
tls: /etc/agentdesktop/tls
oidc:
  issuer: https://idp.example.com
  clientId: agentdesktop
"#;
        assert!(
            parse_controller(base)
                .expect("no metrics listener")
                .metrics_listener
                .is_none()
        );

        let listener =
            parse_controller(&format!("{base}metricsListener:\n  listen: 0.0.0.0:9464\n"))
                .expect("metrics listener")
                .metrics_listener
                .expect("set");
        assert_eq!(listener.listen, "0.0.0.0:9464".parse().unwrap());
        assert_eq!(listener.limits.max_connections, 64);
        assert_eq!(listener.limits.connections_per_address, 64);

        // The address has no default: setting the block means choosing one.
        assert!(parse_controller(&format!("{base}metricsListener: {{}}\n")).is_err());
        assert!(
            parse_controller(&format!(
                "{base}metricsListener:\n  listen: 0.0.0.0:9464\n  tls: true\n"
            ))
            .is_err(),
            "the metrics listener serves plain HTTP only"
        );

        let error = parse_controller(&format!("{base}metricsListener:\n  listen: 0.0.0.0:8443\n"))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("fleetListener.listen (127.0.0.1:8443, default 127.0.0.1:8443)")
                && error.contains("metricsListener.listen (0.0.0.0:8443) use"),
            "{error}"
        );
    }

    #[test]
    fn controller_usage_token_file_is_relative_to_the_configuration() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "agentdesktop-usage-config-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&directory).expect("create configuration directory");
        let path = directory.join("controller.yaml");
        std::fs::write(
            &path,
            r#"
tls: /etc/agentdesktop/tls
oidc:
  issuer: https://idp.example.com
  clientId: agentdesktop
usage:
  tokenFile: secrets/usage-token
"#,
        )
        .expect("write configuration");

        let controller = load_controller(&path).expect("load controller configuration");
        assert_eq!(
            controller.usage.expect("usage configuration").token_file,
            directory.join("secrets/usage-token")
        );
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn checked_in_examples_use_their_declared_configuration_surface() {
        parse_controller(include_str!("../../../examples/claude/controller.yaml"))
            .expect("controller example");
        parse_daemon(include_str!("../../../examples/claude/agentdesktop.yaml"))
            .expect("controller-connected daemon example");
        parse_daemon(include_str!("../../../examples/claude/claude-code.yaml"))
            .expect("Claude Code daemon configuration example");
        parse_daemon(include_str!(
            "../../../examples/claude-subscription/config.yaml"
        ))
        .expect("Claude subscription user configuration example");
        super::parse_local_daemon(include_str!(
            "../../../examples/codex-subscription/config.yaml"
        ))
        .expect("Codex subscription user configuration example");
        let standalone =
            super::parse_local_daemon(include_str!("../../../examples/standalone/config.yaml"))
                .expect("standalone daemon configuration example");
        assert!(
            standalone.daemon.and_then(|daemon| daemon.usage).is_some(),
            "the standalone example receives usage from its gateway"
        );
    }

    #[test]
    fn standalone_oidc_uses_simple_native_client_defaults() {
        let daemon = parse_daemon(
            r#"
llmGateway:
  url: https://gateway.example.com
  authentication:
    type: oidc
    issuer: https://login.example.com
    clientId: agentdesktop
"#,
        )
        .expect("valid standalone OIDC configuration");

        assert!(daemon.controller.is_none());
        let Some(LlmGatewayAuthentication::Oidc {
            redirect_uri,
            scopes,
            ..
        }) = daemon
            .llm_gateway
            .and_then(|gateway| gateway.authentication)
        else {
            panic!("expected OIDC authentication");
        };
        assert_eq!(redirect_uri, "http://127.0.0.1:51327/callback");
        assert_eq!(scopes, ["openid", "offline_access"]);

        let remote_plaintext = r#"llmGateway:
  url: https://gateway.example.com
  authentication:
    type: oidc
    issuer: http://login.example.com
    clientId: agentdesktop
    allowInsecure: true
"#;
        assert!(
            parse_daemon(remote_plaintext)
                .unwrap_err()
                .to_string()
                .contains("loopback")
        );
    }

    #[test]
    fn oidc_device_authorization_is_opt_in() {
        let daemon = parse_daemon(
            r#"
llmGateway:
  url: https://gateway.example.com
  authentication:
    type: oidc
    issuer: https://login.example.com
    clientId: agentdesktop
    deviceAuthorization: true
"#,
        )
        .expect("valid OIDC device authorization configuration");
        let Some(LlmGatewayAuthentication::Oidc {
            device_authorization,
            ..
        }) = daemon
            .llm_gateway
            .and_then(|gateway| gateway.authentication)
        else {
            panic!("expected OIDC authentication");
        };
        assert!(device_authorization);

        let subscription = r#"
llmGateway:
  url: https://gateway.example.com
  authentication:
    type: oidc
    issuer: https://login.example.com
    clientId: agentdesktop
    deviceAuthorization: true
programs:
  claudeCode:
    auth: subscription
"#;
        assert!(
            parse_daemon(subscription)
                .unwrap_err()
                .to_string()
                .contains("deviceAuthorization")
        );
    }

    #[test]
    fn subscription_auth_uses_helpers_for_claude_and_codex() {
        let config = parse_daemon(
            "llmGateway:\n  url: https://gateway.example.com\n  proxyUrl: https://gateway.example.com/subscription\n  authentication:\n    type: controllerJwt\n    audience: gateway\n    allowedClientIds: [claude-code, claude-desktop, codex]\nprograms:\n  claudeCode:\n    auth: subscription\n  claudeDesktop: {}\n  codex:\n    auth: subscription\n",
        )
        .unwrap();
        assert_eq!(
            config.programs.subscription_auth("claude-code"),
            Some(super::SubscriptionAuth::CredentialHelper)
        );
        assert_eq!(
            config.programs.subscription_auth("codex"),
            Some(super::SubscriptionAuth::CredentialHelper)
        );
        for client_id in ["claude-desktop", "copilot-cli", "opencode", "unknown"] {
            assert_eq!(config.programs.subscription_auth(client_id), None);
        }
        assert_eq!(
            super::ProgramsConfig::default().subscription_auth("codex"),
            None
        );
    }

    #[test]
    fn codex_subscription_requires_an_authenticated_gateway_without_a_proxy() {
        let valid = r#"
llmGateway:
  url: https://gateway.example.com
  proxyUrl: https://gateway.example.com/codex
  authentication:
    type: controllerJwt
    audience: agentgateway
    allowedClientIds: [codex]
programs:
  codex:
    auth: subscription
"#;
        let config = parse_daemon(valid).expect("valid Codex subscription configuration");
        parse_daemon(&valid.replace("  proxyUrl: https://gateway.example.com/codex\n", ""))
            .expect("Codex helper does not require proxyUrl");
        assert_eq!(
            config.programs.codex.unwrap().auth,
            Some(super::ProgramAuthentication::Subscription)
        );
        for (yaml, message) in [
            (
                "programs:\n  codex:\n    auth: subscription\n".to_owned(),
                "use an LLM gateway",
            ),
            (
                valid.replace("    auth: subscription", "    auth: subscription\n    useLlmGateway: false"),
                "use an LLM gateway",
            ),
            (
                valid.replace(
                    "  authentication:\n    type: controllerJwt\n    audience: agentgateway\n    allowedClientIds: [codex]\n",
                    "",
                ),
                "gateway authentication",
            ),
        ] {
            assert!(
                parse_daemon(&yaml).unwrap_err().to_string().contains(message),
                "expected {message} for {yaml}"
            );
        }
    }

    #[test]
    fn claude_subscription_composes_with_oidc() {
        let daemon = parse_daemon(
            r#"
llmGateway:
  url: https://gateway.example.com
  authentication:
    type: oidc
    issuer: https://login.example.com
    clientId: agentdesktop
programs:
  claudeCode:
    auth: subscription
"#,
        )
        .expect("valid Claude subscription and OIDC configuration");

        let gateway = daemon.llm_gateway.expect("LLM gateway");
        let Some(LlmGatewayAuthentication::Oidc {
            redirect_uri,
            scopes,
            ..
        }) = gateway.authentication
        else {
            panic!("expected OIDC authentication");
        };
        assert_eq!(redirect_uri, "http://127.0.0.1:51327/callback");
        assert_eq!(scopes, ["openid", "offline_access"]);
        assert_eq!(
            daemon.programs.claude_code.unwrap().auth,
            Some(super::ProgramAuthentication::Subscription)
        );
    }

    #[test]
    fn subscription_requires_gateway_identity_authentication() {
        let error = parse_daemon(
            r#"
llmGateway:
  url: https://gateway.example.com
programs:
  claudeCode:
    auth: subscription
"#,
        )
        .expect_err("subscription without identity must fail");
        assert!(format!("{error:#}").contains("requires oidc or controllerJwt"));
    }

    #[test]
    fn claude_subscription_composes_with_controller_jwt() {
        let daemon = parse_daemon(
            r#"
llmGateway:
  url: https://gateway.example.com
  authentication:
    type: controllerJwt
    audience: agentgateway
    allowedClientIds: [claude-code]
programs:
  claudeCode:
    auth: subscription
"#,
        )
        .expect("valid Claude subscription and controller JWT configuration");

        let gateway = daemon.llm_gateway.expect("LLM gateway");
        assert!(matches!(
            gateway.authentication,
            Some(LlmGatewayAuthentication::ControllerJwt { .. })
        ));
        assert_eq!(
            daemon.programs.claude_code.unwrap().auth,
            Some(super::ProgramAuthentication::Subscription)
        );
    }

    #[test]
    fn controller_jwt_requires_an_explicit_valid_client_allowlist() {
        let missing = r#"
llmGateway:
  url: https://gateway.example.com
  authentication:
    type: controllerJwt
    audience: agentgateway
"#;
        let error = parse_daemon(missing).expect_err("missing allowlist must fail");
        assert!(format!("{error:#}").contains("allowedClientIds"));

        let invalid = r#"llmGateway:
  url: https://gateway.example.com
  authentication:
    type: controllerJwt
    audience: agentgateway
    allowedClientIds: ["not a client"]
"#;
        let error = parse_daemon(invalid).expect_err("invalid allowlist entry must fail");
        assert!(format!("{error:#}").contains("invalid LLM gateway client ID"));
    }

    #[test]
    fn controller_requires_secure_remote_transports() {
        assert!(
            parse_controller(
                r#"
fleetListener:
  listen: 0.0.0.0:8443
tls: /etc/agentdesktop/tls
oidc:
  issuer: http://idp.example.com
  clientId: agentdesktop
"#,
            )
            .is_err()
        );
        parse_controller(
            r#"
fleetListener:
  listen: 0.0.0.0:8443
allowInsecureDev: true
tls: /etc/agentdesktop/tls
oidc:
  issuer: http://idp.example.com
  clientId: agentdesktop
"#,
        )
        .expect("explicit insecure development configuration");
    }

    #[test]
    fn controller_admin_and_gateway_limits_default_and_parse() {
        let base = r#"
tls: /etc/agentdesktop/tls
oidc:
  issuer: https://idp.example.com
  clientId: agentdesktop
"#;
        let config = parse_controller(base).expect("defaults");
        assert_eq!(config.admin_listener.limits.max_connections, 256);
        assert_eq!(config.admin_listener.limits.connections_per_address, 256);
        assert_eq!(config.gateway_listener.limits.max_connections, 1024);
        assert_eq!(config.gateway_listener.limits.connections_per_address, 64);

        let config = parse_controller(&format!(
            "{base}adminListener:\n  limits:\n    maxConnections: 32\ngatewayListener:\n  limits:\n    connectionsPerAddress: 500\n"
        ))
        .expect("configured limits");
        assert_eq!(config.admin_listener.limits.max_connections, 32);
        assert_eq!(
            config.admin_listener.limits.connections_per_address, 256,
            "unset fields keep their listener's defaults"
        );
        assert_eq!(config.gateway_listener.limits.connections_per_address, 500);
        assert_eq!(config.gateway_listener.limits.max_connections, 1024);

        for (document, field) in [
            (
                "adminListener:\n  limits:\n    maxConnections: 0\n",
                "adminListener.limits.maxConnections",
            ),
            (
                "gatewayListener:\n  limits:\n    connectionsPerAddress: 0\n",
                "gatewayListener.limits.connectionsPerAddress",
            ),
            (
                "metricsListener:\n  listen: 0.0.0.0:9464\n  limits:\n    maxConnections: 0\n",
                "metricsListener.limits.maxConnections",
            ),
        ] {
            let error = parse_controller(&format!("{base}{document}")).unwrap_err();
            assert!(error.to_string().contains(field), "{error}");
        }
        for old in [
            "fleetListen: 0.0.0.0:8443\n",
            "adminListen: 127.0.0.1:8080\n",
            "adminAccess:\n  mode: local\n",
            "fleetLimits: {}\n",
        ] {
            assert!(parse_controller(&format!("{base}{old}")).is_err(), "{old}");
        }
    }

    #[test]
    fn controller_fleet_limits_default_and_parse() {
        let base = r#"
tls: /etc/agentdesktop/tls
oidc:
  issuer: https://idp.example.com
  clientId: agentdesktop
"#;
        assert_eq!(
            parse_controller(base)
                .expect("defaults")
                .fleet_listener
                .limits,
            super::ControllerFleetLimitsConfig::default()
        );

        let configured = parse_controller(&format!(
            "{base}fleetListener:\n  limits:\n    connectionsPerAddress: 20000\n    enrollmentRefill: 250ms\n"
        ))
        .expect("configured limits")
        .fleet_listener
        .limits;
        assert_eq!(configured.connections_per_address, 20_000);
        assert_eq!(
            configured.enrollment_refill,
            std::time::Duration::from_millis(250)
        );
        assert_eq!(
            configured.max_connections, 50_000,
            "unset fields keep defaults"
        );
    }

    #[test]
    fn controller_fleet_limits_reject_zero() {
        let base = r#"
tls: /etc/agentdesktop/tls
oidc:
  issuer: https://idp.example.com
  clientId: agentdesktop
"#;
        for (field, zero) in [
            ("maxConnections", "0"),
            ("connectionsPerAddress", "0"),
            ("maxMessageBytes", "0"),
            ("enrollmentInFlight", "0"),
            ("enrollmentBurst", "0"),
            ("enrollmentRefill", "0s"),
            ("deviceMessageBurst", "0"),
            ("deviceMessageRefill", "0s"),
        ] {
            let error = parse_controller(&format!(
                "{base}fleetListener:\n  limits:\n    {field}: {zero}\n"
            ))
            .expect_err(field);
            assert!(
                error
                    .to_string()
                    .contains(&format!("fleetListener.limits.{field} ")),
                "{field}: {error}"
            );
        }
    }

    #[test]
    fn controller_telemetry_rate_limit_is_off_by_default_and_rejects_zero() {
        let base = r#"
tls: /etc/agentdesktop/tls
oidc:
  issuer: https://idp.example.com
  clientId: agentdesktop
"#;
        assert_eq!(
            parse_controller(base).expect("defaults").telemetry,
            super::ControllerTelemetryConfig::default()
        );
        assert!(
            parse_controller(base)
                .unwrap()
                .telemetry
                .device_rate_limit
                .is_none()
        );

        let limit = parse_controller(&format!(
            "{base}telemetry:\n  deviceRateLimit:\n    burst: 100\n    refill: 2s\n"
        ))
        .expect("configured limit")
        .telemetry
        .device_rate_limit
        .expect("limit set");
        assert_eq!(limit.burst, 100);
        assert_eq!(limit.refill, std::time::Duration::from_secs(2));

        for (field, document) in [
            ("burst", "burst: 0\n    refill: 1s"),
            ("refill", "burst: 1\n    refill: 0s"),
        ] {
            let error = parse_controller(&format!(
                "{base}telemetry:\n  deviceRateLimit:\n    {document}\n"
            ))
            .expect_err(field);
            assert!(
                error
                    .to_string()
                    .contains(&format!("telemetry.deviceRateLimit.{field} ")),
                "{field}: {error}"
            );
        }
        assert!(
            parse_controller(&format!(
                "{base}telemetry:\n  deviceRateLimit:\n    burst: 1\n"
            ))
            .is_err(),
            "a burst needs a refill"
        );
    }

    #[test]
    fn controller_telemetry_retention_is_off_by_default_and_rejects_zero() {
        let base = r#"
tls: /etc/agentdesktop/tls
oidc:
  issuer: https://idp.example.com
  clientId: agentdesktop
"#;
        assert_eq!(parse_controller(base).unwrap().telemetry.retention, None);
        assert_eq!(
            parse_controller(&format!("{base}telemetry:\n  retention: 90days\n"))
                .unwrap()
                .telemetry
                .retention,
            Some(std::time::Duration::from_secs(90 * 24 * 60 * 60))
        );
        let error = parse_controller(&format!("{base}telemetry:\n  retention: 0s\n")).unwrap_err();
        assert!(
            error.to_string().contains("telemetry.retention "),
            "{error}"
        );
    }

    #[test]
    fn rejects_an_invalid_llm_gateway_url() {
        let error = parse_daemon(
            r#"
llmGateway:
  url: ftp://gateway.example.com
"#,
        )
        .expect_err("invalid gateway should fail");

        assert!(error.to_string().contains("must use HTTP or HTTPS"));
    }

    #[test]
    fn rejects_an_invalid_llm_gateway_proxy_url() {
        for (proxy_url, message) in [
            (
                "ftp://gateway.example.com",
                "proxyUrl must use HTTP or HTTPS",
            ),
            ("file:///etc/passwd", "proxyUrl must use HTTP or HTTPS"),
            (
                "https://user:secret@gateway.example.com",
                "proxyUrl cannot include credentials",
            ),
            (
                "https://gateway.example.com/?a=b",
                "proxyUrl cannot include a query",
            ),
        ] {
            let error = parse_daemon(&format!(
                "llmGateway:\n  url: https://gateway.example.com\n  proxyUrl: {proxy_url}\n"
            ))
            .expect_err(proxy_url);
            assert!(error.to_string().contains(message), "{proxy_url}: {error}");
        }
    }

    #[test]
    fn gateway_urls_use_https_or_loopback_in_every_configuration() {
        let local = |extra: &str| super::parse_daemon_file(&format!("llmGateway:\n{extra}"));
        let pushed = |extra: &str| parse_daemon(&format!("llmGateway:\n{extra}")).unwrap();
        let no_limits = super::ControllerLimits::default();
        let https =
            "  url: https://gateway.example.com\n  proxyUrl: https://gateway.example.com/proxy\n";
        local(https).unwrap();
        no_limits.check(&pushed(https)).unwrap();
        for host in ["127.0.0.1:4000", "localhost:4000", "[::1]:4000"] {
            let loopback = format!("  url: http://{host}\n  proxyUrl: http://{host}/proxy\n");
            local(&loopback).expect(host);
            no_limits.check(&pushed(&loopback)).expect(host);
        }
        for (extra, field) in [
            (
                "  url: http://gateway.example.com\n  proxyUrl: https://gateway.example.com\n",
                "llmGateway.url",
            ),
            (
                "  url: https://gateway.example.com\n  proxyUrl: http://gateway.example.com\n",
                "llmGateway.proxyUrl",
            ),
        ] {
            // Standalone: allowedGatewayOrigins limits only the controller,
            // so nothing opens up plain HTTP for a local gateway.
            let error = local(extra).expect_err(extra);
            assert!(
                error.to_string().contains(&format!(
                    "{field} in the local configuration must use HTTPS or a loopback host"
                )),
                "{extra}: {error}"
            );
            let error = super::parse_daemon_file(&format!(
                "daemon:\n  controllerLimits:\n    allowedGatewayOrigins: [http://gateway.example.com, https://gateway.example.com]\nllmGateway:\n{extra}"
            ))
            .expect_err(extra);
            assert!(error.to_string().contains(field), "{extra}: {error}");

            // Pushed: refused without limits and when the http:// origin is
            // not listed, accepted when it is.
            let config = pushed(extra);
            for limits in [no_limits.clone(), limits("[https://gateway.example.com]")] {
                let error = limits.check(&config).expect_err(extra);
                assert!(
                    error
                        .downcast_ref::<super::OutsideControllerLimits>()
                        .is_some()
                        && error.to_string().starts_with(&format!(
                            "{field} uses plain HTTP to a host that is not loopback"
                        )),
                    "{extra}: {error}"
                );
            }
            limits("[http://gateway.example.com, https://gateway.example.com]")
                .check(&config)
                .expect(extra);
        }
        // The listed origin is exact: another port is not covered.
        let other_port = pushed("  url: http://gateway.example.com:8080\n");
        assert!(
            limits("[http://gateway.example.com]")
                .check(&other_port)
                .is_err()
        );
        // The scheme's default port is the same origin, written or not.
        limits("[http://gateway.example.com]")
            .check(&pushed("  url: http://gateway.example.com:80/v1\n"))
            .expect("explicit default port");
        limits("[http://gateway.example.com:80]")
            .check(&pushed("  url: http://gateway.example.com/v1\n"))
            .expect("implicit default port");
    }

    #[test]
    fn open_code_requires_a_declared_gateway_model() {
        let error = parse_daemon(
            r#"
llmGateway:
  url: https://gateway.example.com
programs:
  openCode:
    model: missing
    models:
      available: {}
"#,
        )
        .expect_err("undeclared model should fail");

        assert!(
            error
                .to_string()
                .contains("OpenCode model missing is not declared in models")
        );
    }

    #[test]
    fn grok_requires_a_model_when_using_the_gateway() {
        let error = parse_daemon(
            r#"
llmGateway:
  url: https://gateway.example.com
programs:
  grok: {}
"#,
        )
        .expect_err("Grok without a model should fail");

        assert!(
            error
                .to_string()
                .contains("Grok Build requires model when llmGateway is configured")
        );
    }

    #[test]
    fn grok_requires_a_declared_gateway_model_when_models_are_listed() {
        let error = parse_daemon(
            r#"
llmGateway:
  url: https://gateway.example.com
programs:
  grok:
    model: missing
    models:
      available: {}
"#,
        )
        .expect_err("undeclared Grok model should fail");

        assert!(
            error
                .to_string()
                .contains("Grok Build model missing is not declared in models")
        );
    }

    #[test]
    fn pi_parses_gateway_catalog_settings() {
        let daemon = parse_daemon(
            r#"
llmGateway:
  url: https://gateway.example.com
programs:
  pi:
    model: claude-sonnet-4-5
    api: anthropic-messages
    models:
      claude-sonnet-4-5:
        name: Claude Sonnet
"#,
        )
        .expect("valid Pi configuration");
        let pi = daemon.programs.pi.expect("Pi program");
        assert!(pi.use_llm_gateway);
        assert_eq!(pi.model.as_deref(), Some("claude-sonnet-4-5"));
        assert_eq!(pi.api.as_deref(), Some("anthropic-messages"));
        assert!(pi.models.contains_key("claude-sonnet-4-5"));
    }

    #[test]
    fn pi_requires_a_model_when_using_the_gateway() {
        let error = parse_daemon(
            r#"
llmGateway:
  url: https://gateway.example.com
programs:
  pi: {}
"#,
        )
        .expect_err("Pi without a model should fail");

        assert!(
            error
                .to_string()
                .contains("Pi requires model when llmGateway is configured")
        );
    }

    #[test]
    fn pi_requires_a_declared_gateway_model_when_models_are_listed() {
        let error = parse_daemon(
            r#"
llmGateway:
  url: https://gateway.example.com
programs:
  pi:
    model: missing
    models:
      available: {}
"#,
        )
        .expect_err("undeclared Pi model should fail");

        assert!(
            error
                .to_string()
                .contains("Pi model missing is not declared in models")
        );
    }

    #[test]
    fn pi_rejects_empty_model_ids() {
        let error = parse_daemon(
            r#"
llmGateway:
  url: https://gateway.example.com
programs:
  pi:
    model: claude-sonnet-4-5
    models:
      claude-sonnet-4-5: {}
      "": {}
"#,
        )
        .expect_err("empty Pi model id should fail");

        assert!(error.to_string().contains("Pi model IDs cannot be empty"));
    }

    #[test]
    fn omp_parses_gateway_catalog_and_model_roles() {
        let daemon = parse_daemon(
            r#"
llmGateway:
  url: https://gateway.example.com
programs:
  omp:
    api: openai-completions
    modelRoles:
      default: vendor/fast
      plan: vendor/deep
    models:
      vendor/fast:
        name: Fast
      vendor/deep:
        name: Deep
    managedConfig:
      composer:
        predictions: false
"#,
        )
        .expect("valid oh-my-pi configuration");
        let omp = daemon.programs.omp.expect("oh-my-pi program");
        assert!(omp.use_llm_gateway);
        assert_eq!(omp.api, Some(OmpApi::OpenaiCompletions));
        assert_eq!(omp.model_roles["plan"], "vendor/deep");
        assert!(omp.models.contains_key("vendor/fast"));
        assert_eq!(omp.managed_config["composer"]["predictions"], false);
    }

    #[test]
    fn omp_accepts_only_known_apis() {
        for api in [
            "anthropic-messages",
            "openai-completions",
            "openai-responses",
            "openai-codex-responses",
            "azure-openai-responses",
            "bedrock-converse-stream",
            "google-generative-ai",
            "google-vertex",
        ] {
            let daemon = parse_daemon(&format!("programs:\n  omp:\n    api: {api}\n"))
                .expect("known oh-my-pi API");
            let parsed = daemon.programs.omp.and_then(|omp| omp.api);
            assert_eq!(parsed.map(OmpApi::as_str), Some(api));
        }
        let error = parse_daemon("programs:\n  omp:\n    api: openai-completion\n")
            .expect_err("misspelled oh-my-pi API");
        let message = format!("{error:#}");
        assert!(message.contains("`openai-completion`"), "{message}");
        assert!(message.contains("`openai-completions`"), "{message}");
    }

    #[test]
    fn omp_validates_model_roles_when_using_the_gateway() {
        for (program, expected) in [
            (
                "  omp: {}\n",
                "oh-my-pi requires modelRoles.default when llmGateway is configured",
            ),
            (
                "  omp:\n    modelRoles:\n      plan: deep\n",
                "oh-my-pi requires modelRoles.default when llmGateway is configured",
            ),
            (
                "  omp:\n    modelRoles:\n      default: missing\n    models:\n      available: {}\n",
                "oh-my-pi model missing of role default is not declared in models",
            ),
            (
                "  omp:\n    modelRoles:\n      default: fast\n      plan: \"\"\n",
                "oh-my-pi model role plan has no model",
            ),
            (
                "  omp:\n    modelRoles:\n      default: fast\n    models:\n      fast: {}\n      \"\": {}\n",
                "oh-my-pi model IDs cannot be empty",
            ),
        ] {
            let yaml =
                format!("llmGateway:\n  url: https://gateway.example.com\nprograms:\n{program}");
            let error = parse_daemon(&yaml).expect_err(expected);
            assert!(error.to_string().contains(expected), "{error:#}");
        }
        // Without a gateway, or when the program opts out of it, roles are optional.
        parse_daemon("programs:\n  omp: {}\n").expect("no gateway");
        parse_daemon(
            "llmGateway:\n  url: https://gateway.example.com\nprograms:\n  omp:\n    useLlmGateway: false\n",
        )
        .expect("gateway not used");
    }

    #[test]
    fn accepts_mixed_user_and_system_programs() {
        parse_daemon(
            "programs:\n  pi: {}\n  claudeDesktop: {}\n  grok: {}\n  cursor: {}\n  copilot: {}\n  vscode: {}",
        )
        .expect("each daemon manages the programs supported in its mode");
    }
}
