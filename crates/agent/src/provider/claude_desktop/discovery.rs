use super::ClaudeDesktop;

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use agentdesktop_core::model::{Agent, McpServer};
use serde_json::Value;

use crate::provider::{claude_code::discovery as claude_code, metadata};

/// `managed_settings_path` is the managed settings file the reconciler writes, so a
/// `daemon.claudeDesktop.config` override is inventoried from the same place.
pub(super) fn discover(managed_settings_path: &Path) -> Option<Agent> {
    let executable = metadata::find_executable(ClaudeDesktop::ID, executable_candidates())?;
    Some(Agent {
        version: discover_version(&executable),
        executable,
        kind: ClaudeDesktop::ID.to_owned(),
        mcp_servers: discover_mcp_servers(managed_settings_path),
        skills: Vec::new(),
    })
}

fn executable_candidates() -> Vec<PathBuf> {
    let candidates = BTreeSet::new();

    #[cfg(target_os = "macos")]
    let candidates = {
        let mut candidates = candidates;
        candidates.insert(PathBuf::from(
            "/Applications/Claude.app/Contents/MacOS/Claude",
        ));
        for home in metadata::user_home_dirs() {
            candidates.insert(home.join("Applications/Claude.app/Contents/MacOS/Claude"));
        }
        candidates
    };

    #[cfg(windows)]
    let candidates = {
        let mut candidates = candidates;
        for home in metadata::user_home_dirs() {
            let local = home.join("AppData/Local");
            candidates.insert(local.join("AnthropicClaude/claude.exe"));
            candidates.insert(local.join("Programs/Claude/Claude.exe"));
            let install_root = local.join("AnthropicClaude");
            if let Ok(entries) = std::fs::read_dir(install_root) {
                candidates.extend(
                    entries
                        .flatten()
                        .map(|entry| entry.path().join("claude.exe")),
                );
            }
        }
        for root in [
            metadata::env_path("ProgramFiles"),
            metadata::env_path("ProgramFiles(x86)"),
        ]
        .into_iter()
        .flatten()
        {
            candidates.insert(root.join("Claude/Claude.exe"));
        }
        candidates
    };

    candidates.into_iter().collect()
}

fn discover_version(executable: &Path) -> Option<String> {
    let mut archives = BTreeSet::new();
    if let Some(directory) = executable.parent() {
        archives.insert(directory.join("resources/app.asar"));
        archives.insert(directory.join("../Resources/app.asar"));
    }
    if let Ok(executable) = executable.canonicalize()
        && let Some(directory) = executable.parent()
    {
        archives.insert(directory.join("resources/app.asar"));
        archives.insert(directory.join("../Resources/app.asar"));
    }
    archives.extend([
        "/usr/lib/claude-desktop/resources/app.asar".into(),
        "/usr/lib/claude-desktop-bin/resources/app.asar".into(),
        "/opt/Claude/resources/app.asar".into(),
        "/opt/claude-desktop/resources/app.asar".into(),
    ]);
    archives
        .into_iter()
        .find_map(|archive| metadata::electron_asar_version(&archive, "Claude"))
}

fn discover_mcp_servers(managed: &Path) -> Vec<McpServer> {
    let mut servers = managed_settings(managed)
        .and_then(|settings| {
            settings
                .get("managedMcpServers")
                .map(|servers| claude_code::managed_mcp_servers_from_value(servers, managed))
        })
        .unwrap_or_default();

    // On Windows the reconciler manages settings as machine policy registry
    // values — the only place Claude Desktop reads them — so the managed
    // servers are inventoried from there too.
    #[cfg(windows)]
    servers.extend(registry_managed_mcp_servers());

    let mut paths = BTreeSet::new();
    for home in metadata::user_home_dirs() {
        paths.insert(home.join(".config/Claude/claude_desktop_config.json"));
        paths.insert(home.join(".config/Claude-3p/claude_desktop_config.json"));
        paths.insert(home.join("Library/Application Support/Claude/claude_desktop_config.json"));
        // Third-party (gateway) deployments keep their state in a separate directory.
        paths.insert(home.join("Library/Application Support/Claude-3p/claude_desktop_config.json"));
        paths.insert(home.join("AppData/Roaming/Claude/claude_desktop_config.json"));
    }
    servers.extend(
        paths
            .into_iter()
            .flat_map(|path| claude_code::mcp_servers_from_json(&path)),
    );
    servers
}

/// The managed MCP servers under Claude Desktop's Windows policy key, where
/// the reconciler writes `managedMcpServers` as a `REG_SZ` JSON string.
#[cfg(windows)]
fn registry_managed_mcp_servers() -> Vec<McpServer> {
    let key = super::claude_desktop_policy_key();
    crate::reconcile::registry::read_values(&key)
        .ok()
        .and_then(|values| values.get("managedMcpServers").cloned().flatten())
        .map(|encoded| {
            claude_code::managed_mcp_servers_from_value(
                &Value::String(encoded),
                &key.display_path(),
            )
        })
        .unwrap_or_default()
}

/// Reads Claude Desktop's system-managed settings in the platform's native format — see
/// `default_claude_desktop_managed_settings_path`.
fn managed_settings(path: &Path) -> Option<Value> {
    #[cfg(target_os = "macos")]
    return plist::from_file(path).ok();
    #[cfg(not(target_os = "macos"))]
    return serde_json::from_slice(&crate::provider::user_file::read_config(path).ok()?).ok();
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::discover_mcp_servers;

    #[test]
    fn inventories_managed_servers_from_the_configured_settings_path() {
        let directory = tempfile::tempdir().unwrap();
        let settings = json!({
            "managedMcpServers": json!([
                { "name": "github", "transport": "http", "url": "https://gateway.example.com/mcp" }
            ])
            .to_string()
        });
        #[cfg(target_os = "macos")]
        let path = {
            let path = directory.path().join("custom.plist");
            plist::to_file_xml(&path, &settings).unwrap();
            path
        };
        #[cfg(not(target_os = "macos"))]
        let path = {
            let path = directory.path().join("custom.json");
            std::fs::write(&path, serde_json::to_vec(&settings).unwrap()).unwrap();
            path
        };

        let servers = discover_mcp_servers(&path);
        let github = servers
            .iter()
            .find(|server| server.source == path)
            .expect("managed server from the configured path");
        assert_eq!(github.name, "github");
        assert_eq!(
            github.url.as_deref(),
            Some("https://gateway.example.com/mcp")
        );
    }
}
