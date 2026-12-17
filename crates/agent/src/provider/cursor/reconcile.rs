use super::Cursor;

use std::collections::BTreeMap;
use std::path::Path;

use agentdesktop_core::config::CursorConfig;
use anyhow::Context;
use serde_json::{Value, json};
use tracing::debug;

use crate::provider::shared::{CommandSpec, render_command};
use crate::reconcile::ReconcilePlan;

/// Mode of the managed files; a looser mode is repaired on the next apply.
const MANAGED_FILE_MODE: u32 = 0o644;

const OWNER_MARKER: &[u8] = b"Agentdesktop\n";

/// Why policy keys are not applied where Cursor has no system policy file.
const NO_POLICY_FILE_REASON: &str = concat!(
    "Cursor reads no system policy file on this platform (only on macOS);",
    " the policy keys are not applied"
);

pub(super) struct Hooks<'a> {
    tool_use: Option<&'a CommandSpec>,
    session_new: Option<&'a CommandSpec>,
}

impl<'a> Hooks<'a> {
    pub(super) fn new(
        tool_use: Option<&'a CommandSpec>,
        session_new: Option<&'a CommandSpec>,
    ) -> Self {
        Self {
            tool_use,
            session_new,
        }
    }
}

pub(super) fn plan(
    cursor: &Cursor,
    hooks: Hooks<'_>,
    config: Option<&CursorConfig>,
    plan: &ReconcilePlan,
) -> anyhow::Result<()> {
    let hooks_path = cursor.hooks_path.as_path();
    let hooks_owner = owner_path(hooks_path);
    let Some(config) = config else {
        if let Some(policy_path) = &cursor.policy_path {
            remove_owned(policy_path, &owner_path(policy_path), "policy", plan)?;
        }
        return remove_owned(hooks_path, &hooks_owner, "hooks", plan);
    };

    match &cursor.policy_path {
        // An empty policy file would still be a policy source to Cursor, so
        // with no keys to manage none is left behind.
        Some(policy_path) if config.policy.is_empty() => {
            remove_owned(policy_path, &owner_path(policy_path), "policy", plan)?;
        }
        Some(policy_path) => {
            let contents = serialize_policy(config)?;
            write_owned(
                policy_path,
                &owner_path(policy_path),
                &contents,
                "policy",
                plan,
            )?;
        }
        None if config.policy.is_empty() => {}
        None => plan.report_inactive(NO_POLICY_FILE_REASON),
    }

    match hooks_file(config, &hooks) {
        Some(contents) => write_owned(hooks_path, &hooks_owner, &contents, "hooks", plan),
        None => remove_owned(hooks_path, &hooks_owner, "hooks", plan),
    }
}

/// Serializes the policy into the format Cursor reads on this platform: a
/// property list on macOS (the managed preferences domain is never read
/// from JSON), and the flat JSON object of Cursor's `policy.json` elsewhere.
#[cfg(target_os = "macos")]
fn serialize_policy(config: &CursorConfig) -> anyhow::Result<Vec<u8>> {
    let mut contents = Vec::new();
    plist::to_writer_xml(&mut contents, &config.policy)
        .context("serialize Cursor policy as a property list")?;
    Ok(contents)
}

#[cfg(not(target_os = "macos"))]
fn serialize_policy(config: &CursorConfig) -> anyhow::Result<Vec<u8>> {
    let mut contents =
        serde_json::to_vec_pretty(&config.policy).context("serialize Cursor policy")?;
    contents.push(b'\n');
    Ok(contents)
}

/// Cursor's enterprise `hooks.json` with the configured hooks followed by the
/// telemetry hooks, or `None` when there are neither. `preToolUse` runs
/// before every tool, including shell commands and MCP calls, so it is the
/// only telemetry tool hook. Cursor runs `command` through a shell, so it is
/// rendered as one string.
fn hooks_file(config: &CursorConfig, hooks: &Hooks<'_>) -> Option<Vec<u8>> {
    let mut events: BTreeMap<&str, Vec<Value>> = config
        .hooks
        .iter()
        .filter(|(_, entries)| !entries.is_empty())
        .map(|(event, entries)| {
            let entries = entries.iter().cloned().map(Value::Object).collect();
            (event.as_str(), entries)
        })
        .collect();
    let telemetry = [
        ("sessionStart", hooks.session_new),
        ("preToolUse", hooks.tool_use),
    ];
    for (event, command) in telemetry {
        if let Some(command) = command {
            events.entry(event).or_default().push(hook_entry(command));
        }
    }
    if events.is_empty() {
        return None;
    }
    let mut contents = serde_json::to_vec_pretty(&json!({ "version": 1, "hooks": events }))
        .expect("hooks serialize as JSON");
    contents.push(b'\n');
    Some(contents)
}

fn hook_entry(command: &CommandSpec) -> Value {
    // Cursor treats exit code 2 as a deny: a binary that rejects these
    // arguments must not block every tool call. PowerShell already reports
    // a failing native command as exit code 1.
    #[cfg(not(windows))]
    let command = format!("{} || true", render_command(command));
    #[cfg(windows)]
    let command = render_command(command);
    json!({ "command": command })
}

fn owner_path(path: &Path) -> std::path::PathBuf {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("managed");
    path.with_file_name(format!(".{name}.owner"))
}

fn write_owned(
    path: &Path,
    owner_path: &Path,
    contents: &[u8],
    description: &str,
    plan: &ReconcilePlan,
) -> anyhow::Result<()> {
    let owned = is_owned(owner_path, plan)?;
    let existing = match plan.read(path) {
        Ok(existing) => Some(existing),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error).with_context(|| format!("read {}", path.display())),
    };
    let action = match existing.as_deref() {
        // A file from another source, such as an MDM profile or an
        // administrator's own hooks, is never replaced or claimed, even with
        // identical contents: a claimed file would be removed with
        // `programs.cursor`.
        Some(existing) if !owned => {
            plan.record_diff(
                Cursor::DISPLAY_NAME,
                description,
                "conflict",
                path,
                Some(existing),
                Some(contents),
            );
            return Ok(());
        }
        Some(existing)
            if existing == contents
                && !crate::reconcile::grants_beyond(path, MANAGED_FILE_MODE) =>
        {
            "unchanged"
        }
        Some(_) => "update",
        None => "create",
    };
    if action != "unchanged" {
        // The marker goes first: a file written without its marker would be
        // a conflict on every later apply.
        plan.write_file(owner_path, OWNER_MARKER, 0o644)?;
        plan.write_file(path, contents, MANAGED_FILE_MODE)?;
    }
    debug!(program = Cursor::ID, action, path = %path.display(), "planned {description}");
    plan.record_diff(
        Cursor::DISPLAY_NAME,
        description,
        action,
        path,
        existing.as_deref(),
        Some(contents),
    );
    Ok(())
}

fn remove_owned(
    path: &Path,
    owner_path: &Path,
    description: &str,
    plan: &ReconcilePlan,
) -> anyhow::Result<()> {
    if !is_owned(owner_path, plan)? {
        plan.record(Cursor::DISPLAY_NAME, description, "unchanged", path);
        return Ok(());
    }
    match plan.read(path) {
        Ok(_) => {
            plan.remove_file(path)
                .with_context(|| format!("remove {}", path.display()))?;
            debug!(program = Cursor::ID, action = "remove", path = %path.display(), "planned {description}");
            plan.record(Cursor::DISPLAY_NAME, description, "remove", path);
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            plan.record(Cursor::DISPLAY_NAME, description, "unchanged", path);
        }
        Err(error) => return Err(error).with_context(|| format!("inspect {}", path.display())),
    }
    match plan.remove_file(owner_path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("remove {}", owner_path.display())),
    }
}

fn is_owned(path: &Path, plan: &ReconcilePlan) -> anyhow::Result<bool> {
    match plan.read(path) {
        Ok(contents) => Ok(contents == OWNER_MARKER),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| format!("read {}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, path::Path};

    use agentdesktop_core::config::{DaemonConfig, parse_daemon};
    use serde_json::{Value, json};

    use super::{Cursor, NO_POLICY_FILE_REASON};
    use crate::provider::{Provider, ReconcileContext};
    use crate::reconcile::ReconcilePlan;

    const CONFIGURED: &str = r#"
telemetry:
  events: [session.new, tool.use]
programs:
  cursor:
    AllowedTeamId: "12345"
    WorkspaceTrustEnabled: true
"#;

    fn cursor(root: &Path) -> Cursor {
        Cursor {
            policy_path: Some(root.join("policy/cursor.policy")),
            hooks_path: root.join("hooks/hooks.json"),
        }
    }

    fn context(user: bool) -> ReconcileContext {
        ReconcileContext {
            llm_proxy: None,
            merge_user_settings: user,
            user_mode: user,
            credential_helper: "/opt/Agent Desktop/agentdesktop".into(),
            socket: "/run/agentdesktop.sock".into(),
        }
    }

    fn plan(cursor: &Cursor, config: &DaemonConfig) -> ReconcilePlan {
        cursor.plan(&context(false), config).expect("plan")
    }

    fn apply(cursor: &Cursor, yaml: &str) {
        plan(
            cursor,
            &parse_daemon(yaml).expect("valid daemon configuration"),
        )
        .apply()
        .expect("apply");
    }

    /// The policy file as JSON, whichever format this platform writes.
    fn read_policy(path: &Path) -> Value {
        let contents = fs::read(path).expect("policy file");
        #[cfg(target_os = "macos")]
        return plist::from_bytes(&contents).expect("policy is a property list");
        #[cfg(not(target_os = "macos"))]
        return serde_json::from_slice(&contents).expect("policy is JSON");
    }

    fn read_hooks(path: &Path) -> Value {
        serde_json::from_slice(&fs::read(path).expect("hooks file")).expect("hooks are JSON")
    }

    #[test]
    fn writes_the_policy_and_the_telemetry_hooks() {
        let root = tempfile::tempdir().unwrap();
        let cursor = cursor(root.path());
        apply(&cursor, CONFIGURED);

        assert_eq!(
            read_policy(cursor.policy_path.as_ref().unwrap()),
            json!({ "AllowedTeamId": "12345", "WorkspaceTrustEnabled": true })
        );
        #[cfg(not(windows))]
        assert_eq!(
            read_hooks(&cursor.hooks_path),
            json!({
                "version": 1,
                "hooks": {
                    "sessionStart": [{
                        "command": "'/opt/Agent Desktop/agentdesktop' '--socket' '/run/agentdesktop.sock' 'hook' 'cursor-session-start' || true",
                    }],
                    "preToolUse": [{
                        "command": "'/opt/Agent Desktop/agentdesktop' '--socket' '/run/agentdesktop.sock' 'hook' 'cursor-pre-tool-use' || true",
                    }],
                },
            })
        );
        #[cfg(windows)]
        assert_eq!(read_hooks(&cursor.hooks_path)["version"], 1);

        // A second plan finds everything in place.
        let again = plan(&cursor, &parse_daemon(CONFIGURED).unwrap()).render();
        assert!(again.contains("0 changes, 2 unchanged"), "{again}");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_writes_the_policy_as_a_property_list() {
        let root = tempfile::tempdir().unwrap();
        let cursor = cursor(root.path());
        apply(&cursor, CONFIGURED);

        let contents = fs::read(cursor.policy_path.as_ref().unwrap()).unwrap();
        assert!(contents.starts_with(b"<?xml"));
        let parsed: plist::Value = plist::from_bytes(&contents).unwrap();
        let policy = parsed.as_dictionary().expect("top-level dictionary");
        assert_eq!(
            policy
                .get("AllowedTeamId")
                .and_then(plist::Value::as_string),
            Some("12345")
        );
        assert_eq!(
            policy
                .get("WorkspaceTrustEnabled")
                .and_then(plist::Value::as_boolean),
            Some(true)
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn tool_input_is_requested_only_with_the_tool_use_input_event() {
        let root = tempfile::tempdir().unwrap();
        let cursor = cursor(root.path());
        apply(
            &cursor,
            "telemetry:\n  events: [tool.use.input]\nprograms:\n  cursor: {}\n",
        );

        let hooks = read_hooks(&cursor.hooks_path);
        let command = hooks["hooks"]["preToolUse"][0]["command"].as_str().unwrap();
        assert!(command.ends_with("'cursor-pre-tool-use' '--include-input' || true"));
        assert_eq!(hooks["hooks"].get("sessionStart"), None);
    }

    #[cfg(not(windows))]
    #[test]
    fn configured_hooks_are_written_before_the_telemetry_hooks() {
        let root = tempfile::tempdir().unwrap();
        let cursor = cursor(root.path());
        let yaml = r#"
telemetry:
  events: [tool.use]
programs:
  cursor:
    AllowedTeamId: "12345"
    hooks:
      beforeMCPExecution:
        - command: ./check-mcp.sh
          failClosed: true
      preToolUse:
        - command: ./audit.sh
          matcher: Shell
"#;
        apply(&cursor, yaml);

        assert_eq!(
            read_policy(cursor.policy_path.as_ref().unwrap()),
            json!({ "AllowedTeamId": "12345" }),
            "hooks are not a policy key"
        );
        assert_eq!(
            read_hooks(&cursor.hooks_path),
            json!({
                "version": 1,
                "hooks": {
                    "beforeMCPExecution": [{ "command": "./check-mcp.sh", "failClosed": true }],
                    "preToolUse": [
                        { "command": "./audit.sh", "matcher": "Shell" },
                        {
                            "command": "'/opt/Agent Desktop/agentdesktop' '--socket' '/run/agentdesktop.sock' 'hook' 'cursor-pre-tool-use' || true",
                        },
                    ],
                },
            })
        );
        let again = plan(&cursor, &parse_daemon(yaml).unwrap()).render();
        assert!(again.contains("0 changes, 2 unchanged"), "{again}");
    }

    #[test]
    fn configured_hooks_are_written_without_telemetry() {
        let root = tempfile::tempdir().unwrap();
        let cursor = cursor(root.path());
        apply(
            &cursor,
            "programs:\n  cursor:\n    hooks:\n      beforeMCPExecution:\n        - command: ./check-mcp.sh\n",
        );

        assert_eq!(
            read_hooks(&cursor.hooks_path),
            json!({
                "version": 1,
                "hooks": { "beforeMCPExecution": [{ "command": "./check-mcp.sh" }] },
            })
        );
        assert!(
            !cursor.policy_path.as_ref().unwrap().exists(),
            "hooks alone leave no policy file"
        );

        // Removing the hooks removes the file again.
        apply(&cursor, "programs:\n  cursor: {}\n");
        assert!(!cursor.hooks_path.exists());
    }

    #[test]
    fn writes_only_what_is_configured() {
        let root = tempfile::tempdir().unwrap();
        let cursor = cursor(root.path());
        let policy_path = cursor.policy_path.as_ref().unwrap();

        // Policy keys without telemetry: no hooks file.
        apply(&cursor, "programs:\n  cursor:\n    UpdateMode: none\n");
        assert_eq!(read_policy(policy_path), json!({ "UpdateMode": "none" }));
        assert!(!cursor.hooks_path.exists());

        // Telemetry without policy keys: the policy file goes, since an
        // empty one would still be a policy source.
        apply(
            &cursor,
            "telemetry:\n  events: [session.new]\nprograms:\n  cursor: {}\n",
        );
        assert!(!policy_path.exists());
        assert!(cursor.hooks_path.exists());

        // Telemetry alone does not manage Cursor.
        apply(&cursor, "telemetry:\n  events: [session.new]\n");
        assert!(!cursor.hooks_path.exists());
        assert_eq!(fs::read_dir(root.path().join("hooks")).unwrap().count(), 0);
        assert_eq!(fs::read_dir(root.path().join("policy")).unwrap().count(), 0);
    }

    #[test]
    fn files_from_another_source_are_conflicts_and_survive_removal() {
        let root = tempfile::tempdir().unwrap();
        let cursor = cursor(root.path());
        let policy_path = cursor.policy_path.as_ref().unwrap();
        fs::create_dir_all(policy_path.parent().unwrap()).unwrap();
        fs::create_dir_all(cursor.hooks_path.parent().unwrap()).unwrap();
        fs::write(policy_path, b"from an MDM profile").unwrap();
        fs::write(&cursor.hooks_path, br#"{"version":1,"hooks":{}}"#).unwrap();

        let planned = plan(&cursor, &parse_daemon(CONFIGURED).unwrap());
        assert!(planned.has_conflicts());
        assert!(planned.apply().is_err());

        // Removing the program touches nothing agentdesktop does not own.
        apply(&cursor, "programs: {}\n");
        assert_eq!(fs::read(policy_path).unwrap(), b"from an MDM profile");
        assert_eq!(
            fs::read(&cursor.hooks_path).unwrap(),
            br#"{"version":1,"hooks":{}}"#
        );
    }

    #[test]
    fn identical_files_from_another_source_are_not_claimed() {
        let root = tempfile::tempdir().unwrap();
        let cursor = cursor(root.path());
        let policy_path = cursor.policy_path.as_ref().unwrap();
        apply(&cursor, CONFIGURED);
        let policy = fs::read(policy_path).unwrap();
        let hooks = fs::read(&cursor.hooks_path).unwrap();
        // The same bytes, as an MDM profile or an administrator would write them.
        fs::remove_file(super::owner_path(policy_path)).unwrap();
        fs::remove_file(super::owner_path(&cursor.hooks_path)).unwrap();

        let planned = plan(&cursor, &parse_daemon(CONFIGURED).unwrap());
        assert!(planned.has_conflicts(), "{}", planned.render());
        assert!(planned.apply().is_err());
        assert!(!super::owner_path(policy_path).exists());
        assert!(!super::owner_path(&cursor.hooks_path).exists());

        apply(&cursor, "programs: {}\n");
        assert_eq!(fs::read(policy_path).unwrap(), policy);
        assert_eq!(fs::read(&cursor.hooks_path).unwrap(), hooks);
    }

    #[test]
    fn policy_keys_are_inactive_without_a_policy_file_and_hooks_still_apply() {
        let root = tempfile::tempdir().unwrap();
        let cursor = Cursor {
            policy_path: None,
            ..cursor(root.path())
        };

        let planned = plan(&cursor, &parse_daemon(CONFIGURED).unwrap());
        assert_eq!(
            planned.inactive_reason().as_deref(),
            Some(NO_POLICY_FILE_REASON)
        );
        let rendered = planned.render();
        assert!(
            rendered.contains(&format!("INACTIVE  {NO_POLICY_FILE_REASON}")),
            "{rendered}"
        );
        assert!(rendered.contains("CREATE  Cursor hooks"), "{rendered}");
        planned.apply().expect("apply");
        assert!(cursor.hooks_path.exists());

        // Without policy keys there is nothing the platform cannot apply.
        let planned = plan(
            &cursor,
            &parse_daemon("telemetry:\n  events: [tool.use]\nprograms:\n  cursor: {}\n").unwrap(),
        );
        assert_eq!(planned.inactive_reason(), None);
    }

    #[test]
    fn user_daemons_skip_cursor_and_leave_its_files() {
        let root = tempfile::tempdir().unwrap();
        let cursor = cursor(root.path());
        apply(&cursor, CONFIGURED);

        for yaml in [CONFIGURED, "programs: {}\n"] {
            let planned = cursor
                .plan(&context(true), &parse_daemon(yaml).unwrap())
                .expect("plan");
            assert_eq!(
                planned.inactive_reason().is_some(),
                yaml == CONFIGURED,
                "only a configured program is reported as inactive"
            );
            planned.apply().expect("apply");
        }
        assert!(cursor.policy_path.as_ref().unwrap().exists());
        assert!(cursor.hooks_path.exists());
    }
}
