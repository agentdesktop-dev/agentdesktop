use std::{io::Read, path::PathBuf, time::Duration};

use agentdesktop_client as client;
use agentdesktop_core::{
    config::DaemonConfig,
    model::{
        Discovery, EnrollmentStatus, Health, LlmGatewayCredential, LlmGatewayLoginStatus,
        ProgramChoice, ProgramManagement, TelemetryEventKind,
    },
};
use clap::Subcommand;
use serde::Deserialize;

const MAX_HOOK_INPUT_BYTES: u64 = 1024 * 1024;

/// The client ID of Cursor's telemetry events: the Cursor provider's ID.
const CURSOR_CLIENT_ID: &str = "cursor";

/// How long a Cursor hook waits for the daemon: Cursor waits for the hook
/// before every tool call and session.
const CURSOR_TELEMETRY_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Subcommand)]
pub enum ClientCommand {
    /// Check whether the daemon is reachable.
    Status,
    /// Print the device's enrollment status and any pending sign-in URL.
    Enrollment,
    /// Discover locally installed agents.
    Discover,
    /// Print the daemon's local startup configuration.
    Config,
    /// Print a short-lived credential for an LLM gateway.
    Credential {
        /// Developer tool requesting the credential.
        #[arg(long, default_value = "agentdesktop")]
        client_id: String,
    },
    /// Sign in to the LLM gateway with OIDC device authorization and print
    /// the verification URL and code to approve from any device.
    Login,
    /// Sign a user in on a device that was enrolled with an enrollment token,
    /// and print the URL where the user signs in.
    SignIn,
    /// Sign out. A device enrolled with an enrollment token stays enrolled;
    /// any other device returns to enrollment.
    SignOut,
    /// List the programs this device's configuration manages, or choose which
    /// of them Agentdesktop manages.
    Programs {
        #[command(subcommand)]
        command: Option<ProgramsCommand>,
    },
    /// Handle an event emitted by a managed developer-tool hook.
    Hook {
        #[command(subcommand)]
        hook: HookCommand,
    },
}

#[derive(Subcommand)]
pub enum ProgramsCommand {
    /// Choose the programs Agentdesktop manages on this device: `all`, `none`,
    /// or program IDs such as `claude-code codex`. Allowed only when the
    /// configuration sets `programSelection.allowUserChoice`; Agentdesktop
    /// removes the settings it wrote for each program left out.
    Set {
        #[arg(required = true, value_name = "all|none|PROGRAM")]
        programs: Vec<String>,
    },
}

#[derive(Subcommand)]
pub enum HookCommand {
    /// Report a Claude Code SessionStart event as telemetry.
    ClaudeSessionStart,
    /// Report a Claude Code PreToolUse event as telemetry.
    ClaudePreToolUse {
        /// Include tool input in the event.
        #[arg(long)]
        include_input: bool,
    },
    /// Report a Cursor sessionStart event as telemetry.
    CursorSessionStart,
    /// Report a Cursor preToolUse event as telemetry.
    CursorPreToolUse {
        /// Include tool input in the event.
        #[arg(long)]
        include_input: bool,
    },
}

#[derive(Deserialize)]
struct ClaudePreToolUseInput {
    hook_event_name: Option<String>,
    tool_name: String,
    tool_use_id: Option<String>,
    tool_input: serde_json::Value,
}

#[derive(Deserialize)]
struct ClaudeSessionStartInput {
    hook_event_name: Option<String>,
    session_id: String,
}

#[derive(Deserialize)]
struct CursorPreToolUseInput {
    hook_event_name: Option<String>,
    tool_name: String,
    tool_use_id: Option<String>,
    #[serde(default)]
    tool_input: serde_json::Value,
}

#[derive(Deserialize)]
struct CursorSessionStartInput {
    hook_event_name: Option<String>,
    session_id: String,
}

/// Tells a caller that the device's user is another local account.
const ANOTHER_LOCAL_ACCOUNT: &str = "Another account on this computer signed in or is signing in; only that account or an administrator can sign in or out.";

pub async fn run(command: ClientCommand, socket: PathBuf) -> anyhow::Result<()> {
    match command {
        ClientCommand::Status => {
            let health: Health = client::get(&socket, "/v1/health").await?;
            println!("{}", health.status);
        }
        ClientCommand::Enrollment => {
            let enrollment: EnrollmentStatus = client::get(&socket, "/v1/enrollment").await?;
            println!("{}", enrollment.status);
            if let Some(user) = enrollment.user {
                println!("User: {user}");
            }
            if enrollment.another_local_account {
                println!("{ANOTHER_LOCAL_ACCOUNT}");
            }
            if let Some(url) = enrollment.authorization_url {
                println!("Sign in at: {url}");
            }
            if let Some(code) = enrollment.user_code {
                println!("Code: {code}");
            }
        }
        ClientCommand::SignIn => {
            let enrollment: EnrollmentStatus = client::post(&socket, "/v1/login").await?;
            println!(
                "{}",
                enrollment
                    .user
                    .as_deref()
                    .unwrap_or(EnrollmentStatus::USER_SIGNED_OUT)
            );
            if enrollment.another_local_account {
                println!("{ANOTHER_LOCAL_ACCOUNT}");
            }
            if let Some(url) = enrollment.authorization_url {
                println!("Sign in at: {url}");
            }
            if let Some(code) = enrollment.user_code {
                println!("Code: {code}");
            }
        }
        ClientCommand::SignOut => {
            client::post_json(&socket, "/v1/logout", &()).await?;
            println!("{}", EnrollmentStatus::USER_SIGNED_OUT);
        }
        ClientCommand::Login => {
            let login: LlmGatewayLoginStatus =
                client::post(&socket, "/v1/llm-gateway/login").await?;
            println!("{}", login.status);
            if let Some(url) = login.verification_url {
                println!("Sign in at: {url}");
            }
            if let Some(code) = login.user_code {
                println!("Code: {code}");
            }
        }
        ClientCommand::Programs { command: None } => {
            let management: ProgramManagement = client::get(&socket, "/v1/programs").await?;
            print_programs(&management);
        }
        ClientCommand::Programs {
            command: Some(ProgramsCommand::Set { programs }),
        } => {
            let choice = parse_program_choice(&programs)?;
            let management: ProgramManagement =
                client::post_json_decode(&socket, "/v1/programs/choice", &choice).await?;
            print_programs(&management);
        }
        ClientCommand::Discover => {
            let discovery: Discovery = client::get(&socket, "/v1/discovery").await?;
            if discovery.agents.is_empty() && discovery.model_runtimes.is_empty() {
                println!("No agents or models discovered");
            }
            for agent in discovery.agents {
                let version = agent.version.as_deref().unwrap_or("unknown version");
                println!(
                    "{}\t{}\t{}",
                    agent.kind,
                    version,
                    agent.executable.display()
                );
            }
            for runtime in discovery.model_runtimes {
                for model in runtime.models {
                    println!("{}\tmodel\t{}", runtime.kind, model.name);
                }
            }
        }
        ClientCommand::Config => {
            let config: DaemonConfig = client::get(&socket, "/v1/config").await?;
            print!(
                "{}",
                agentdesktop_core::serdes::yamlviajson::to_string(&config)?
            );
        }
        ClientCommand::Credential { client_id } => {
            let client_id: String =
                url::form_urlencoded::byte_serialize(client_id.as_bytes()).collect();
            let response: LlmGatewayCredential = client::get(
                &socket,
                &format!("/v1/llm-gateway/credential?client_id={client_id}"),
            )
            .await?;
            println!("{}", response.credential);
        }
        ClientCommand::Hook {
            hook: HookCommand::ClaudePreToolUse { include_input },
        } => {
            // Telemetry is deliberately fail-open: an unavailable daemon must
            // never prevent Claude Code from using a tool.
            let _ = report_claude_pre_tool_use(&socket, include_input).await;
        }
        ClientCommand::Hook {
            hook: HookCommand::ClaudeSessionStart,
        } => {
            // Telemetry is deliberately fail-open: an unavailable daemon must
            // never prevent Claude Code from starting a session.
            let _ = report_claude_session_start(&socket).await;
        }
        ClientCommand::Hook {
            hook: HookCommand::CursorPreToolUse { include_input },
        } => {
            // Telemetry is deliberately fail-open: an unavailable daemon must
            // never prevent Cursor from using a tool. Nothing is printed
            // either way: Cursor blocks the tool when a preToolUse hook
            // prints anything but a valid response, and an empty output
            // leaves the decision to Cursor and its other hooks.
            let _ = report_cursor_pre_tool_use(&socket, include_input).await;
        }
        ClientCommand::Hook {
            hook: HookCommand::CursorSessionStart,
        } => {
            // Telemetry is deliberately fail-open: an unavailable daemon must
            // never prevent Cursor from starting a session.
            let _ = report_cursor_session_start(&socket).await;
        }
    }

    Ok(())
}

/// `all`, `none`, or the program IDs to manage.
fn parse_program_choice(programs: &[String]) -> anyhow::Result<ProgramChoice> {
    match programs {
        [only] if only == "all" => Ok(ProgramChoice::All),
        [only] if only == "none" => Ok(ProgramChoice::None),
        _ if programs
            .iter()
            .any(|program| program == "all" || program == "none") =>
        {
            anyhow::bail!("`all` and `none` cannot be combined with program IDs")
        }
        _ => Ok(ProgramChoice::Selected {
            programs: programs.iter().cloned().collect(),
        }),
    }
}

fn print_programs(management: &ProgramManagement) {
    if management.user_choice_allowed {
        let choice = match &management.choice {
            ProgramChoice::All => "all".to_owned(),
            ProgramChoice::None => "none".to_owned(),
            ProgramChoice::Selected { programs } => {
                programs.iter().cloned().collect::<Vec<_>>().join(" ")
            }
        };
        println!("Your choice: {choice}");
    } else {
        println!("Your organization manages every configured program on this device.");
    }
    if management.programs.is_empty() {
        println!("No programs are configured on this device.");
    }
    for program in &management.programs {
        let managed = if program.managed {
            "managed"
        } else {
            "opted out"
        };
        let state = program.state.as_deref().unwrap_or("not applied yet");
        if program.detail.is_empty() {
            println!("{}\t{managed}\t{state}", program.program);
        } else {
            println!(
                "{}\t{managed}\t{state}\t{}",
                program.program, program.detail
            );
        }
    }
}

async fn report_claude_pre_tool_use(
    socket: &std::path::Path,
    include_input: bool,
) -> anyhow::Result<()> {
    let input = read_hook_input()?;
    let event = parse_claude_pre_tool_use(&input, include_input)?;
    client::post_json(socket, "/v1/telemetry", &event).await
}

async fn report_claude_session_start(socket: &std::path::Path) -> anyhow::Result<()> {
    let input = read_hook_input()?;
    let input: ClaudeSessionStartInput = serde_json::from_slice(&input)?;
    if input
        .hook_event_name
        .as_deref()
        .is_some_and(|name| name != "SessionStart")
    {
        anyhow::bail!("expected a Claude Code SessionStart event");
    }
    if input.session_id.trim().is_empty() {
        anyhow::bail!("Claude hook event has no session ID");
    }
    client::post_json(
        socket,
        "/v1/telemetry",
        &TelemetryEventKind::SessionNew {
            client_id: claude_client_id(),
            session_id: input.session_id,
        },
    )
    .await
}

async fn report_cursor_pre_tool_use(
    socket: &std::path::Path,
    include_input: bool,
) -> anyhow::Result<()> {
    let input = read_hook_input()?;
    let event = parse_cursor_pre_tool_use(&input, include_input)?;
    post_cursor_telemetry(socket, &event).await
}

async fn report_cursor_session_start(socket: &std::path::Path) -> anyhow::Result<()> {
    let input = read_hook_input()?;
    let event = parse_cursor_session_start(&input)?;
    post_cursor_telemetry(socket, &event).await
}

async fn post_cursor_telemetry(
    socket: &std::path::Path,
    event: &TelemetryEventKind,
) -> anyhow::Result<()> {
    tokio::time::timeout(
        CURSOR_TELEMETRY_TIMEOUT,
        client::post_json(socket, "/v1/telemetry", event),
    )
    .await
    .map_err(|_| anyhow::anyhow!("the daemon did not answer within {CURSOR_TELEMETRY_TIMEOUT:?}"))?
}

fn read_hook_input() -> anyhow::Result<Vec<u8>> {
    let mut input = Vec::new();
    std::io::stdin()
        .take(MAX_HOOK_INPUT_BYTES + 1)
        .read_to_end(&mut input)?;
    if input.len() as u64 > MAX_HOOK_INPUT_BYTES {
        anyhow::bail!("hook input exceeds {MAX_HOOK_INPUT_BYTES} bytes");
    }
    Ok(input)
}

fn parse_claude_pre_tool_use(
    input: &[u8],
    include_input: bool,
) -> anyhow::Result<TelemetryEventKind> {
    let input: ClaudePreToolUseInput = serde_json::from_slice(input)?;
    if input
        .hook_event_name
        .as_deref()
        .is_some_and(|name| name != "PreToolUse")
    {
        anyhow::bail!("expected a Claude Code PreToolUse event");
    }
    if input.tool_name.trim().is_empty() {
        anyhow::bail!("Claude hook event has no tool name");
    }

    Ok(TelemetryEventKind::ToolUse {
        client_id: claude_client_id(),
        tool_name: input.tool_name,
        tool_use_id: input.tool_use_id.filter(|id| !id.is_empty()),
        tool_input: include_input.then_some(input.tool_input),
    })
}

fn parse_cursor_pre_tool_use(
    input: &[u8],
    include_input: bool,
) -> anyhow::Result<TelemetryEventKind> {
    let input: CursorPreToolUseInput = serde_json::from_slice(input)?;
    if input
        .hook_event_name
        .as_deref()
        .is_some_and(|name| name != "preToolUse")
    {
        anyhow::bail!("expected a Cursor preToolUse event");
    }
    if input.tool_name.trim().is_empty() {
        anyhow::bail!("Cursor hook event has no tool name");
    }

    Ok(TelemetryEventKind::ToolUse {
        client_id: CURSOR_CLIENT_ID.to_owned(),
        tool_name: input.tool_name,
        tool_use_id: input.tool_use_id.filter(|id| !id.is_empty()),
        tool_input: include_input.then_some(input.tool_input),
    })
}

fn parse_cursor_session_start(input: &[u8]) -> anyhow::Result<TelemetryEventKind> {
    let input: CursorSessionStartInput = serde_json::from_slice(input)?;
    if input
        .hook_event_name
        .as_deref()
        .is_some_and(|name| name != "sessionStart")
    {
        anyhow::bail!("expected a Cursor sessionStart event");
    }
    if input.session_id.trim().is_empty() {
        anyhow::bail!("Cursor hook event has no session ID");
    }
    Ok(TelemetryEventKind::SessionNew {
        client_id: CURSOR_CLIENT_ID.to_owned(),
        session_id: input.session_id,
    })
}

fn claude_client_id() -> String {
    claude_client_id_for_entrypoint(std::env::var("CLAUDE_CODE_ENTRYPOINT").ok().as_deref())
        .to_owned()
}

fn claude_client_id_for_entrypoint(entrypoint: Option<&str>) -> &'static str {
    match entrypoint {
        Some("claude-desktop" | "claude-desktop-3p") => "claude-desktop",
        _ => "claude-code",
    }
}

#[cfg(test)]
mod tests {
    use agentdesktop_core::model::{ProgramChoice, TelemetryEventKind};

    use super::{
        parse_claude_pre_tool_use, parse_cursor_pre_tool_use, parse_cursor_session_start,
        parse_program_choice,
    };

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn program_choice_is_all_none_or_program_ids() {
        assert_eq!(
            parse_program_choice(&args(&["all"])).unwrap(),
            ProgramChoice::All
        );
        assert_eq!(
            parse_program_choice(&args(&["none"])).unwrap(),
            ProgramChoice::None
        );
        assert_eq!(
            parse_program_choice(&args(&["codex", "claude-code"])).unwrap(),
            ProgramChoice::Selected {
                programs: ["claude-code".to_owned(), "codex".to_owned()].into(),
            }
        );
        assert!(parse_program_choice(&args(&["none", "codex"])).is_err());
    }

    #[test]
    fn parses_claude_pre_tool_use_input_without_unrelated_fields() {
        let event = parse_claude_pre_tool_use(
            br#"{
                "session_id": "session-secret",
                "transcript_path": "/tmp/transcript.jsonl",
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_use_id": "tool-1",
                "tool_input": {"command": "cargo test"}
            }"#,
            true,
        )
        .expect("valid Claude hook input");

        let serialized = serde_json::to_string(&event).expect("serialize telemetry");
        let TelemetryEventKind::ToolUse {
            client_id,
            tool_name,
            tool_use_id,
            tool_input,
        } = &event
        else {
            panic!("expected tool-use telemetry");
        };
        assert_eq!(client_id, "claude-code");
        assert_eq!(tool_name, "Bash");
        assert_eq!(tool_use_id.as_deref(), Some("tool-1"));
        assert_eq!(tool_input.as_ref().unwrap()["command"], "cargo test");
        assert!(!serialized.contains("session-secret"));
        assert!(!serialized.contains("transcript"));
    }

    #[test]
    fn parses_cursor_pre_tool_use_input_without_unrelated_fields() {
        let input = br#"{
            "conversation_id": "conversation-1",
            "generation_id": "generation-1",
            "model": "some-model",
            "tool_name": "Shell",
            "tool_input": {"command": "cargo test", "cwd": "", "timeout": 30000},
            "tool_use_id": "tool-1",
            "cwd": "",
            "session_id": "session-secret",
            "hook_event_name": "preToolUse",
            "cursor_version": "2026.12.02",
            "workspace_roots": ["/work/project"],
            "user_email": "user@example.com",
            "transcript_path": null
        }"#;

        let event = parse_cursor_pre_tool_use(input, true).expect("valid Cursor hook input");
        let serialized = serde_json::to_string(&event).expect("serialize telemetry");
        let TelemetryEventKind::ToolUse {
            client_id,
            tool_name,
            tool_use_id,
            tool_input,
        } = &event
        else {
            panic!("expected tool-use telemetry");
        };
        assert_eq!(client_id, "cursor");
        assert_eq!(tool_name, "Shell");
        assert_eq!(tool_use_id.as_deref(), Some("tool-1"));
        assert_eq!(tool_input.as_ref().unwrap()["command"], "cargo test");
        assert!(!serialized.contains("session-secret"));
        assert!(!serialized.contains("user@example.com"));
        assert!(!serialized.contains("/work/project"));

        let TelemetryEventKind::ToolUse { tool_input, .. } =
            parse_cursor_pre_tool_use(input, false).expect("valid Cursor hook input")
        else {
            panic!("expected tool-use telemetry");
        };
        assert_eq!(tool_input, None, "tool input is opt-in");
    }

    #[test]
    fn parses_cursor_session_start_input() {
        let event = parse_cursor_session_start(
            br#"{
                "conversation_id": "conversation-1",
                "model": "some-model",
                "is_background_agent": false,
                "session_id": "session-1",
                "hook_event_name": "sessionStart",
                "user_email": "user@example.com",
                "transcript_path": null
            }"#,
        )
        .expect("valid Cursor hook input");
        assert_eq!(
            event,
            TelemetryEventKind::SessionNew {
                client_id: "cursor".to_owned(),
                session_id: "session-1".to_owned(),
            }
        );
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn cursor_telemetry_gives_up_on_a_daemon_that_does_not_answer() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("agentdesktop.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let _stalled = tokio::spawn(async move {
            let (_connection, _) = listener.accept().await.unwrap();
            std::future::pending::<()>().await;
        });

        let event = TelemetryEventKind::SessionNew {
            client_id: "cursor".to_owned(),
            session_id: "session-1".to_owned(),
        };
        let error = super::post_cursor_telemetry(&socket, &event)
            .await
            .expect_err("a stalled daemon must time out");
        assert!(error.to_string().contains("did not answer"), "{error:#}");
    }

    #[test]
    fn rejects_cursor_hook_input_of_another_event_or_without_its_subject() {
        assert!(
            parse_cursor_pre_tool_use(
                br#"{"hook_event_name": "postToolUse", "tool_name": "Shell"}"#,
                false
            )
            .is_err()
        );
        assert!(
            parse_cursor_pre_tool_use(
                br#"{"hook_event_name": "preToolUse", "tool_name": " "}"#,
                false
            )
            .is_err()
        );
        assert!(
            parse_cursor_session_start(br#"{"hook_event_name": "sessionStart", "session_id": ""}"#)
                .is_err()
        );
        assert!(parse_cursor_session_start(b"not json").is_err());
    }
}
