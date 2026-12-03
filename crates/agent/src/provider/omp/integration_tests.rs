use std::time::{Duration, Instant};

use agentdesktop_core::serdes::yamlviajson;
use anyhow::ensure;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tracing::info;

use crate::common::{Container, Gateway, TOKEN};

const CONFIG: &str = "/tmp/agentdesktop.yaml";
const AGENT_DIR: &str = "/home/tester/.omp/agent";
const MODELS: &str = "/home/tester/.omp/agent/models.yml";
const SETTINGS: &str = "/home/tester/.omp/agent/config.yml";
const MODELS_SIDECAR: &str = "/home/tester/.omp/agent/.models.yml.agentdesktop";
const SETTINGS_SIDECAR: &str = "/home/tester/.omp/agent/.config.yml.agentdesktop";
const SOCKET: &str = "/run/user/1000/agentdesktop.sock";
const VERSION: &str = "19.4.1";
const MODEL: &str = "claude-sonnet-4-5";
const PROMPT: &str = "Return the provider integration response.";

/// The daemon runs as the user (`--user`, started through `runuser`), merges
/// the gateway provider and model roles into the user's YAML files, and the
/// real CLI reaches the gateway with them. Removing the program restores the
/// user's own values.
#[tokio::test]
async fn user_mode_gateway_lifecycle() -> anyhow::Result<()> {
    Container::run(
        "omp",
        "crates/agent/src/provider/omp/testdata/Dockerfile",
        async |container| {
            let gateway = Gateway::start().await?;
            let user_models = "# my own providers\nproviders:\n  my-own:\n    baseUrl: https://example.invalid/v1\n    api: openai-completions\n    apiKey: sk-user\n    models:\n      - id: mine\n";
            let user_settings = "modelRoles:\n  default: my-own/mine\n  vision: my-own/mine\ncollab:\n  autoStart: \"off\"\n";
            container.write(MODELS, user_models).await?;
            container.write(SETTINGS, user_settings).await?;
            container
                .write(&format!("{AGENT_DIR}/last-changelog-version"), VERSION)
                .await?;
            container
                .exec(&["chown", "-R", "tester:tester", "/home/tester/.omp"])
                .await?;
            let config = |with_program: bool| {
                let mut document = json!({
                    "daemon": { "user": true },
                    "llmGateway": { "url": gateway.url },
                    "programs": {},
                });
                if with_program {
                    document["programs"]["omp"] = json!({
                        "modelRoles": { "default": MODEL, "smol": MODEL },
                        "models": { MODEL: { "name": "Test model" } },
                        "managedConfig": { "composer": { "predictions": false } },
                    });
                }
                serde_json::to_string_pretty(&document).unwrap()
            };
            container.write(CONFIG, &config(true)).await?;
            container.exec(&["chown", "tester:tester", CONFIG]).await?;

            info!("Checking dry run");
            let preview = container
                .exec_as(
                    "tester",
                    &["agentdesktop", "daemon", "--config", CONFIG, "--dry-run"],
                    Duration::from_secs(15),
                )
                .await?;
            ensure!(
                preview.contains("UPDATE  oh-my-pi models"),
                "unexpected preview: {preview}"
            );
            ensure!(!preview.contains("sk-user"), "preview leaks the user key");
            container.exec(&["test", "!", "-e", MODELS_SIDECAR]).await?;

            let daemon = [
                "runuser",
                "-u",
                "tester",
                "--",
                "agentdesktop",
                "daemon",
                "--config",
                CONFIG,
            ];
            container.start_process("daemon", &daemon).await?;
            container
                .wait_ready(&["agentdesktop", "--socket", SOCKET, "status"])
                .await?;

            info!("Checking discovery and the merged files");
            let discovered = container
                .exec(&["agentdesktop", "--socket", SOCKET, "discover"])
                .await?;
            ensure!(
                discovered.contains(&format!("omp\t{VERSION}\t")),
                "oh-my-pi discovery failed: {discovered}"
            );
            let models: Value = yamlviajson::from_str(&container.read(MODELS).await?)?;
            ensure!(
                models["providers"]["my-own"]["apiKey"] == "sk-user",
                "user provider lost: {models}"
            );
            let ours = &models["providers"]["agentdesktop"];
            ensure!(
                ours["baseUrl"] == gateway.url.trim_end_matches('/'),
                "managed gateway URL missing: {models}"
            );
            ensure!(
                ours["apiKey"] == TOKEN,
                "managed placeholder key missing: {models}"
            );
            ensure!(
                ours["models"][0]["id"] == MODEL,
                "managed catalog missing: {models}"
            );
            let mode = container.exec(&["stat", "-c", "%a", MODELS]).await?;
            ensure!(mode.trim() == "600", "models file mode {mode}");
            let settings: Value = yamlviajson::from_str(&container.read(SETTINGS).await?)?;
            ensure!(
                settings["modelRoles"]["default"] == format!("agentdesktop/{MODEL}"),
                "managed role missing: {settings}"
            );
            ensure!(
                settings["modelRoles"]["vision"] == "my-own/mine",
                "user role lost: {settings}"
            );
            ensure!(
                settings["collab"]["autoStart"] == "off",
                "user string rewritten: {settings}"
            );
            ensure!(
                settings["composer"]["predictions"] == false,
                "pass-through setting missing: {settings}"
            );

            // The real CLI must read the provider, model role, and key from the files.
            info!("Running oh-my-pi through the managed gateway");
            let started = Instant::now();
            let output = container
                .exec_as("tester", &["omp", "-p", PROMPT], Duration::from_secs(90))
                .await?;
            info!(elapsed = ?started.elapsed(), "oh-my-pi request finished");
            ensure!(
                output.contains("provider-integration-ok"),
                "unexpected oh-my-pi output: {output}"
            );
            let requests = gateway.requests();
            ensure!(
                requests.iter().any(|request| {
                    request["path"] == "/v1/messages"
                        && request["body"]["model"] == MODEL
                        && request["authorization"] == format!("Bearer {TOKEN}")
                }),
                "no managed request reached the gateway: {requests:?}"
            );

            info!("Removing the program");
            container.write(CONFIG, &config(false)).await?;
            container.stop_process("daemon").await?;
            container.start_process("daemon", &daemon).await?;
            container
                .wait_ready(&["agentdesktop", "--socket", SOCKET, "status"])
                .await?;
            let models: Value = yamlviajson::from_str(&container.read(MODELS).await?)?;
            ensure!(
                models == yamlviajson::from_str::<Value>(user_models)?,
                "user models not restored: {models}"
            );
            let settings: Value = yamlviajson::from_str(&container.read(SETTINGS).await?)?;
            ensure!(
                settings == yamlviajson::from_str::<Value>(user_settings)?,
                "user settings not restored: {settings}"
            );
            container.exec(&["test", "!", "-e", MODELS_SIDECAR]).await?;
            container
                .exec(&["test", "!", "-e", SETTINGS_SIDECAR])
                .await?;
            Ok(())
        },
    )
    .await
}

/// With gateway authentication the key in `models.yml` is a command: the
/// real CLI runs the credential helper and sends the signed-in user's token.
#[tokio::test]
async fn oidc_credential_helper_lifecycle() -> anyhow::Result<()> {
    Container::run(
        "omp",
        "crates/agent/src/provider/omp/testdata/Dockerfile",
        async |container| {
            let gateway = Gateway::start().await?;
            let state_dir = "/home/tester/.local/state/omp-oidc";
            let issuer = "https://omp-fixture.example/";
            let client_id = "omp-fixture";
            // A stored sign-in, so no browser is needed.
            let account = URL_SAFE_NO_PAD.encode(Sha256::digest(format!("{issuer} {client_id}")));
            let entry = Sha256::digest(format!("dev.agentdesktop.gateway-oidc {account}"));
            let entry = entry
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            container
                .write(
                    &format!("{state_dir}/secrets/{entry}"),
                    &json!({
                        "accessToken": TOKEN,
                        "refreshToken": null,
                        "expiresAtUnixSeconds": 4_000_000_000u64,
                        "tokenEndpoint": "https://omp-fixture.example/token",
                    })
                    .to_string(),
                )
                .await?;
            container
                .write(&format!("{AGENT_DIR}/last-changelog-version"), VERSION)
                .await?;
            container
                .exec(&[
                    "chown",
                    "-R",
                    "tester:tester",
                    state_dir,
                    "/home/tester/.omp",
                ])
                .await?;
            container
                .exec(&["chmod", "700", state_dir, &format!("{state_dir}/secrets")])
                .await?;
            container
                .write(
                    CONFIG,
                    &json!({
                        "daemon": { "user": true, "stateDir": state_dir },
                        "llmGateway": {
                            "url": gateway.url,
                            "authentication": { "type": "oidc", "issuer": issuer, "clientId": client_id },
                        },
                        "programs": { "omp": { "modelRoles": { "default": MODEL } } },
                    })
                    .to_string(),
                )
                .await?;
            container
                .start_process(
                    "oidc-daemon",
                    &[
                        "runuser",
                        "-u",
                        "tester",
                        "--",
                        "agentdesktop",
                        "daemon",
                        "--config",
                        CONFIG,
                    ],
                )
                .await?;
            container
                .wait_ready(&["agentdesktop", "--socket", SOCKET, "status"])
                .await?;

            let models: Value = yamlviajson::from_str(&container.read(MODELS).await?)?;
            let api_key = models["providers"]["agentdesktop"]["apiKey"]
                .as_str()
                .unwrap_or_default();
            ensure!(
                api_key.starts_with("!") && api_key.contains("credential"),
                "credential helper command missing: {models}"
            );
            ensure!(
                !container.read(MODELS).await?.contains(TOKEN),
                "the token must not be written to the models file"
            );

            info!("Running oh-my-pi with the credential helper");
            let output = container
                .exec_as("tester", &["omp", "-p", PROMPT], Duration::from_secs(90))
                .await?;
            ensure!(
                output.contains("provider-integration-ok"),
                "unexpected oh-my-pi output: {output}"
            );
            let requests = gateway.requests();
            ensure!(
                requests.iter().any(|request| {
                    request["path"] == "/v1/messages"
                        && request["body"]["model"] == MODEL
                        && request["authorization"] == format!("Bearer {TOKEN}")
                }),
                "the helper's token did not reach the gateway: {requests:?}"
            );
            Ok(())
        },
    )
    .await
}
