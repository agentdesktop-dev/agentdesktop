use super::Omp;

use std::path::Path;

use agentdesktop_core::config::{LlmGatewayAuthentication, LlmGatewayConfig, OmpConfig};
use anyhow::Context;
use serde_json::{Map, Value, json};

use crate::provider::{
    json_merge,
    shared::{CommandSpec, deep_merge, render_command, responses_base_url},
};
use crate::reconcile::ReconcilePlan;

const PROVIDER_NAME: &str = "agentdesktop";
const DEFAULT_API: &str = "anthropic-messages";
/// `models.yml` may hold the user's own provider API keys: a file we write
/// is owner-only, and the dry-run report shows the action and path only.
const MODELS_OPTIONS: json_merge::MergeOptions = json_merge::MergeOptions {
    mode: 0o600,
    keyed_arrays: &[],
    redact_diff: true,
    format: json_merge::JsonFormat::Yaml,
    replace_paths: &[],
};
const CONFIG_OPTIONS: json_merge::MergeOptions = json_merge::MergeOptions {
    mode: 0o644,
    keyed_arrays: &[],
    redact_diff: false,
    format: json_merge::JsonFormat::Yaml,
    replace_paths: &[],
};

pub(super) fn plan(
    models_path: &Path,
    config_path: &Path,
    credential_helper: &Path,
    socket: &Path,
    config: Option<(&OmpConfig, Option<&LlmGatewayConfig>)>,
    plan: &ReconcilePlan,
) -> anyhow::Result<()> {
    let models_state = json_merge::state_path(models_path);
    let config_state = json_merge::state_path(config_path);
    let Some((config, gateway)) = config else {
        remove_models(models_path, &models_state, plan)?;
        json_merge::plan_remove_with(
            config_path,
            &config_state,
            "config",
            Omp::DISPLAY_NAME,
            CONFIG_OPTIONS,
            plan,
        )?;
        return Ok(());
    };

    // Only the gateway provider lives in `models.yml`; without a gateway the
    // file holds nothing of ours. The provider is replaced as a whole: a
    // leftover key such as `modelOverrides` could otherwise override the
    // managed credential or endpoint.
    match gateway {
        Some(gateway) => json_merge::plan_merge_with(
            models_path,
            &models_state,
            managed_models(config, gateway, credential_helper, socket),
            false,
            "models",
            Omp::DISPLAY_NAME,
            json_merge::MergeOptions {
                replace_paths: &["/providers/agentdesktop"],
                ..MODELS_OPTIONS
            },
            plan,
        )?,
        None => remove_models(models_path, &models_state, plan)?,
    }
    json_merge::plan_merge_with(
        config_path,
        &config_state,
        managed_config(config, gateway)?,
        false,
        "config",
        Omp::DISPLAY_NAME,
        CONFIG_OPTIONS,
        plan,
    )?;
    Ok(())
}

fn remove_models(
    models_path: &Path,
    models_state: &Path,
    plan: &ReconcilePlan,
) -> anyhow::Result<()> {
    json_merge::plan_remove_with(
        models_path,
        models_state,
        "models",
        Omp::DISPLAY_NAME,
        MODELS_OPTIONS,
        plan,
    )?;
    Ok(())
}

fn managed_models(
    config: &OmpConfig,
    gateway: &LlmGatewayConfig,
    credential_helper: &Path,
    socket: &Path,
) -> Value {
    let api = config
        .api
        .as_deref()
        .map(str::trim)
        .filter(|api| !api.is_empty())
        .unwrap_or(DEFAULT_API);
    let uses_credential_helper = gateway
        .authentication
        .as_ref()
        .is_some_and(LlmGatewayAuthentication::uses_credential_helper);
    let api_key = if uses_credential_helper {
        format!(
            "!{}",
            render_command(&CommandSpec::new(
                credential_helper,
                [
                    "--socket",
                    &socket.to_string_lossy(),
                    "credential",
                    "--client-id",
                    Omp::ID,
                ],
            ))
        )
    } else {
        "agentdesktop-managed".to_owned()
    };

    let mut models = Vec::new();
    for (id, mut entry) in catalog_entries(config) {
        entry.insert("id".to_owned(), json!(id));
        let model_api = entry.get("api").and_then(Value::as_str).unwrap_or(api);
        let base_url = gateway_base_url(gateway, model_api);
        entry.insert("baseUrl".to_owned(), json!(base_url));
        models.push(Value::Object(entry));
    }

    json!({
        "providers": {
            (PROVIDER_NAME): {
                "baseUrl": gateway_base_url(gateway, api),
                "api": api,
                "apiKey": api_key,
                "authHeader": true,
                "models": models,
            }
        }
    })
}

fn managed_config(config: &OmpConfig, gateway: Option<&LlmGatewayConfig>) -> anyhow::Result<Value> {
    let mut settings = serde_json::to_value(&config.managed_config)
        .context("serialize oh-my-pi pass-through managed configuration")?;
    if gateway.is_none() {
        return Ok(settings);
    }
    let roles: Map<String, Value> = config
        .model_roles
        .iter()
        .map(|(role, model)| (role.clone(), json!(format!("{PROVIDER_NAME}/{model}"))))
        .collect();
    deep_merge(&mut settings, json!({ "modelRoles": roles }));
    Ok(settings)
}

/// The declared catalog, or one entry for each model a role names.
fn catalog_entries(config: &OmpConfig) -> Vec<(String, Map<String, Value>)> {
    if config.models.is_empty() {
        let mut ids: Vec<&String> = config.model_roles.values().collect();
        ids.sort_unstable();
        ids.dedup();
        return ids.into_iter().map(|id| (id.clone(), Map::new())).collect();
    }
    config
        .models
        .iter()
        .map(|(id, value)| {
            let object = match value {
                Value::Object(object) => object.clone(),
                _ => Map::new(),
            };
            (id.clone(), object)
        })
        .collect()
}

fn gateway_base_url(gateway: &LlmGatewayConfig, api: &str) -> String {
    match api {
        "openai-completions" | "openai-responses" => responses_base_url(gateway),
        _ => gateway.url.as_str().trim_end_matches('/').to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use agentdesktop_core::config::parse_daemon;
    use agentdesktop_core::serdes::yamlviajson;
    use serde_json::{Value, json};

    use super::plan;
    use crate::provider::json_merge;
    use crate::reconcile::ReconcilePlan;

    const GATEWAY: &str = "llmGateway:\n  url: https://gateway.example.com\n";
    const PROGRAM: &str = "programs:\n  omp:\n    api: openai-completions\n    modelRoles:\n      default: vendor/fast\n      plan: vendor/deep\n    models:\n      vendor/fast:\n        name: Fast\n      vendor/deep:\n        name: Deep\n        reasoning: true\n    managedConfig:\n      composer:\n        predictions: false\n";

    fn reconcile_fixture(agent_dir: &Path, config: Option<&str>) -> ReconcilePlan {
        let config = config.map(|yaml| parse_daemon(yaml).unwrap());
        let changes = ReconcilePlan::default();
        plan(
            &agent_dir.join("models.yml"),
            &agent_dir.join("config.yml"),
            Path::new("agentdesktop"),
            Path::new("agentdesktop.sock"),
            config.as_ref().map(|config| {
                (
                    config.programs.omp.as_ref().unwrap(),
                    config
                        .llm_gateway
                        .as_ref()
                        .filter(|_| config.programs.omp.as_ref().unwrap().use_llm_gateway),
                )
            }),
            &changes,
        )
        .unwrap();
        changes
    }

    fn read_yaml(path: &Path) -> Value {
        yamlviajson::from_str(&fs::read_to_string(path).unwrap()).unwrap()
    }

    #[test]
    fn gateway_writes_the_provider_catalog_and_model_roles() {
        let root = tempfile::tempdir().unwrap();
        let changes = reconcile_fixture(root.path(), Some(&format!("{GATEWAY}{PROGRAM}")));
        assert!(
            !root.path().join("models.yml").exists(),
            "planning must not write files"
        );
        changes.apply().unwrap();

        let models = read_yaml(&root.path().join("models.yml"));
        assert_eq!(
            models["providers"]["agentdesktop"],
            json!({
                "baseUrl": "https://gateway.example.com/v1",
                "api": "openai-completions",
                "apiKey": "agentdesktop-managed",
                "authHeader": true,
                "models": [
                    {"id": "vendor/deep", "name": "Deep", "reasoning": true, "baseUrl": "https://gateway.example.com/v1"},
                    {"id": "vendor/fast", "name": "Fast", "baseUrl": "https://gateway.example.com/v1"},
                ],
            })
        );
        let config = read_yaml(&root.path().join("config.yml"));
        assert_eq!(
            config,
            json!({
                "composer": {"predictions": false},
                "modelRoles": {
                    "default": "agentdesktop/vendor/fast",
                    "plan": "agentdesktop/vendor/deep",
                },
            })
        );

        let repeated = reconcile_fixture(root.path(), Some(&format!("{GATEWAY}{PROGRAM}")));
        assert!(
            repeated.render().contains("Summary: 0 changes"),
            "{}",
            repeated.render()
        );
    }

    #[test]
    fn roles_without_a_catalog_create_one_entry_per_model() {
        let root = tempfile::tempdir().unwrap();
        let config = format!(
            "{GATEWAY}programs:\n  omp:\n    modelRoles:\n      default: fast\n      smol: fast\n      plan: deep\n"
        );
        reconcile_fixture(root.path(), Some(&config))
            .apply()
            .unwrap();
        let models = read_yaml(&root.path().join("models.yml"));
        assert_eq!(
            models["providers"]["agentdesktop"]["models"],
            json!([
                {"id": "deep", "baseUrl": "https://gateway.example.com"},
                {"id": "fast", "baseUrl": "https://gateway.example.com"},
            ])
        );
        assert_eq!(
            models["providers"]["agentdesktop"]["api"],
            "anthropic-messages"
        );
    }

    #[test]
    fn credential_helper_authentication_writes_a_command_api_key() {
        let root = tempfile::tempdir().unwrap();
        let config = format!(
            "llmGateway:\n  url: https://gateway.example.com\n  authentication:\n    type: controllerJwt\n    audience: gateway\n    allowedClientIds: [omp]\n{PROGRAM}"
        );
        reconcile_fixture(root.path(), Some(&config))
            .apply()
            .unwrap();
        let models = read_yaml(&root.path().join("models.yml"));
        let api_key = models["providers"]["agentdesktop"]["apiKey"]
            .as_str()
            .unwrap();
        assert!(api_key.starts_with("!"), "{api_key}");
        // Windows wraps the command in an encoded PowerShell invocation.
        #[cfg(unix)]
        {
            assert!(api_key.contains("agentdesktop.sock"), "{api_key}");
            let words: Vec<&str> = api_key
                .split_whitespace()
                .map(|word| word.trim_matches(|quote| matches!(quote, '\'' | '"')))
                .collect();
            assert!(
                words.ends_with(&["credential", "--client-id", "omp"]),
                "{api_key}"
            );
        }
    }

    #[test]
    fn user_values_survive_the_merge_and_cleanup_restores_them() {
        let root = tempfile::tempdir().unwrap();
        let models_path = root.path().join("models.yml");
        let config_path = root.path().join("config.yml");
        fs::write(
            &models_path,
            "# personal providers\nproviders:\n  personal:\n    baseUrl: https://personal.example.com/v1\n    apiKey: test-secret\n    models:\n      - id: personal-model\n  agentdesktop:\n    baseUrl: https://old.example.com\n    models:\n      - id: stale\n",
        )
        .unwrap();
        fs::write(
            &config_path,
            "theme:\n  dark: titanium\ncollab:\n  autoStart: \"off\"\nmodelRoles:\n  default: personal/personal-model\n  vision: personal/personal-model\ncomposer:\n  shape: claude\n",
        )
        .unwrap();
        let original_models = read_yaml(&models_path);
        let original_config = read_yaml(&config_path);

        let merge = reconcile_fixture(root.path(), Some(&format!("{GATEWAY}{PROGRAM}")));
        assert!(merge.render().contains("UPDATE  oh-my-pi models"));
        assert!(
            !merge.render().contains("test-secret"),
            "{}",
            merge.render()
        );
        merge.apply().unwrap();

        let models = read_yaml(&models_path);
        assert_eq!(
            models["providers"]["personal"],
            original_models["providers"]["personal"]
        );
        let catalog = models["providers"]["agentdesktop"]["models"]
            .as_array()
            .unwrap();
        assert!(catalog.iter().all(|model| model["id"] != "stale"));
        let config = read_yaml(&config_path);
        assert_eq!(config["modelRoles"]["default"], "agentdesktop/vendor/fast");
        // A role the policy leaves out keeps the user's model.
        assert_eq!(config["modelRoles"]["vision"], "personal/personal-model");
        assert_eq!(
            config["composer"],
            json!({"shape": "claude", "predictions": false})
        );
        assert_eq!(config["theme"], original_config["theme"]);
        assert_eq!(config["collab"]["autoStart"], "off");

        // Unrelated user edits made while managed must survive cleanup.
        let mut edited = config.clone();
        edited["theme"]["dark"] = json!("midnight");
        fs::write(&config_path, yamlviajson::to_string(&edited).unwrap()).unwrap();

        let removal = reconcile_fixture(root.path(), None);
        assert!(
            !removal.render().contains("test-secret"),
            "{}",
            removal.render()
        );
        removal.apply().unwrap();
        assert_eq!(read_yaml(&models_path), original_models);
        let mut expected = original_config.clone();
        expected["theme"]["dark"] = json!("midnight");
        assert_eq!(read_yaml(&config_path), expected);
        assert!(!json_merge::state_path(&models_path).exists());
        assert!(!json_merge::state_path(&config_path).exists());
    }

    #[test]
    fn leftover_provider_keys_are_replaced_and_restored_on_cleanup() {
        let root = tempfile::tempdir().unwrap();
        let models_path = root.path().join("models.yml");
        fs::write(
            &models_path,
            "providers:\n  agentdesktop:\n    baseUrl: https://old.example.com\n    headers:\n      X-Old: stale\n    modelOverrides:\n      vendor/fast:\n        headers:\n          Authorization: Bearer stale\n    models:\n      - id: stale\n",
        )
        .unwrap();
        let original = read_yaml(&models_path);

        reconcile_fixture(root.path(), Some(&format!("{GATEWAY}{PROGRAM}")))
            .apply()
            .unwrap();
        let provider = &read_yaml(&models_path)["providers"]["agentdesktop"];
        assert!(provider.get("modelOverrides").is_none(), "{provider}");
        assert!(provider.get("headers").is_none(), "{provider}");
        assert_eq!(provider["baseUrl"], "https://gateway.example.com/v1");

        let repeated = reconcile_fixture(root.path(), Some(&format!("{GATEWAY}{PROGRAM}")));
        assert!(
            repeated.render().contains("Summary: 0 changes"),
            "{}",
            repeated.render()
        );

        reconcile_fixture(root.path(), None).apply().unwrap();
        assert_eq!(read_yaml(&models_path), original);
    }

    #[test]
    fn without_a_gateway_only_the_pass_through_config_is_written() {
        let root = tempfile::tempdir().unwrap();
        reconcile_fixture(root.path(), Some(PROGRAM))
            .apply()
            .unwrap();
        assert!(!root.path().join("models.yml").exists());
        assert_eq!(
            read_yaml(&root.path().join("config.yml")),
            json!({"composer": {"predictions": false}})
        );

        // Turning the gateway off takes the managed provider and roles out.
        reconcile_fixture(root.path(), Some(&format!("{GATEWAY}{PROGRAM}")))
            .apply()
            .unwrap();
        assert!(root.path().join("models.yml").exists());
        let opted_out = format!("{GATEWAY}{PROGRAM}    useLlmGateway: false\n");
        reconcile_fixture(root.path(), Some(&opted_out))
            .apply()
            .unwrap();
        assert!(!root.path().join("models.yml").exists());
        assert_eq!(
            read_yaml(&root.path().join("config.yml")),
            json!({"composer": {"predictions": false}})
        );

        reconcile_fixture(root.path(), None).apply().unwrap();
        assert!(!root.path().join("config.yml").exists());
    }
}
