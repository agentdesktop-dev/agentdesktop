# Daemon Configuration Schema

|Field|Type|Description|
|-|-|-|
|`controller`|object|Controller connection settings. Omit this field to run without fleet management.|
|`controller.address`|string|HTTPS address of the controller's fleet API.|
|`controller.caCertificatePath`|string|Path to the PEM-encoded CA certificate that signed the controller's fleet API<br>certificate. Required: the daemon trusts only this CA for the controller, not<br>the operating system's certificate roots.|
|`controller.deviceAuthorization`|boolean|Enroll with the OAuth 2.0 Device Authorization Grant (RFC 8628) instead<br>of a browser redirect to a local callback.<br><br>Use this on hosts without a local browser, such as servers reached over<br>SSH. The daemon logs a verification URL and user code to approve from<br>any other device. The identity provider must support device<br>authorization for the controller's client. The daemon must be able to<br>reach the IdP's device-authorization and token endpoints directly.<br><br>With `enrollmentTokenPath`, this is how a user signs in on the device<br>after it enrolled.|
|`controller.enrollmentTokenPath`|string|Path to a file holding an enrollment token signed by an issuer the<br>controller trusts (`enrollmentTokens`).<br><br>The daemon enrolls with this token instead of a user sign-in, so a<br>device management system can enroll devices unattended. A user can<br>sign in on the device afterwards.|
|`controller.heartbeatInterval`|string|Interval between device heartbeats. Defaults to `30s`.|
|`controller.labels`|object|Labels the daemon reports to the controller, such as<br>`department: Engineering` or `ring: pilot`. The daemon reads them at<br>startup and sends them each time it connects; the controller stores<br>them with the device and shows them in the device view.<br><br>Labels are only as trustworthy as this file: rely on them only if<br>users cannot change it, for example when a device management system<br>owns it and users have no administrator rights. See "What the<br>controller knows about a device" in `docs/device-identity.md`.<br><br>A key is 1 to 63 letters, digits, `.`, `_` or `-`, starting and ending<br>with a letter or digit; a value is at most 256 characters without<br>control characters; at most 32 labels.|
|`daemon`|object|Local daemon startup settings. Not accepted in controller-delivered policy.|
|`daemon.claudeCode`|object|Claude Code paths.|
|`daemon.claudeCode.config`|string|Configuration file.|
|`daemon.claudeDesktop`|object|Claude Desktop paths.|
|`daemon.claudeDesktop.config`|string|Configuration file. On Windows the managed settings live in the<br>policy registry key instead, and this file is only removed when an<br>earlier agentdesktop wrote it.|
|`daemon.claudeDesktop.credentialHelper`|string|Credential helper path.|
|`daemon.codex`|object|Codex paths.|
|`daemon.codex.config`|string|Configuration file.|
|`daemon.controllerLimits`|object|Local limits on the configuration a controller pushes. A pushed<br>configuration outside them is rejected as a whole, reported to the<br>controller as `rejected`, and the last accepted one stays in effect. A<br>saved controller configuration outside them is kept on disk but not<br>applied at startup: the local configuration is applied instead. Read at<br>startup only. See `docs/threat-model.md`.<br><br>A daemon that predates this setting fails to load a local<br>configuration that contains it, and does not start, so upgrade devices<br>before installing it.|
|`daemon.controllerLimits.allowedGatewayOrigins`|[]string|Origins (`https://host[:port]`) the controller may point the LLM gateway<br>at. The origins of `llmGateway.url`, `llmGateway.proxyUrl` and, with<br>`oidc` authentication, `llmGateway.authentication.issuer` must each be<br>in this list; their paths may change freely. Omit to allow any origin;<br>an empty list allows no gateway.<br><br>Listing an `http://` origin is also the only way to let the controller<br>point `llmGateway.url` or `proxyUrl` at plain HTTP on a host that is not<br>loopback, such as an in-cluster service without client-originated TLS: gateway<br>credentials are then sent to it in cleartext. Without it, such a<br>configuration is refused even when this list is unset.<br><br>This does not cover URLs in programs' free-form settings, such as<br>Claude Code `env.ANTHROPIC_BASE_URL` or a base URL in a Codex<br>`managedConfig`.|
|`daemon.copilot`|object|GitHub Copilot CLI paths (`config` = the `providers.json` to manage;<br>defaults to `COPILOT_PROVIDERS_CONFIG`, `$COPILOT_HOME/providers.json`,<br>then `~/.copilot/providers.json`).|
|`daemon.copilot.config`|string|Configuration file.|
|`daemon.cursor`|object|Cursor paths.|
|`daemon.cursor.config`|string|Policy file. Defaults to Cursor's managed preferences property list<br>on macOS; Cursor reads no system policy file on other platforms.|
|`daemon.cursor.hooks`|string|Enterprise `hooks.json` with the configured and telemetry hooks.|
|`daemon.grok`|object|Grok Build paths.|
|`daemon.grok.config`|string|Configuration file.|
|`daemon.llmProxy`|object|Local loopback LLM proxy.|
|`daemon.llmProxy.clientId`|string|Credential policy client ID used by the proxy. Defaults to `vscode`.|
|`daemon.llmProxy.listen`|string|Loopback address to listen on. Unset disables the proxy. Rejected in system mode.|
|`daemon.oidcCallbackListen`|string|Override the OIDC callback bind address.|
|`daemon.openCode`|object|OpenCode paths.|
|`daemon.openCode.config`|string|Configuration file.|
|`daemon.openCode.plugin`|string|Credential plugin path (OpenCode 1 plugin file). The OpenCode 2 plugin<br>is written next to it as a directory: `<dir>/<name>/index.js`.|
|`daemon.pi`|object|Pi paths.|
|`daemon.pi.models`|string|Model catalog file.|
|`daemon.pi.settings`|string|Settings file.|
|`daemon.reconcileInterval`|string|Opt-in interval between periodic re-applies of the current<br>configuration, which repair drift (a managed file deleted or edited by<br>hand, a fixed conflict, a loosened mode) without rewriting anything<br>unchanged. Unset means no periodic re-apply; a controller-managed<br>device still re-applies the controller's configuration on every<br>reconnect. Must be greater than zero and at most 30 days; read at<br>startup only (restart the daemon after changing it).|
|`daemon.socket`|string|Local API Unix socket or Windows named pipe.|
|`daemon.stateDir`|string|Persistent daemon state directory.|
|`daemon.usage`|object|Usage collection without a controller, from a gateway on this machine.|
|`daemon.usage.listen`|string|Loopback address that receives agentgateway's OTLP/gRPC export.|
|`daemon.usage.tokenFile`|string|Path to a file containing the bearer token agentgateway sends with each export. The token must be at least 32 characters.|
|`daemon.user`|boolean|Manage the current user’s tool settings instead of system settings.|
|`daemon.vscode`|object|VS Code paths (`config` = the `chatLanguageModels.json` to manage under<br>the `ownModels` variant of `copilotChat`, `settings` = the user<br>`settings.json` to manage under the `githubModels` variant; each<br>defaults to its file inside the per-OS VS Code user profile<br>directory).|
|`daemon.vscode.config`|string|`chatLanguageModels.json` to manage (the `ownModels` variant of<br>`copilotChat`). Defaults to that file inside the per-OS VS Code user<br>profile directory.|
|`daemon.vscode.settings`|string|The user `settings.json` to manage (the `githubModels` variant of<br>`copilotChat`). Defaults to that file inside the per-OS VS Code user<br>profile directory.|
|`inventoryInterval`|string|Interval between inventory refreshes. Defaults to `15m`, and must be<br>greater than zero.<br><br>Discovery walks user home directories and developer-tool configuration<br>files, so this trades inventory freshness against local disk activity.|
|`llmGateway`|object|LLM gateway used by managed developer tools.|
|`llmGateway.authentication`|object|Authentication mechanism used when connecting to this gateway.|
|`llmGateway.authentication.allowedClientIds`|[]string|Client identifiers permitted to request credentials for this gateway.|
|`llmGateway.authentication.audience`|string|Audience placed in the issued JWT. This must match the gateway's expected audience.|
|`llmGateway.authentication.type`|enum|Possible values: `controllerJwt`.|
|`llmGateway.authentication.allowInsecure`|boolean|Permit loopback HTTP endpoints for isolated local development.|
|`llmGateway.authentication.clientId`|string|Public OpenID Connect client identifier.|
|`llmGateway.authentication.deviceAuthorization`|boolean|Sign in with the OAuth 2.0 Device Authorization Grant (RFC 8628)<br>instead of a browser redirect to a local callback.<br><br>Use this on hosts without a local browser, such as servers reached<br>over SSH. Run `agentdesktop-headless login` to get a verification<br>URL and user code to approve from any other device. The identity<br>provider must support device authorization for this client.|
|`llmGateway.authentication.issuer`|string|Exact OpenID Connect issuer URL.|
|`llmGateway.authentication.redirectUri`|string|Loopback redirect URI registered for the native client.|
|`llmGateway.authentication.scopes`|[]string|Scopes requested during sign-in.|
|`llmGateway.authentication.type`|enum|Possible values: `oidc`.|
|`llmGateway.githubOAuth`|object|GitHub App OAuth used by the local proxy for the x-llm-token header.|
|`llmGateway.githubOAuth.clientId`|string|GitHub App client ID. Required when `source` is `deviceFlow`, where the<br>App must also enable Device Flow. Unused when `source` is `request`.|
|`llmGateway.githubOAuth.source`|enum|Where the GitHub credential comes from.<br>Possible values: `deviceFlow`, `request`.|
|`llmGateway.proxyUrl`|string|Base URL the local LLM proxy forwards to, when it differs from `url`.<br><br>`url` is shared by every program that sets `useLlmGateway`, so it can<br>only carry one path prefix. A gateway that puts each provider behind its<br>own prefix therefore cannot serve both a program and the proxy from one<br>value. Setting this leaves `url` to the programs and gives the proxy its<br>own target. The same rules as for `url` apply.|
|`llmGateway.url`|string|Base HTTP or HTTPS URL of the LLM gateway.<br><br>The URL must include a host and cannot include credentials, a query, or a fragment.<br>Plain HTTP is accepted for a loopback host, and for another host only in<br>a controller-delivered configuration whose `http://` origin is listed in<br>the device's `daemon.controllerLimits.allowedGatewayOrigins`.|
|`llmGateway.whenProxyUnavailable`|enum|What the programs behind the local LLM proxy (`programs.copilot`,<br>`programs.vscode`) do while the daemon runs without that proxy:<br>`failClosed` (the default) leaves their managed entries in place, so<br>the tools stay pointed at the loopback port and fail instead<br>of falling back to GitHub past the gateway (with no entries in place<br>yet, the tools keep their own settings); `failOpen` removes them<br>until the proxy is back (VS Code on `githubModels` then talks to GitHub<br>directly, the Copilot CLI and VS Code on `ownModels` lose the gateway's<br>models).<br>Possible values: `failClosed`, `failOpen`.|
|`programSelection`|object|Whether the device user may choose which configured programs are managed.<br><br>A daemon that predates this setting rejects a configuration that<br>contains it, so upgrade devices before setting it in<br>controller-delivered policy.|
|`programSelection.allowUserChoice`|boolean|Let the device user opt out of all configured programs, or choose the<br>ones to manage, with `agentdesktop programs set`.<br>Agentdesktop removes the settings it wrote for a program the user opts<br>out of, and reports the program as opted out.<br><br>Defaults to `false`: every configured program is managed and a choice<br>stored on the device is ignored until this is enabled again.|
|`programs`|object|Per-program settings reconciled on this device.|
|`programs.claudeCode`|object|Claude Code managed-settings configuration. Arbitrary keys are passed through directly.|
|`programs.claudeCode.auth`|enum|Upstream authentication used by this agent.<br>Possible values: `subscription`.|
|`programs.claudeCode.useLlmGateway`|boolean|Whether this program uses the top-level LLM gateway.|
|`programs.claudeDesktop`|object|Claude Desktop system-managed configuration. User daemons skip it.<br>Arbitrary keys are passed through directly.|
|`programs.claudeDesktop.auth`|enum|Upstream authentication used by this agent.<br>Possible values: `subscription`.|
|`programs.claudeDesktop.useLlmGateway`|boolean|Whether this program uses the top-level LLM gateway.|
|`programs.codex`|object|Codex managed configuration.|
|`programs.codex.auth`|enum|Connect a ChatGPT subscription through Agentdesktop's OAuth credential helper.<br>Possible values: `subscription`.|
|`programs.codex.managedConfig`|object|Arbitrary values written to Codex's organization-managed TOML configuration.<br><br>Use Codex's native snake_case configuration keys. TOML has no null value,<br>so null values cannot be reconciled.|
|`programs.codex.useLlmGateway`|boolean|Whether this program uses the top-level LLM gateway.|
|`programs.copilot`|object|GitHub Copilot CLI managed configuration.|
|`programs.copilot.models`|object|Copilot CLI model entries, keyed by the model ID the CLI shows<br>(`copilot --model agentdesktop/<id>`).<br><br>At least one is required when a top-level `llmGateway` is configured.|
|`programs.copilot.models.*.modelId`|string|The CLI's `modelId` for the entry. Defaults to the entry's ID. The<br>name sent to the gateway is `wireModel` when that pass-through key is<br>set, else this one.|
|`programs.copilot.models.*.provider`|enum|Which managed provider entry serves the model.<br>Possible values: `agentdesktop`, `agentdesktop-anthropic`.|
|`programs.copilot.useLlmGateway`|boolean|Whether this program uses the top-level LLM gateway.|
|`programs.cursor`|object|Cursor system-managed policy and telemetry hooks. User daemons skip it.<br>Arbitrary keys are passed through directly as Cursor policies<br>(`AllowedTeamId`, `UpdateMode`, ...); the policy file is written on<br>macOS only.|
|`programs.cursor.hooks`|object|Hooks for Cursor's enterprise `hooks.json`, keyed by hook event<br>(`beforeMCPExecution`, `beforeShellExecution`, ...). Each entry is a<br>Cursor hook object (`command`, `timeout`, `failClosed`, ...) written as<br>given; the telemetry hooks are appended after them.|
|`programs.grok`|object|Grok Build managed configuration.|
|`programs.grok.managedConfig`|object|Arbitrary values written to Grok's organization-managed TOML configuration.<br><br>Use Grok's native snake_case configuration keys. TOML has no null value,<br>so null values cannot be reconciled.|
|`programs.grok.model`|string|Catalog ID and API model used when pointing Grok at the LLM gateway.<br><br>This is required when a top-level `llmGateway` is configured. If `models`<br>is empty, agentdesktop creates a catalog entry with this ID.|
|`programs.grok.models`|object|Extra Grok `[model.<id>]` catalog entries, keyed by catalog ID.<br><br>Each value is an arbitrary Grok model object. Generated gateway<br>`base_url` and `auth_provider` values take precedence. When gateway<br>authentication is configured, `api_key` and `env_key` are removed from<br>these entries, including values supplied through `managedConfig`.<br>When this map is non-empty, `model` must name one of its keys.|
|`programs.grok.useLlmGateway`|boolean|Whether this program uses the top-level LLM gateway.|
|`programs.omp`|object|oh-my-pi (`omp`) managed configuration.<br><br>Managed in user mode (`--user`); system daemons skip it with an inactive reason.|
|`programs.omp.api`|enum|oh-my-pi API dialect for the managed provider. Defaults to `anthropic-messages`.<br>Possible values: `anthropic-messages`, `openai-completions`, `openai-responses`, `openai-codex-responses`, `azure-openai-responses`, `bedrock-converse-stream`, `google-generative-ai`, `google-vertex`, `null`.|
|`programs.omp.managedConfig`|object|Arbitrary values merged into oh-my-pi's `config.yml`.|
|`programs.omp.modelRoles`|object|Model ID for each oh-my-pi model role (`default`, `smol`, `task`,<br>`plan` and so on), written to `modelRoles` in `config.yml`.<br><br>`default` is required when a top-level `llmGateway` is configured.<br>Roles left out keep the user's own selection. If `models` is empty,<br>agentdesktop creates a catalog entry for every model named here.|
|`programs.omp.models`|object|Extra oh-my-pi model objects, keyed by model ID.<br><br>Each value is an arbitrary oh-my-pi `models.yml` model object. The map<br>key sets its `id`. Generated gateway `baseUrl` and `apiKey` values take<br>precedence, including per-model URLs. When this map is non-empty, every<br>`modelRoles` value must name one of its keys. Every key must contain a<br>non-whitespace character.|
|`programs.omp.useLlmGateway`|boolean|Whether this program uses the top-level LLM gateway.|
|`programs.openCode`|object|OpenCode managed configuration.|
|`programs.openCode.api`|enum|OpenAI API dialect of the managed LLM gateway provider. Defaults to<br>`openai-responses`.<br>Possible values: `openai-responses`, `openai-completions`.|
|`programs.openCode.managedConfig`|object|Arbitrary values written to OpenCode's system-managed configuration.|
|`programs.openCode.model`|string|Model ID selected from `models` when using the LLM gateway.<br><br>This is required when a top-level `llmGateway` is configured.|
|`programs.openCode.models`|object|Models exposed by the managed LLM gateway provider, keyed by model ID.<br><br>Each value is an arbitrary OpenCode model configuration object. At least<br>one model is required when a top-level `llmGateway` is configured.|
|`programs.openCode.useLlmGateway`|boolean|Whether this program uses the top-level LLM gateway.|
|`programs.pi`|object|Pi coding-agent harness managed configuration.<br><br>Managed in user mode (`--user`); system daemons skip it with an inactive reason.|
|`programs.pi.api`|string|Pi API dialect for the managed provider. Defaults to `anthropic-messages`.|
|`programs.pi.managedConfig`|object|Arbitrary values merged into Pi's `models.json`.|
|`programs.pi.model`|string|Model ID selected when pointing Pi at the LLM gateway.<br><br>This is required when a top-level `llmGateway` is configured. If `models`<br>is empty, agentdesktop creates a catalog entry with this ID.|
|`programs.pi.models`|object|Extra Pi model objects, keyed by model ID.<br><br>Each value is an arbitrary Pi `models.json` model object. The map key<br>sets its `id`. Generated gateway `baseUrl` and `apiKey` values take<br>precedence, including per-model URLs. When this map is non-empty,<br>`model` must name one of its keys. Every key must contain a<br>non-whitespace character.|
|`programs.pi.useLlmGateway`|boolean|Whether this program uses the top-level LLM gateway.|
|`programs.vscode`|object|VS Code Copilot Chat managed configuration (own models through the<br>loopback proxy, or GitHub's models through the gateway).|
|`programs.vscode.copilotChat`|enum|Which Copilot Chat model source VS Code is pointed at: agentdesktop's<br>own custom models (`ownModels`), or GitHub's own models reached<br>through the gateway (`githubModels`).<br>Possible values: `ownModels`, `githubModels`.|
|`programs.vscode.models`|object|Custom model entries exposed to VS Code's Copilot Chat model picker,<br>keyed by the model ID VS Code sends as `model`. Only meaningful under<br>`copilotChat: ownModels`; `githubModels` rejects a non-empty map.<br><br>At least one is required when a top-level `llmGateway` is configured<br>and `copilotChat` is `ownModels`.|
|`programs.vscode.models.*.maxInputTokens`|integer|Maximum input tokens accepted by the model.|
|`programs.vscode.models.*.maxOutputTokens`|integer|Maximum output tokens produced by the model.|
|`programs.vscode.models.*.name`|string|Display name shown in VS Code's model picker. Defaults to<br>`"<id> (agentdesktop)"`.|
|`programs.vscode.models.*.toolCalling`|boolean|Whether the model supports tool calling.|
|`programs.vscode.models.*.vision`|boolean|Whether the model supports image input.|
|`programs.vscode.useLlmGateway`|boolean|Whether this program uses the top-level LLM gateway.|
|`sandbox`|object|Local execution sandbox required for managed developer tools.|
|`sandbox.filesystem`|object|Filesystem access available to sandboxed commands.|
|`sandbox.filesystem.denied`|[]string|Paths sandboxed commands may neither read nor modify.|
|`sandbox.filesystem.writable`|[]string|Additional paths sandboxed commands may modify.|
|`sandbox.network`|object|Network destinations available to sandboxed commands.|
|`sandbox.network.allowedDomains`|[]string|Domains sandboxed commands may contact. An empty set disables network access.|
|`telemetry`|object|Telemetry collected from managed developer tools. Events go to the<br>controller, so a local configuration file may set this only together<br>with `controller`.|
|`telemetry.events`|[]enum|Event names to collect. `tool.use.input` implies `tool.use` and includes tool arguments.<br>Possible values: `session.new`, `tool.use`, `tool.use.input`.|
