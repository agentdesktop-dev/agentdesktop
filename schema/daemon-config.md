# Daemon Configuration Schema

|Field|Type|Description|
|-|-|-|
|`containment`|object|Wrap-mode transparency policy. Top-level, not under `programs` or<br>`daemon.containment`, because it is controller-delivered POLICY over<br>which program executables launch wrapped, while `programs` holds<br>per-program settings reconciliation and `daemon.containment` is the<br>device-local startup configuration of the launch machinery.<br>Accepted in controller-delivered<br>policy AND the local file, unlike `daemon.containment` (local-only,<br>startup settings, which must also be configured for the policy to<br>take effect). With a controller only the controller-delivered block<br>applies (a local block is ignored); a change takes effect at the<br>next launch and the next violation-scan tick after it is applied.<br>Without a controller the local block is read at startup only; with<br>`--once`/`--dry-run` the block is validated but no scan runs and no<br>posture is reported.<br><br>A daemon that predates this setting rejects a configuration that<br>contains it, so upgrade the controller and then every device before<br>setting it in controller-delivered policy. A program field added to<br>`containment.programs` by a later release is the same break again:<br>upgrade before naming it.|
|`containment.programs`|object|One typed field per profiled program; not a map, so a daemon that does<br>not know a program rejects the whole policy at parse time.|
|`containment.programs.claudeCode`|object|Wrap-mode policy for Claude Code (launch program `claude-code`).|
|`containment.programs.claudeCode.executable`|string|Absolute Windows path to the program's managed executable (`X:\...`<br>or `\\server\share\...`, ending in `.exe`, not under `\Users\`).<br>Wrap mode requires this or `linuxExecutable`; a Windows daemon needs<br>this one. Ignored (and may be omitted) in native mode.|
|`containment.programs.claudeCode.linuxExecutable`|string|Absolute path to the program's managed executable on Linux<br>(`/opt/...`, not under `/home/`). A Linux daemon in wrap mode launches<br>only this file; a Windows daemon ignores it.|
|`containment.programs.claudeCode.mode`|enum|Defaults to `wrap` when a policy names the program.<br>Possible values: `wrap`, `native`.|
|`containment.programs.copilot`|object|Wrap-mode policy for GitHub Copilot CLI (launch program `copilot`).|
|`containment.programs.copilot.executable`|string|Absolute Windows path to the program's managed executable (`X:\...`<br>or `\\server\share\...`, ending in `.exe`, not under `\Users\`).<br>Wrap mode requires this or `linuxExecutable`; a Windows daemon needs<br>this one. Ignored (and may be omitted) in native mode.|
|`containment.programs.copilot.linuxExecutable`|string|Absolute path to the program's managed executable on Linux<br>(`/opt/...`, not under `/home/`). A Linux daemon in wrap mode launches<br>only this file; a Windows daemon ignores it.|
|`containment.programs.copilot.mode`|enum|Defaults to `wrap` when a policy names the program.<br>Possible values: `wrap`, `native`.|
|`containment.programs.openCode`|object|Wrap-mode policy for OpenCode (launch program `opencode`).|
|`containment.programs.openCode.executable`|string|Absolute Windows path to the program's managed executable (`X:\...`<br>or `\\server\share\...`, ending in `.exe`, not under `\Users\`).<br>Wrap mode requires this or `linuxExecutable`; a Windows daemon needs<br>this one. Ignored (and may be omitted) in native mode.|
|`containment.programs.openCode.linuxExecutable`|string|Absolute path to the program's managed executable on Linux<br>(`/opt/...`, not under `/home/`). A Linux daemon in wrap mode launches<br>only this file; a Windows daemon ignores it.|
|`containment.programs.openCode.mode`|enum|Defaults to `wrap` when a policy names the program.<br>Possible values: `wrap`, `native`.|
|`controller`|object|Controller connection settings. Omit this field to run without fleet management.|
|`controller.address`|string|HTTPS address of the controller's fleet API.|
|`controller.caCertificatePath`|string|Path to the PEM-encoded CA certificate that signed the controller's fleet API<br>certificate. Required: the daemon trusts only this CA for the controller, not<br>the operating system's certificate roots.|
|`controller.deviceAuthorization`|boolean|Enroll with the OAuth 2.0 Device Authorization Grant (RFC 8628) instead<br>of a browser redirect to a local callback.<br><br>Use this on hosts without a local browser, such as servers reached over<br>SSH. The daemon logs a verification URL and user code to approve from<br>any other device. The identity provider must support device<br>authorization for the controller's client. The daemon must be able to<br>reach the IdP's device-authorization and token endpoints directly.|
|`controller.enrollmentTokenPath`|string|Path to a file holding an enrollment token signed by an issuer the<br>controller trusts (`enrollmentTokens`).<br><br>The daemon enrolls with this token instead of a user sign-in, so a<br>device management system can enroll devices unattended. Cannot be<br>combined with `deviceAuthorization`.|
|`controller.heartbeatInterval`|string|Interval between device heartbeats. Defaults to `30s`.|
|`daemon`|object|Local daemon startup settings. Not accepted in controller-delivered policy.|
|`daemon.claudeCode`|object|Claude Code paths.|
|`daemon.claudeCode.config`|string|Configuration file.|
|`daemon.claudeDesktop`|object|Claude Desktop paths.|
|`daemon.claudeDesktop.config`|string|Configuration file. On Windows the managed settings live in the<br>policy registry key instead, and this file is only removed when an<br>earlier agentdesktop wrote it.|
|`daemon.claudeDesktop.credentialHelper`|string|Credential helper path.|
|`daemon.codex`|object|Codex paths.|
|`daemon.codex.config`|string|Configuration file.|
|`daemon.containment`|object|Sandboxed launch (`agentdesktop run`): local startup settings only.<br>The controller-delivered wrap policy lives in the TOP-LEVEL<br>`containment` block, not here.|
|`daemon.containment.egress`|enum|Outbound network for the sandboxed program: `deny` (default), `gateway` or `allow`. With `deny` the box reaches only loopback and configured egress routes. With `gateway` its outbound requests go through the agentgateway egress listener named in `egressProxy`, which decides and logs them. Read at startup only (restart the daemon after changing it); ignored with `--once` and `--dry-run`.<br>Possible values: `allow`, `deny`, `gateway`.|
|`daemon.containment.egressProxy`|object|The agentgateway egress listener used with `egress: gateway`: a<br>forward-proxy listener that authenticates the daemon's LLM gateway<br>credential and holds the allowlist. Required with `egress: gateway`,<br>refused without it. Read at startup only (restart the daemon after<br>changing it); ignored with `--once` and `--dry-run`.|
|`daemon.containment.egressProxy.url`|string|HTTPS URL of the egress listener: host and optional port, no<br>credentials, path, query or fragment.|
|`daemon.containment.egressUpstream`|object|Central L7 egress endpoint (an agentgateway HTTPS listener whose<br>per-prefix routes are the central allowlist). When set, the relay sends<br>the box's git smart-HTTP requests to `https://<egress host>/<path>`<br>instead of directly to the remote. It does not open general outbound<br>access; that is `egress: gateway` with `egressProxy`. Read at startup only.|
|`daemon.containment.egressUpstream.authentication`|object|Reserved for gateway-hop authentication, which is not available yet:<br>startup refuses a config that sets it (the relay sends only the git<br>credential in `Authorization`).|
|`daemon.containment.egressUpstream.authentication.allowedClientIds`|[]string|Client identifiers permitted to request credentials for this gateway.|
|`daemon.containment.egressUpstream.authentication.audience`|string|Audience placed in the issued JWT. This must match the gateway's expected audience.|
|`daemon.containment.egressUpstream.authentication.type`|enum|Possible values: `controllerJwt`.|
|`daemon.containment.egressUpstream.authentication.allowInsecure`|boolean|Permit loopback HTTP endpoints for isolated local development.|
|`daemon.containment.egressUpstream.authentication.clientId`|string|Public OpenID Connect client identifier.|
|`daemon.containment.egressUpstream.authentication.deviceAuthorization`|boolean|Sign in with the OAuth 2.0 Device Authorization Grant (RFC 8628)<br>instead of a browser redirect to a local callback.<br><br>Use this on hosts without a local browser, such as servers reached<br>over SSH. Run `agentdesktop-headless login` to get a verification<br>URL and user code to approve from any other device. The identity<br>provider must support device authorization for this client.|
|`daemon.containment.egressUpstream.authentication.issuer`|string|Exact OpenID Connect issuer URL.|
|`daemon.containment.egressUpstream.authentication.redirectUri`|string|Loopback redirect URI registered for the native client.|
|`daemon.containment.egressUpstream.authentication.scopes`|[]string|Scopes requested during sign-in.|
|`daemon.containment.egressUpstream.authentication.type`|enum|Possible values: `oidc`.|
|`daemon.containment.egressUpstream.url`|string|HTTPS URL of the egress endpoint; must include a host and no<br>credentials, query or fragment.|
|`daemon.containment.engine`|enum|Sandbox engine: `mxc` (default, the only engine). Read at startup only<br>(restart the daemon after changing it); ignored with `--once` and `--dry-run`.<br>Possible values: `mxc`.|
|`daemon.containment.executor`|string|Absolute path to the MXC executor of this system (`wxc-exec.exe` on<br>Windows, `lxc-exec` on Linux); no default. Read at startup only (restart the daemon after changing it). Requires user<br>mode; ignored with `--once` and `--dry-run`.|
|`daemon.containment.git`|object|Git over the relay: the remotes the box may fetch from and push to, and<br>the static credentials the relay attaches host-side. Absent = no git<br>egress. Read at startup only.|
|`daemon.containment.git.allow`|[]string|List of HTTPS URL prefixes the box may fetch from.|
|`daemon.containment.git.credentials`|[]object|Static git credentials for allowed hosts.|
|`daemon.containment.git.credentials[].secret`|string|Secret (password or token) for HTTP basic auth (never serialized).|
|`daemon.containment.git.credentials[].urlPrefix`|string|URL prefix this credential applies to.|
|`daemon.containment.git.credentials[].username`|string|Username for HTTP basic auth.|
|`daemon.containment.git.pushAllow`|[]string|List of HTTPS URL prefixes the box may push to (subset of allow).|
|`daemon.containment.git.ssh`|object|Git over ssh: the box's ssh signs through a filtered agent proxy (the<br>key never enters the box) and reaches each host through a loopback<br>leg the daemon originates.|
|`daemon.containment.git.ssh.hosts`|[]string|Bare hostnames (port fixed at 22) the box may fetch from and push to<br>over ssh; host-granular. Empty or absent: no ssh at all.|
|`daemon.containment.git.ssh.keys`|[]string|SHA256 fingerprints (`SHA256:...`, as `ssh-add -l` prints them) of the<br>agent keys offered to the box. Empty or absent: no key is offered.<br>The literal `"*"` offers every key in the agent.|
|`daemon.containment.wsl`|object|Contained launches in WSL distros from this Windows daemon. Absent:<br>WSL launches are refused. Windows daemon only. Read at startup only<br>(restart the daemon after changing it); ignored with `--once` and<br>`--dry-run`.|
|`daemon.containment.wsl.agentdesktop`|string|Absolute path of `agentdesktop` inside the distros, the program the<br>violation scan runs there as root. Default: `/usr/bin/agentdesktop`.|
|`daemon.containment.wsl.executor`|string|Absolute path of `lxc-exec` inside the distros; one path for every<br>distro on the machine. A WSL launch still needs the Windows executor<br>configured, because `daemon.containment` needs it.|
|`daemon.copilot`|object|GitHub Copilot CLI paths (`config` = the `providers.json` to manage;<br>defaults to `COPILOT_PROVIDERS_CONFIG`, `$COPILOT_HOME/providers.json`,<br>then `~/.copilot/providers.json`).|
|`daemon.copilot.config`|string|Configuration file.|
|`daemon.grok`|object|Grok Build paths.|
|`daemon.grok.config`|string|Configuration file.|
|`daemon.llmProxy`|object|Local loopback LLM proxy.|
|`daemon.llmProxy.clientId`|string|Credential policy client ID used by the proxy. Defaults to `vscode`.|
|`daemon.llmProxy.listen`|string|Loopback address to listen on. Unset disables the proxy. Rejected in system mode.|
|`daemon.logs`|object|The daemon's own log files: rotated daily and at a size, the oldest<br>removed to keep them under a total. The system daemon always writes<br>them; the user daemon on Windows when its output goes to no terminal,<br>and on Linux and macOS when `files` is set. Read at startup only.|
|`daemon.logs.files`|boolean|Linux and macOS user daemon: write log files instead of standard<br>output. Defaults to false (standard output, as a terminal, the<br>journal or a supervisor's file takes it). Windows and the system<br>daemon write files regardless.|
|`daemon.logs.maxAgeDays`|integer|Days a log file is kept after its last line, 1 to 3650; older files<br>are removed when a file starts and when the daemon starts. Defaults<br>to 14.|
|`daemon.logs.maxFileMiB`|integer|Size at which a new log file is started, in MiB, 1 to 1048576.<br>Defaults to 20.|
|`daemon.logs.maxTotalMiB`|integer|Size of all log files together, in MiB; the oldest files are removed<br>to stay under it. Defaults to 200. At least `maxFileMiB`.|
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
|`llmGateway.url`|string|Base HTTP or HTTPS URL of the LLM gateway.<br><br>The URL must include a host and cannot include credentials, a query, or a fragment.|
|`llmGateway.whenProxyUnavailable`|enum|What the programs behind the local LLM proxy (`programs.copilot`,<br>`programs.vscode`) do while the daemon runs without that proxy:<br>`failClosed` (the default) leaves their managed entries in place, so<br>the tools stay pointed at the loopback port and fail instead<br>of falling back to GitHub past the gateway (with no entries in place<br>yet, the tools keep their own settings); `failOpen` removes them<br>until the proxy is back (VS Code on `githubModels` then talks to GitHub<br>directly, the Copilot CLI and VS Code on `ownModels` lose the gateway's<br>models).<br>Possible values: `failClosed`, `failOpen`.|
|`programSelection`|object|Whether the device user may choose which configured programs are managed.<br><br>A daemon that predates this setting rejects a configuration that<br>contains it, so upgrade devices before setting it in<br>controller-delivered policy.|
|`programSelection.allowUserChoice`|boolean|Let the device user opt out of all configured programs, or choose the<br>ones to manage, with `agentdesktop programs set`.<br>Agentdesktop removes the settings it wrote for a program the user opts<br>out of, and reports the program as opted out.<br><br>Defaults to `false`: every configured program is managed and a choice<br>stored on the device is ignored until this is enabled again.|
|`programs`|object|Per-program settings reconciled on this device.|
|`programs.claudeCode`|object|Claude Code managed-settings configuration. Arbitrary keys are passed through directly.|
|`programs.claudeCode.allowManagedHooksOnly`|boolean|Allow only managed hooks. Claude Code reads this only from managed sources.<br>Unset: not written to Claude Code's settings.|
|`programs.claudeCode.allowManagedMcpServersOnly`|boolean|Allow only managed MCP servers. Claude Code reads this only from managed sources.<br>Unset: not written to Claude Code's settings.|
|`programs.claudeCode.allowedMcpServers`|[]object|Allowed MCP servers list. Unset: not written to Claude Code's settings.|
|`programs.claudeCode.allowedMcpServers[].serverName`|string|User-assigned label; not a security control.|
|`programs.claudeCode.allowedMcpServers[].serverCommand`|[]string|Command array, must be non-empty.|
|`programs.claudeCode.allowedMcpServers[].serverUrl`|string|Server URL, must be non-empty.|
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
|`programs.grok`|object|Grok Build managed configuration.|
|`programs.grok.managedConfig`|object|Arbitrary values written to Grok's organization-managed TOML configuration.<br><br>Use Grok's native snake_case configuration keys. TOML has no null value,<br>so null values cannot be reconciled.|
|`programs.grok.model`|string|Catalog ID and API model used when pointing Grok at the LLM gateway.<br><br>This is required when a top-level `llmGateway` is configured. If `models`<br>is empty, agentdesktop creates a catalog entry with this ID.|
|`programs.grok.models`|object|Extra Grok `[model.<id>]` catalog entries, keyed by catalog ID.<br><br>Each value is an arbitrary Grok model object. Generated gateway<br>`base_url` and `auth_provider` values take precedence. When gateway<br>authentication is configured, `api_key` and `env_key` are removed from<br>these entries, including values supplied through `managedConfig`.<br>When this map is non-empty, `model` must name one of its keys.|
|`programs.grok.useLlmGateway`|boolean|Whether this program uses the top-level LLM gateway.|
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
|`telemetry`|object|Telemetry collected from managed developer tools.|
|`telemetry.events`|[]enum|Event names to collect. `tool.use.input` implies `tool.use` and includes tool arguments.<br>Possible values: `session.new`, `tool.use`, `tool.use.input`.|
