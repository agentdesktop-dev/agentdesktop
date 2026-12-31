<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/logo-light.svg">
  <img src="images/logo.svg" alt="Agentdesktop" width="520">
</picture>

# Open-source visibility and control for AI tools across your desktop fleet

[![CI](https://github.com/agentdesktop-dev/agentdesktop/actions/workflows/ci.yml/badge.svg)](https://github.com/agentdesktop-dev/agentdesktop/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/agentdesktop-dev/agentdesktop?display_name=tag&sort=semver)](https://github.com/agentdesktop-dev/agentdesktop/releases/latest)
[![License](https://img.shields.io/github/license/agentdesktop-dev/agentdesktop)](LICENSE)
[![GitHub stars](https://img.shields.io/github/stars/agentdesktop-dev/agentdesktop?style=flat&logo=github)](https://github.com/agentdesktop-dev/agentdesktop)
[![Join Discord](https://img.shields.io/discord/1538954092486070444?style=flat&label=Join%20Discord&color=6D28D9)](https://discord.com/invite/uKX2FvCVpS)

Agentdesktop discovers AI developer tools, inventories MCP servers and skills,
applies tool-native configuration and sandbox policy, and connects each device
to an LLM gateway with user and device identity.

Keep developers in Claude Code, Codex, Cursor, OpenCode, VS Code, and Grok Build
while giving platform teams one place to understand and manage the fleet.

[Website](https://agentdesktop.dev) ·
[Documentation](https://agentdesktop.dev/docs/) ·
[Announcement](https://agentdesktop.dev/blog/2026/09/introducing-agentdesktop/) ·
[Releases](https://github.com/agentdesktop-dev/agentdesktop/releases)

## Why Agentdesktop?

AI agents increasingly run on employee workstations, but the controls around
them are fragmented across tool-specific settings, MCP connections, skills,
provider credentials, and local configuration files.

MDM remains the right layer for enrolling devices, deploying software, and
enforcing OS posture. Agentdesktop adds the AI-tool-aware layer above it.

| See what is running | Manage tools natively | Control model access |
| --- | --- | --- |
| Discover supported tools and versions, then inventory MCP servers, skills, and models without collecting their secrets or contents. | Define configuration and sandbox intent once. Agentdesktop translates it into each supported tool's native format and reports whether it was applied. | Route tools through your LLM gateway with short-lived credentials carrying user, device, and allowed client context. Provider API keys remain at the gateway. |

![How MDM, Agentdesktop, and an LLM gateway work together](images/layers.png)

## Start on one workstation

Try the same endpoint daemon used in a managed fleet without deploying a
controller.

### 1. Install Agentdesktop

Download the current device binary from
[GitHub Releases](https://github.com/agentdesktop-dev/agentdesktop/releases), or
build it from source:

```sh
git clone https://github.com/agentdesktop-dev/agentdesktop.git
cd agentdesktop
corepack enable
make install
```

#### Linux without a desktop (RHEL 8, WSL, VDI)

The `agentdesktop-linux-*` binaries include the desktop UI and need GTK,
WebKitGTK 4.1, and glibc 2.34 or later. On hosts without them, such as RHEL 8,
WSL, and virtual desktops, use `agentdesktop-headless-linux-*` instead. It runs
the same daemon and command-line tools without the UI. It is statically linked,
so it does not depend on the host's glibc or other system libraries:

```sh
curl -fLO https://github.com/agentdesktop-dev/agentdesktop/releases/latest/download/agentdesktop-headless-linux-amd64
install -D -m 0755 agentdesktop-headless-linux-amd64 ~/.local/bin/agentdesktop
agentdesktop --version
```

Every `agentdesktop` command in this guide works with the headless binary.
`agentdesktop daemon --user` reads `~/.config/agentdesktop/config.yaml` (or
`$XDG_CONFIG_HOME/agentdesktop/config.yaml`) and does not start without it.
Create that file first, for example from
[`examples/standalone/config.yaml`](examples/standalone/config.yaml):

```sh
mkdir -p ~/.config/agentdesktop
curl -fL -o ~/.config/agentdesktop/config.yaml \
  https://raw.githubusercontent.com/agentdesktop-dev/agentdesktop/main/examples/standalone/config.yaml
```

Edit it for your identity provider and gateway. To keep a user-mode daemon
running, create a systemd user unit at
`~/.config/systemd/user/agentdesktop.service` (on WSL, first set
`systemd=true` under `[boot]` in `/etc/wsl.conf`):

```ini
[Unit]
Description=Agentdesktop daemon

[Service]
ExecStart=%h/.local/bin/agentdesktop daemon --user
Restart=on-failure

[Install]
WantedBy=default.target
```

```sh
systemctl --user daemon-reload
systemctl --user enable --now agentdesktop
agentdesktop status
agentdesktop enrollment
```

When the daemon cannot open a browser, it prints the sign-in URL. Open that URL
in any browser on the same machine (on WSL, the Windows browser reaches the
daemon's `localhost` callback). `agentdesktop login` uses device authorization
and works from any device.

### 2. Preview the standalone example

The repository includes a working standalone configuration for Claude Code,
OIDC, and Agentgateway. Preview every proposed file action without changing
tool configuration:

```sh
agentdesktop daemon \
  --config examples/standalone/config.yaml \
  --user \
  --dry-run
```

### 3. Run and inspect

Remove `--dry-run` to reconcile the configuration and leave the daemon
running:

```sh
export ANTHROPIC_API_KEY=sk-ant-...
docker compose -f examples/standalone/compose.yaml up -d

agentdesktop daemon \
  --config examples/standalone/config.yaml \
  --user
```

In another terminal, check the daemon and list discovered tools and models:

```sh
agentdesktop status
agentdesktop discover
```

The desktop and fleet interfaces also expose the MCP server and skill
inventory. See the [standalone quickstart](https://agentdesktop.dev/docs/getting-started/standalone/)
for prerequisites, test credentials, and a walkthrough of the local services.

## Provider subscriptions

Claude Code, Claude Desktop, and Codex can connect provider subscriptions through
Agentdesktop's OAuth flow using `auth: subscription`. Agentdesktop owns token
storage and refresh and supplies a composite credential through each client's
credential helper. These integrations connect directly to the gateway and do not
require the local LLM proxy.

For Codex:

```yaml
llmGateway:
  url: https://gateway.example.com/v1
  authentication:
    type: oidc
    issuer: https://login.example.com
    clientId: agentdesktop
programs:
  codex:
    auth: subscription
```

Complete organization sign-in and the optional ChatGPT step in Agentdesktop's
browser flow. No separate `codex login` is needed. The helper returns
`agentdesktop:<provider-token>:<identity-token>:<chatgpt-account-id>`; the gateway
validates the identity before restoring the ChatGPT bearer and account header.
Claude retains its existing three-field credential without the account suffix.

Use Agentgateway's `llm` configuration with the OpenAI provider's base URL set to
`https://chatgpt.com/backend-api/codex`, not `api.openai.com/v1`. This keeps model
routing, LLM policies, and token-usage processing active. See the
[Codex subscription example](examples/codex-subscription/README.md)
for the complete gateway and local sign-in setup. Native Codex 0.153.4 is tested
with synthetic credentials and a mock gateway, not a paid OpenAI account.

## Local LLM proxy

Use the daemon's optional loopback proxy for clients without an API-key helper,
or to preserve a client's provider subscription while authenticating separately
to the gateway, such as VS Code Copilot passthrough. Claude and Codex subscription
helpers use the direct flow above instead. Enable the proxy in the local configuration file (startup settings are
local only, not delivered by the controller). The proxy is available in `--user`
mode only: it hands out the
current user's gateway credential, so a system daemon rejects
`daemon.llmProxy.listen`. If the address cannot be bound at startup, the daemon
keeps running without the proxy and reports `llmProxy.bound: false` with the
reason in daemon-info (the desktop app's "Daemon information" panel, or
`curl --unix-socket <socket> http://localhost/v1/daemon-info`). If the proxy
stops later, the daemon also keeps running; that is only visible in the daemon
log until the next restart:

```yaml
daemon:
  llmProxy:
    listen: 127.0.0.1:4000
```

Then start the daemon as usual:

```sh
agentdesktop daemon --user --config <your-config>.yaml
```

For a manually configured client, point its model endpoint at
`http://127.0.0.1:4000/v1/chat/completions`,
`/v1/messages`, or `/v1/responses`, according to the protocol it uses, and give it
the pairing header (see **Pairing** below). The proxy forwards request bodies
(buffered, see below) to `llmGateway.proxyUrl` (or `llmGateway.url` when unset),
streams the response back, and adds the credential from the same authentication
flow used by the daemon's API-key helpers. Login and refresh stay with the
existing authentication implementation. In gateway-only mode, no client API key
is needed and incoming authorization/API-key headers are replaced. In passthrough
mode, the client's provider token is moved to `x-llm-token` while gateway identity
occupies `Authorization`; the gateway validates that identity before restoring
the provider bearer upstream. The managed integrations below generate their
client endpoints and pairing settings automatically. Upstream HTTP errors and
redirects are passed back without following redirects.

The incoming path and query are appended to the gateway base URL: with
`llmGateway.proxyUrl: https://gateway.example/prefix` (or `url`, when `proxyUrl`
is unset), `/v1/messages` goes to `https://gateway.example/prefix/v1/messages`.
Avoid repeating `/v1` in both URLs.

**Without the proxy.** When the daemon runs without its loopback proxy
(`daemon.llmProxy.listen` unset, or the address could not be bound),
`llmGateway.whenProxyUnavailable` decides what happens to the files of the
programs that use the proxy (`programs.copilot`, `programs.vscode`). With `failClosed`, the default, existing managed
entries stay pointed at the loopback proxy and requests fail until it returns.
Before the first successful apply, or if those entries were removed, there is
no managed routing to retain: the tools keep their own settings. With `failOpen`,
the daemon removes its proxy-managed entries until the proxy returns. VS Code using GitHub's models
may then connect directly to its provider;
gateway-only custom models are no longer available. If another process occupies
the loopback port, it can receive requests containing provider tokens and the
pairing value; reserve the port and use this setup on single-user devices.
Either way the programs report
`inactive` with the reason, and the next apply with the proxy writes the
current entries. A stopped daemon changes no file, so the tools fail until it
runs again, whatever the policy. The policy covers only the files the daemon
writes: whether developers can reach their providers without the gateway is
set by the organisation's provider policies and egress rules. Set the key only
after the controller and the daemons run a version that knows it; older ones
reject a configuration that carries it.

```yaml
llmGateway:
  url: https://gateway.example.com
  whenProxyUnavailable: failOpen   # default failClosed
```

The proxy does not discover models or rewrite model IDs; configure those in the
client. VS Code's built-in **Custom Endpoint** provider can use this endpoint
without the experimental extension in `vscode/`. The provider reads
`chatLanguageModels.json` in the VS Code user directory (on Linux
`~/.config/Code/User/`); keep the file owner-only, since it carries the pairing
value. Give it the pairing value in the model's `requestHeaders` (the file's
`apiKey` is not sent reliably without an OS keyring):

```json
[
  {
    "name": "agentdesktop",
    "vendor": "customendpoint",
    "apiKey": "unused",
    "apiType": "chat-completions",
    "models": [
      { "id": "gpt-4.1-mini", "name": "gpt-4.1-mini (agentdesktop)",
        "url": "http://127.0.0.1:4000/v1/chat/completions",
        "toolCalling": true, "vision": false,
        "maxInputTokens": 128000, "maxOutputTokens": 16000,
        "requestHeaders": { "x-agentdesktop-pairing": "<value>" } }
    ]
  }
]
```

Upgrade note: before the pairing existed, this route accepted any local caller.
A manual setup made against that version now gets `403 pairing_invalid` until
the header is added.

Controller JWT authentication uses client ID `vscode` by default on the
prefix-less route; choose another ID with `daemon.llmProxy.clientId`. Every client
ID the proxy presents (`vscode` or your choice, plus `codex`, `copilot-cli`, and
`vscode-copilot` for the routes below) must be in the controller's
`allowedClientIds`. With `authentication.type: oidc` the client ID has no effect: the
OIDC token is the same for every route. The listen address must be loopback.

**Routes.** Besides the prefix-less route (the manual shape used above, with the
credential mode from `llmGateway.githubOAuth` and the upstream from
`llmGateway.proxyUrl`), the proxy serves fixed path prefixes for the managed
programs, one per program route, so the client ID is decided by the file
the daemon writes and never by request headers. The prefix is stripped before
forwarding. A path whose first segment looks like a route name without matching
one exactly is refused with `404 route_unknown` rather than served as the
prefix-less route; this also applies to a gateway sub-path that happens to start
with a route name (for example `/vscode-copilot-proxy/...`), so do not use such
paths on the prefix-less route:

| Prefix | Client ID | Sends upstream | Upstream |
| --- | --- | --- | --- |
| `/copilot-cli/` | `copilot-cli` | gateway identity only | `llmGateway.url` |
| `/codex/` | `codex` | manual/legacy client-token passthrough; not used by `auth: subscription` | `llmGateway.proxyUrl` (required) |
| `/vscode-copilot/` | `vscode-copilot` | gateway identity only | `llmGateway.url` |
| `/vscode-copilot-passthrough/` | `vscode-copilot` | gateway identity in `Authorization`, the client's own bearer token in `x-llm-token` | `llmGateway.proxyUrl` (required) |
| `/vscode-copilot-capi/<pairing>/` | `vscode-copilot` | as the pass-through route; a credential-less `GET /_ping` is forwarded without `x-llm-token`; the only route that tunnels WebSocket upgrades | `llmGateway.proxyUrl` (required) |

**Pairing.** Every route requires the per-device pairing value in the
`x-agentdesktop-pairing` header, except `/vscode-copilot-capi/`, which takes it
as the first path segment after the prefix (VS Code cannot add a header there)
and ignores the header. The daemon creates it in its state directory
(`llm-proxy-pairing`, owner-only) on first use and keeps it across restarts; a
manual setup copies it from there. The state directory in `--user` mode is
`$XDG_STATE_HOME/agentdesktop`, by default `~/.local/state/agentdesktop` (the
home directory from `HOME` or `USERPROFILE`, on every platform), unless
`daemon.stateDir` says otherwise. The Copilot CLI's
`providers.json` carries it as `"headers": {"x-agentdesktop-pairing": "<value>"}`
on the provider entry. Pairing
keeps other local users on a shared host
and browser pages off the proxy, provided the client files that carry it are
owner-only too. It does not restrict the current user's own processes, which can
obtain a credential from the daemon directly. If the value cannot be created the
proxy stays off, reported in daemon-info like a failed bind.

**Requests.** `Host` must be a loopback address; `Origin`, `CONNECT` and
`OPTIONS` are refused; `..` path segments are refused. Request bodies are
buffered (32 MiB cap) so a request can be sent once more with a fresh
credential when the gateway rejects a cached one with 401 (only when no client
token was forwarded); responses stream as they arrive, with a 600 s limit on
the response headers and no total limit on the body; a non-streaming completion
sends nothing until it is done, so the header limit bounds it too. A WebSocket
tunnel on `/vscode-copilot-capi/` is outside the header limit: it runs until a
side closes it or the gateway credential used at the upgrade expires, so a
tunnel outlives a revocation or logout for up to that credential's lifetime.
A WebSocket upgrade on any other route is refused with `400
upgrade_not_supported`; other `Upgrade` tokens are stripped and the request is
forwarded as plain HTTP.
Controller-issued credentials are cached in the daemon for at most 60 s per
client ID, and are not used within 30 s of their own expiry, nor after a logout
or re-enrollment. Concurrent requests that find no cached credential share one
controller fetch; its credential is cached as soon as it arrives and dropped
again if the gateway rejects it. The cache adds no exposure beyond the credential's own
lifetime: a token the controller has issued stays valid at the gateway until it
expires whether or not the daemon caches it, and a logout does not revoke it.
OIDC credentials are not cached. A controller that does not answer within 15 s
fails the request with `agentdesktop_credential`; an OAuth refresh in flight
ahead of the controller call is not cut off, so its result is saved. When a
client token is forwarded (pass-through, or `githubOAuth.source: request`) a
401 is returned as is and the cached gateway credential is kept. With the one
retry, the worst case for one request is the header limit (600 s), a credential
fetch (20 s) and a second header limit. Refused and failed requests
return an OpenAI-style JSON body, `{"error": {"message", "type", "code"}}`, so the
LLM clients display the message. Codes: `host_not_allowed`, `pairing_invalid`,
`browser_not_allowed`, `method_not_allowed`, `path_invalid`, `route_unknown`,
`client_credential_missing`, `upgrade_not_supported`, `body_too_large`,
`body_invalid`, `agentdesktop_credential` (no gateway credential for this device: not enrolled,
revoked, controller unreachable or slow), `agentdesktop_unavailable`,
`gateway_unreachable`, `gateway_timeout`.

To attach the local user's GitHub App OAuth token as well, add the App's client ID
to the gateway configuration (keep the existing `authentication` block):

```yaml
llmGateway:
  url: https://gateway.example
  authentication:
    type: oidc
    issuer: https://login.microsoftonline.com/YOUR_TENANT/v2.0
    clientId: YOUR_ENTRA_CLIENT_ID
  githubOAuth:
    clientId: YOUR_GITHUB_APP_CLIENT_ID
```

Enable **Device Flow** in the GitHub App settings. With the proxy enabled, the
daemon opens an Agentdesktop sign-in page with a copyable code and a link to
GitHub. GitHub opens in another tab; the Agentdesktop page automatically shows
success or failure when authorization finishes. The client ID is configurable; no App client secret is
needed. The App's permissions and the user's Copilot access must permit the
upstream requests. This flow currently targets GitHub.com.

The proxy sends `Authorization: Bearer <gateway identity token>` and
`x-llm-token: <GitHub access token>`. Incoming values for both are discarded on
this route (with `githubOAuth.source: request`, and on the pass-through route,
the client's own token is what goes into `x-llm-token`).
The GitHub access and refresh tokens are stored in the daemon's existing secret
store, separately for each App client ID. Expiring tokens refresh automatically,
including refresh-token rotation; expired/rejected refresh credentials trigger
device authorization again. Non-expiring App user tokens are also supported.
Request bodies remain untouched. The existing Claude credential-helper flow is
unchanged; the local proxy always uses the gateway identity in `Authorization`.

### GitHub Copilot: a runnable example

[`examples/copilot`](examples/copilot/README.md) runs Dex and Agentgateway
locally and walks through the Copilot CLI, VS Code on the gateway's models and
VS Code on GitHub's models, with what to check at each step (drift,
conflicts, removal) and the settings the GitHub organisation owner controls
([`examples/copilot/github-side.md`](examples/copilot/github-side.md)).

### Managed program: GitHub Copilot CLI

`programs.copilot` makes the daemon write the Copilot CLI's BYOK provider
registry so the CLI talks to the proxy's `/copilot-cli` route with client ID
`copilot-cli`; nothing is edited by hand. User mode only (the file lives in the
user's Copilot directory), and it needs `daemon.llmProxy.listen`, a configured
`llmGateway`, and `copilot-cli` in `allowedClientIds`:

```yaml
programs:
  copilot:
    models:
      gpt-4.1:                    # the name the CLI shows: --model agentdesktop/gpt-4.1
        wireModel: gpt-4.1-mini   # what is sent to the gateway (defaults to modelId, which defaults to the key)
      claude-haiku-4.5:
        provider: agentdesktop-anthropic
        wireModel: claude-haiku-4-5
```

The file is `providers.json` in `$COPILOT_HOME` (default `~/.copilot`), or the
path in `COPILOT_PROVIDERS_CONFIG` when set. The daemon reads those variables
from its own environment, which for a service-started daemon is not the
user's shell: if the CLI is pointed elsewhere by a shell profile, set
`daemon.copilot.config` in the local startup file to the same path. The daemon
adds two provider entries, `agentdesktop` (OpenAI-compatible, base URL
`http://<listen>/copilot-cli/v1`) and `agentdesktop-anthropic` (Anthropic,
base URL `http://<listen>/copilot-cli`), both carrying the pairing header,
plus one model entry per configured model (`id` is the map key, `provider`
and `modelId` are typed fields, other keys such as `wireModel` are passed
through to the CLI). Providers and
models the user added themselves are kept, including models of their own
under other providers with the same IDs. The two provider names and the
models under them belong to the daemon once it has written the file: it
replaces them on every apply, so an edit made by hand to one of them is
undone. Before the daemon has written the file, a user provider under one of
those names (without a pairing header), or a model under such a name, is a conflict:
the file is left alone and, as for every managed file, the daemon applies
nothing on the device until the conflict is resolved (a conflict present at
startup stops the daemon from starting, as for the other programs). If the
daemon's sidecar next to the file is gone, entries under the managed names
that carry a pairing header are replaced on the next apply, and those that
carry this daemon's own pairing value are removed when the program goes
away; entries with another pairing value are left alone. While the daemon runs
without the proxy it has no pairing of its own, so any pairing value counts
(only an agentdesktop daemon writes that header). The file is written
owner-only. The
daemon's sidecar next to it (`.providers.json.agentdesktop`, owner-only) keeps
a copy of the file as last written, including the user's own providers and
their `apiKey` values, until the next apply. Removing
`programs.copilot` or setting `useLlmGateway: false` takes the managed
entries out again (running without the proxy depends on
`llmGateway.whenProxyUnavailable`, see **Without the proxy**) and restores the user's file with
its previous mode (deleted only if the daemon created it and nothing else is
left).

Upgrade note: `programs.copilot` is a new field. Upgrade the controller first
(an older controller rejects the configuration), then the daemons (an older
daemon marks a pushed configuration that carries the field as failed); push
the program only to devices that run in user mode, since a system-mode daemon
fails the whole apply for the program it cannot manage.

Pick the model with `copilot --model agentdesktop/gpt-4.1` or the `model` key
in the CLI's `settings.json` (`/model` in the CLI); the daemon does not write
that key. There is no `--dry-run` preview for this file: the proxy cannot run
in one-shot mode, so `daemon.llmProxy.listen` is refused together with
`--once` or `--dry-run`, and without the listener the daemon has nothing to
point the CLI at. A running CLI session does not pick up a changed `providers.json`;
start a new one. Each device's `providers.json` is tied to that device's
pairing value, so after a re-enrollment the daemon rewrites it on the next
apply. The CLI updates itself into a per-user package cache, so discovery
reports the higher of the newest cached build and the `@github/copilot` npm
manifest next to the launcher; a standalone binary that has never updated
shows no version. The program cannot be applied with `--once`.

### Managed program: VS Code Copilot Chat on own models

`programs.vscode` makes the daemon write VS Code's custom language-model file
(`chatLanguageModels.json`, read by Copilot Chat's built-in **Custom
Endpoint** provider) so the model picker offers the configured models through
the proxy's `/vscode-copilot` route with client ID `vscode-copilot`. User mode
only; needs `daemon.llmProxy.listen`, a configured `llmGateway`, and
`vscode-copilot` (not the proxy's default `vscode`) in `allowedClientIds`:

```yaml
programs:
  vscode:
    copilotChat: ownModels          # or githubModels, see the next section
    models:
      gpt-4.1-mini:                 # the model name sent to the gateway
        name: GPT-4.1 mini (agentdesktop)   # picker label, defaults to "<id> (agentdesktop)"
        maxInputTokens: 128000
        maxOutputTokens: 16000
```

The file lives in the VS Code user profile directory: Linux
`~/.config/Code/User`, macOS `~/Library/Application Support/Code/User`,
Windows `<home>\AppData\Roaming\Code\User` (the daemon derives it from the
home directory, not from `APPDATA`); the local startup setting
`daemon.vscode.config` overrides it. Insiders and VSCodium profiles are not
managed.

The daemon writes one vendor entry named `agentdesktop` (`vendor:
customendpoint`, `apiType: chat-completions`) with one model per configured
entry: `id`, `name`, the `url` on the proxy, `toolCalling` (default true),
`vision` (default false), the token limits when set, and the pairing value in
`requestHeaders`; other keys are passed through. VS Code keeps the file's
`apiKey` in the OS keyring and does not send it reliably, so the placeholder
`apiKey: unused` stays and the header carries the pairing; no secret is
written.

Other vendor entries in the file are the user's and are kept. The
`agentdesktop` entry belongs to the daemon once it has written the file: it is
replaced as a whole on every apply (a hand edit, or a model added by hand
inside that entry, is undone) and removed by name on removal. Before the
first write, a user entry with that name and no pairing header is a conflict,
as for the Copilot CLI file. The file is written owner-only, plan reports
carry no content, there is no `--dry-run` preview and `--once` refuses the
program, and the upgrade note for `programs.copilot` applies (controller
first, then daemons, user-mode devices only).

VS Code reads the file at startup: restart it after an apply that changes the
file (first apply, model changes, re-pairing after a re-enrollment).
`chat.defaultModel` is not written by the daemon; set it by policy if a
default is wanted. The file must stay plain JSON: a file with comments or
trailing commas is reported as a conflict rather than rewritten without
them, and a conflict blocks every managed file on the device until it is
resolved (and stops the daemon at startup, as for the other programs); an
empty file is filled. If the daemon's sidecar next to the file is gone, an
`agentdesktop` entry carrying a pairing header is replaced on the next apply,
and one carrying this daemon's own pairing value is removed when the program
goes away (while the daemon runs without the proxy, one carrying any pairing
value). Pass-through
model keys are written as given, so a misspelt key reaches VS Code unchanged.
The daemon's sidecar next to the file (`.chatLanguageModels.json.agentdesktop`,
owner-only) keeps a copy of the file as last written, including the user's
own entries, until the next apply. Non-default VS Code profiles and
`XDG_CONFIG_HOME` are not considered, matching the MCP inventory.

### Managed program: VS Code Copilot Chat on GitHub's models through the gateway

With `copilotChat: githubModels`, VS Code keeps GitHub's own models and its own
Copilot sign-in, and the daemon routes Copilot Chat's traffic to GitHub through
the gateway. The daemon writes two keys into the VS Code user `settings.json`:
`github.copilot.advanced.debug.overrideCapiUrl`, pointing Copilot Chat's API
endpoint at the proxy's `/vscode-copilot-capi/<pairing>` route, and the two
entries `github.copilot.advanced.debug.overrideCapiUrl` and
`github.copilot.internal.capiUrl` in `settingsSync.ignoredSettings`, so
Settings Sync does not carry the override to other machines. The managed
`chatLanguageModels.json` entry is removed under this value; `models` must be
empty. Needs `llmGateway.proxyUrl` (a gateway route that forwards to GitHub with
the client's own token, see the example below), `daemon.llmProxy.listen`, user
mode, and `vscode-copilot` in `allowedClientIds`:

```yaml
llmGateway:
  url: https://gateway.example
  proxyUrl: https://gateway.example/copilot-proxy
  authentication:
    type: controllerJwt
    audience: agentgateway
    allowedClientIds: [vscode-copilot]
programs:
  vscode:
    copilotChat: githubModels
```

VS Code sends its Copilot session token (`tid=...`) as the bearer token on chat
requests and the raw GitHub OAuth token (`gho_...`) on `/agents/*`; the proxy
moves either into `x-llm-token`, puts the gateway identity into `Authorization`
and forwards to `proxyUrl`. The pairing value travels in the URL path on this
route, because VS Code sends these requests itself and has no setting that
adds a header to them; the segment is checked in constant time and removed
before forwarding, and appears in no log or plan report. Copilot Chat's health
check, `GET /_ping` every few seconds, carries no credential and is forwarded
without `x-llm-token`. Auto and agent mode open a WebSocket (`GET /responses`)
that the proxy tunnels: the gateway identity is checked once, at the upgrade,
and the tunnel stays open until either side closes it or the gateway
credential it was opened with expires (its own expiry, typically the
controller JWT's; a re-enrollment or logout does not cut an open
conversation). With the controller's default `gatewayJwt.lifetime` of 5
minutes, and a credential that may have been cached for up to 60 s, a tunnel
is closed after 4 to 5 minutes, also in the middle of a turn; whether VS Code
then reconnects without the user noticing has not been verified. A longer
lifetime lengthens the tunnel and the revocation window together. Everything else VS Code sends goes to the gateway and on to
GitHub unchanged, including its `Copilot-Session-Token` (the Auto session
token) and its machine and device ids; gateway access logs that record request
headers see them. Quota headers from GitHub pass through, so VS Code's usage
display keeps working.

The file lives in the VS Code user profile directory next to
`chatLanguageModels.json` (Linux `~/.config/Code/User/settings.json`); the
local startup setting `daemon.vscode.settings` overrides it. The daemon adds
its two keys and keeps every other setting; user entries in
`settingsSync.ignoredSettings` are kept, ours are added by value. A user's own
`overrideCapiUrl` is overwritten while the program is active and restored on
removal; `github.copilot.internal.capiUrl` is the newer alias of the same
setting and is only added to the ignore list, not written. The file is written
owner-only (an existing world-readable file is tightened, since the URL
carries the pairing) and removal keeps the mode it finds; the sidecar is
`.settings.json.agentdesktop` (owner-only, tightened the same way). VS Code
itself saves the file with its own
default mode (664 with a new inode when a setting is changed in the UI), so the
URL is readable to the group and others until the daemon's next apply
tightens it again (a config push, a daemon restart, a reconnect to the
controller, or the reconcile tick when `daemon.reconcileInterval` is set); an unchanged file
looser than 0600 is tightened on the next apply without being rewritten
otherwise. The override key is the daemon's while the program is active: a
hand edit of the URL is replaced on the next apply and is not kept as the
user's value on removal (only a value the key had before the first apply
comes back).

The daemon edits the file in place: the override and the two ignore entries
are the only text it changes (new properties go at the top of the object),
and comments, trailing commas, key order, indentation, line endings and a
leading byte-order mark stay as they are; removal takes out exactly what the apply added, so a file the
daemon only added keys to returns to its earlier content. Exceptions: a
file written on a single line (`{ "a": 1 }`) is expanded to one property per
line when keys are added and stays expanded after removal, an empty object
written over several lines comes back as `{}`, and a file that holds only
comments keeps them and gains `{}`. VS Code itself always writes one property
per line. The sidecar holds no
copy of the file, only the override's earlier value and which ignore entries
the daemon added. A sidecar the daemon cannot read (not JSON, or not a state
it knows) fails the apply like a conflict: every managed file on the device
stays untouched, also while `programs.vscode` is not configured (removal reads
the sidecar too), and the daemon does not start; without it the override's
earlier value could not be restored. Fix the sidecar, or delete it to go on
without it (the daemon then treats an override pointing at its own loopback
route as its own, and a value it replaced earlier is not restored). A
conflict (the file is not valid VS Code JSONC, meaning
anything beyond comments and trailing commas such as a missing comma or a
single-quoted string; the top level is not an object;
`settingsSync.ignoredSettings` is not an array; or a managed key appears twice)
leaves the file untouched and blocks every managed file on the device until it
is resolved (and stops the daemon at startup); fix the file in VS Code and
re-apply (with `daemon.reconcileInterval` set, the next tick applies it). Removal (program
absent, `ownModels`, `useLlmGateway: false`, no gateway, or no `proxyUrl`)
takes the key and the two entries out and deletes the file only if the daemon
created it. Without the proxy, `llmGateway.whenProxyUnavailable` decides (see
**Without the proxy** above): the default keeps the override, so Copilot Chat
fails instead of reaching GitHub directly. Restart VS Code after an apply that changes
the file (first apply, re-pairing after a re-enrollment). There is no
`--dry-run` preview: a dry run has no proxy, so it lists nothing for this file
under `failClosed` and the removal under `failOpen`; `--once`
refuses the program.

Caveats. `github.copilot.advanced.debug.overrideCapiUrl` is an undocumented
setting of the Copilot Chat extension; if a VS Code release drops it, the
fallback is VS Code's HTTP proxy setting with the gateway as the proxy, which
this program does not manage. While the daemon is not running, the override
stays in `settings.json` and VS Code keeps sending its requests to the
loopback port: they fail, and they carry the user's Copilot session token
(`tid=`), the GitHub OAuth token (`gho_`, on `/agents/*`) and the pairing
value, so another local user who binds that port in the meantime receives
them. Use the program on devices with a single VS Code user, stop VS Code (or
switch the program to `ownModels` and let the daemon apply it) before stopping
or removing the daemon, and delete the key by hand if the daemon is removed
with the override in place: Copilot Chat fails until then. Which of GitHub's
models the picker offers is decided by the organisation's Copilot policy, not
by the daemon.

Upgrade note: `copilotChat: githubModels` (which requires the existing
`llmGateway.proxyUrl`) and `daemon.vscode.settings` are new. Upgrade the
controller first, then the daemons, then push the value; an older controller
rejects the value.

A gateway route for `proxyUrl` (Solo Enterprise for AgentGateway standalone),
verified with Business seats against `api.business.githubcopilot.com`; other
plans use another host, which a signed-in VS Code shows in its Copilot Chat log
(the `_ping` requests), so take it from there before writing the route. The
route validates the controller JWT, restores the client's token as the bearer
for GitHub and forwards. The backend must speak HTTP/1.1 to GitHub (`alpn`):
with the default ALPN, GitHub answers the forwarded upgrade with `400
websocket: the client is not using the websocket protocol` and VS Code falls
back to plain `POST /responses` (turns still answer, without the WebSocket).
Its `requestTimeout` bounds request/response exchanges; an established
WebSocket tunnel is not cut by it.

```yaml
routes:
- name: copilot-proxy
  gateways: gateway
  matches:
  - path:
      pathPrefix: /copilot-proxy
  policies:
    jwtAuth:
      mode: strict
      issuer: agentdesktop-controller
      audiences: [agentgateway]
      jwks:
        url: https://<controller>:8444/.well-known/jwks.json  # gatewayListener
    urlRewrite:
      authority:
        full: api.business.githubcopilot.com
      path:
        prefix: /
    timeout:
      requestTimeout: 120s
  backends:
  - host: api.business.githubcopilot.com:443
    policies:
      backendTLS:
        alpn: [http/1.1]   # the WebSocket upgrade cannot travel over HTTP/2
      backendAuth:
        passthrough: {}
      transformations:
        request:
          set:
            authorization: '"Bearer " + request.headers["x-llm-token"]'
          remove:
          - x-llm-token
```

This route is a pass-through, not an LLM route, so requests on it have no
token or cost records; see [Token and cost usage](#token-and-cost-usage).

## Periodic re-apply (opt-in)

The daemon applies its configuration at startup and whenever the controller
pushes one; a controller-managed device also re-applies the controller's
configuration on every reconnect, which happens at least once per OIDC
access-token lifetime. To repair drift between those points, set an interval
in the local configuration:

```yaml
daemon:
  reconcileInterval: 5m
```

Every interval the daemon re-applies the current configuration (the local
file, or the last configuration the controller pushed). A managed file that
was deleted or edited by hand comes back, a file whose mode was loosened is
tightened, and a conflict that was fixed is applied. Nothing is written when
nothing changed, and a tick reports to the controller and logs its outcome lines only when the outcome changed; a provider warning that explains a conflict (for example the file it refuses to change) repeats with every apply until the conflict is fixed. Deleting a managed file is then no longer a way to opt out:
switch the program off in the configuration, [opt out of
it](#user-choice-of-managed-programs-opt-in) where the configuration allows
that, or stop the daemon instead. The
tick cannot start a local LLM proxy that was not running when the daemon
started (restart the daemon for that). Unset means no periodic re-apply; zero
and more than 30 days are rejected. The interval is read at startup only. After a
logout from the controller the tick stops re-applying (the managed files stay
until the next configuration). A controller configuration whose apply failed
is saved as the one to restore once a tick applies it; if the device loses the
connection before that and restarts offline, it restores the previous saved
configuration until the controller pushes again.

Any apply (tick or not) leaves a managed file alone when it already holds the
planned bytes, and rewrites it with the same bytes when its mode grants more
than the daemon writes: for example a Claude Code user `settings.json` at
0664 becomes 0644, a Copilot CLI `providers.json` at 0644 becomes 0600.

## User choice of managed programs (opt-in)

By default every program under `programs` is managed. To let device users opt
out of all of them, or choose the ones to manage, allow it in the
configuration (the local file, or the configuration the controller pushes):

```yaml
programSelection:
  allowUserChoice: true
```

On the device:

```bash
agentdesktop programs                        # configured programs and their state
agentdesktop programs set none               # opt out of every program
agentdesktop programs set claude-code codex  # manage only these
agentdesktop programs set all                # manage every configured program again
```

With `all` (the default), programs added to the configuration later are
managed too; with `none` or a list, a program added later stays unmanaged
until the user chooses it. For each program left out, the daemon removes the
settings it wrote (gateway routing, credential helper, telemetry hooks and
sandbox settings included), as it does when the program is removed from the
configuration, and it re-applies right away. Once every program that uses the
LLM gateway is left out, and no local LLM proxy is running, the daemon starts
no gateway sign-in on its own. Discovery is unaffected: tools a user opted out
of are still inventoried.

The choice is stored in the daemon's state directory (`program-choice.json`)
and belongs to the daemon, not to an OS user: with a system daemon, a choice
made by any user who can reach the daemon socket applies to the whole machine.
While `allowUserChoice` is off, `agentdesktop programs set` is refused and a
stored choice is kept but ignored, so turning the setting off manages every
program again and turning it back on restores the user's choice. A daemon that
predates `programSelection` rejects a configuration that contains it: upgrade
devices before setting it in the configuration the controller pushes.

## Limit the controller's gateway origins (opt-in)

By default a controller-managed device applies whatever LLM gateway the
controller pushes. To keep prompts on gateways you approve even if the
controller is compromised, list the allowed origins in the local
configuration file, which the controller cannot change:

```yaml
daemon:
  controllerLimits:
    allowedGatewayOrigins:
      - https://gateway.example.com
      - https://login.example.com   # the OIDC issuer, with authentication.type: oidc
```

The origins of `llmGateway.url`, `llmGateway.proxyUrl` and the OIDC `issuer`
must each be in the list. Paths may change freely. A pushed configuration
outside the list is not applied: the device keeps the last configuration it
accepted and reports the push as **Rejected**, with the reason, on the
controller's device page (an older controller shows it as not reported). The
page keeps listing the programs of the configuration still in effect.

The list is read when the daemon starts. If the saved controller configuration
is outside a newly installed list, the daemon applies the local configuration
instead, which removes the tool settings it wrote, and reports **Rejected**
once the controller pushes the same configuration again. The saved
configuration stays on disk, so reverting the list and restarting the daemon
restores it. The check does not cover URLs in programs' free-form settings,
such as Claude Code `env`. See the
[control-plane threat model](docs/threat-model.md).

To try it, the [controller limits lab](examples/controller-limits/README.md)
runs a controller and a device in Docker and walks through both cases.

Roll out in this order: upgrade the controller, then the daemons, then install
the list. A daemon that predates `controllerLimits` fails to load a local
configuration that contains it, and does not start.

## Start locally, grow into a fleet

Agentdesktop uses the same daemon and tool-native configuration model at every
stage.

| Standalone | Controller-managed |
| --- | --- |
| Read policy from local YAML, discover and configure tools on one workstation, and authenticate the user directly to a compatible LLM gateway. No controller or device identity is required. | Centrally inventory a fleet, distribute versioned configuration, enroll users and devices, report reconciliation status, and issue short-lived gateway credentials. |
| [Run the standalone quickstart](https://agentdesktop.dev/docs/getting-started/standalone/) | [Run the managed quickstart](https://agentdesktop.dev/docs/getting-started/managed/) |

![Agentdesktop controller device inventory](images/controller-ui.png)

The controller has three listeners, each configured with `listen` and
`limits`: `fleetListener` for devices, `adminListener` for the management UI
and API, and `gatewayListener` for LLM gateways. Each listener's `limits` caps
its open connections (`maxConnections`, `connectionsPerAddress`).

Set `metricsListener.listen` to add a fourth, which serves the controller's
metrics at `GET /metrics` in the Prometheus text format over plain HTTP.
`agentdesktop_connections` is the number of connections open on each listener,
to compare with its `maxConnections`. `agentdesktop_limit_hits_total` counts
each time a limit acts, labeled by listener (`agentdesktop_listener`: `fleet`,
`admin`, `gateway` or `metrics`), limit (`agentdesktop_limit_name`) and outcome
(`agentdesktop_limit_outcome`). No label names a client address or device.
Every series a listener can record is served from startup, at 0.

| Limit | Listeners | Outcome | Counts |
| --- | --- | --- | --- |
| `max_connections` | all | `evicted`, `rejected` | A new connection at `limits.maxConnections`: the longest-idle connection closed to admit it, or the new one closed when none is idle |
| `connections_per_address` | all | `evicted`, `rejected` | The same at `limits.connectionsPerAddress`, among the address's own connections |
| `first_request` | all | `timed_out` | A connection closed for making no request within 20 s |
| `idle_connection` | all | `timed_out` | A connection closed after 120 s without a request in progress |
| `enrollment_rate` | fleet | `rejected` | An enrollment request over its address's `enrollmentBurst` and `enrollmentRefill` |
| `enrollment_in_flight` | fleet | `rejected` | An enrollment request refused with `enrollmentInFlight` requests already in progress |
| `stream_open_rate` | fleet | `rejected` | A `Connect` stream refused because its device opens them too often |
| `renewal_rate` | fleet | `rejected` | A `RenewDeviceCertificate` refused because its device renews too often (5 in a burst, then one an hour) |
| `device_message_rate` | fleet | `throttled` | A device message held back by `deviceMessageBurst` and `deviceMessageRefill`: the device had sent it before its budget refilled |
| `device_telemetry_rate` | fleet | `dropped` | A telemetry event dropped because its device is over `telemetry.deviceRateLimit` |
| `max_message_bytes` | fleet | `rejected` | A device message over `maxMessageBytes` |
| `unauthenticated_message_bytes` | fleet | `rejected` | A request over 64 KiB from a caller without a device certificate, such as enrollment |
| `request_timeout` | fleet | `timed_out` | A request whose handler took over 30 s to respond |
| `connect_response_buffer` | fleet | `closed` | A `Connect` stream closed because its device stopped reading it |

TLS handshake timeouts, the HTTP/2 limits that the server library enforces
itself (streams per connection, protocol-error resets, keepalive PINGs), a
message from the controller over `maxMessageBytes`, and a held-back device
message larger than the 1 MiB HTTP/2 stream window are not counted.

The same endpoint serves fleet health, recorded on the same meter:

| Instrument | Prometheus name | Kind | Attributes |
| --- | --- | --- | --- |
| `agentdesktop.devices` | `agentdesktop_devices` | up-down counter | `os.type`, `agentdesktop.agent.version`, `agentdesktop.device.config.state`, `agentdesktop.device.last_seen` |
| `agentdesktop.config.revision` | `agentdesktop_config_revision` | gauge | none |
| `agentdesktop.inventory.items` | `agentdesktop_inventory_items` | up-down counter | `agentdesktop.inventory.kind` (`mcp_server`, `skill`) |
| `agentdesktop.devices.stale_discovery` | `agentdesktop_devices_stale_discovery` | up-down counter | none |
| `agentdesktop.device.streams` | `agentdesktop_device_streams` | up-down counter | none |
| `agentdesktop.device.messages` | `agentdesktop_device_messages_total` | counter | `agentdesktop.device.message.type`; `error.type` when storing the message failed |
| `agentdesktop.telemetry.events` | `agentdesktop_telemetry_events_total` | counter | `event.name` (`session.new`, `tool.use`) |

Device and inventory counts are additive across attribute sets, so they are
up-down counters: over OTLP a backend sums them. Prometheus exposes them as
gauges.

Attribute values are a fixed set; nothing a device sends is recorded as it is.
`os.type` is `darwin`, `linux`, `windows` or `unknown`. The agent version is
kept only when it is `MAJOR.MINOR.PATCH` with an optional short pre-release, and
is `unknown` otherwise. `agentdesktop.device.config.state` is `applied`,
`failed` or `unreported`, and `agentdesktop.device.last_seen` is `online` (seen
in the last 90 seconds, as in the management UI), `1h`, `24h`, `older` or
`never`. Hostnames, users, device IDs and tool or MCP server names are never
recorded.

`agentdesktop_devices_stale_discovery` counts the devices whose last inventory
reports a program as stale: its discovery failed, took over 60 seconds, or was
still running from an earlier scan. That program's part of the device's
inventory is from an earlier scan; the device page in the management UI names
the program, how old its inventory is, and why.

The device and inventory counts and the configuration revision come from the
database, which the controller reads every 30 seconds, not on each scrape. If
that read fails or takes longer than 20 seconds, they are left out of the scrape
until it succeeds again; the counters are still served. The counters and the
stream count live in memory and start from zero when the controller restarts.

Every replica reads the same database, so each reports the same
`agentdesktop_devices`, `agentdesktop_config_revision`,
`agentdesktop_inventory_items` and `agentdesktop_devices_stale_discovery`.
Average those across replicas, then sum:

```promql
sum by (os_type) (avg without (instance, pod) (agentdesktop_devices))
```

`agentdesktop_device_streams` and the two counters are per replica, so sum them
directly.

To push the metrics over OTLP as well, set the standard OpenTelemetry variables
on the controller, for example
`OTEL_EXPORTER_OTLP_ENDPOINT=http://collector:4317`. Push is on only when
`OTEL_EXPORTER_OTLP_ENDPOINT` or `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` is set;
`OTEL_METRICS_EXPORTER=none` or `OTEL_SDK_DISABLED=true` turn it off. It works
with or without `metricsListener`.

- **gRPC only.** Any other `OTEL_EXPORTER_OTLP_PROTOCOL` (or
  `..._METRICS_PROTOCOL`) value, such as `http/protobuf`, stops the controller
  at startup with an error naming the variable.
- **Plaintext or TLS.** An `http://` endpoint is plaintext; `https://` uses TLS
  and trusts the platform's root certificates and Mozilla's embedded roots, so
  it works in an image without a CA bundle. For a collector behind a private CA,
  point `OTEL_EXPORTER_OTLP_CERTIFICATE` (or `..._METRICS_CERTIFICATE`) at the
  CA's PEM file; an unreadable file stops the controller at startup.
- **Failures are logged.** An export that fails (an untrusted certificate, an
  unreachable collector) is logged; it never affects the fleet API.
- Headers, timeout and compression use the standard `OTEL_EXPORTER_OTLP_*`
  variables. `OTEL_SERVICE_NAME` and `OTEL_RESOURCE_ATTRIBUTES` set the
  resource, which defaults to `service.name=agentdesktop-controller` and
  carries `service.version`; `OTEL_SERVICE_NAME` wins over both.

The controller management UI/API accepts unauthenticated access only on a
loopback `adminListener.listen` address (default `127.0.0.1:8080`), and rejects
cross-site browser mutations and non-loopback `Host` headers. Reach it remotely
through an SSH tunnel. Remote management (`adminListener.access.mode: authenticated`)
requires a controller build with a compiled-in authentication provider; the
standard executable rejects it at startup. Device enrollment is configured separately.
LLM gateways need the controller's JWKS (`/.well-known/jwks.json`) to verify
the JWTs it issues. Only the gateway listener (`gatewayListener`, default
`127.0.0.1:8444`) serves it; the fleet and management listeners do not. A
NetworkPolicy or firewall can allow gateways that one port and block the
management API, so a compromised gateway cannot read the device inventory or
delete devices. A gateway that exports usage to the controller also needs the
fleet port. Set `gatewayListener.tls: true` unless gateways reach the listener
over loopback or a trusted network: whoever can change the keys a gateway
fetches can forge credentials it accepts.
See the [controller configuration schema](schema/controller-config.md).

Upgrade note: the fleet and management listeners no longer serve the JWKS, and
the fleet listener no longer accepts HTTP/1. Point each gateway's JWKS URL at
the gateway listener (with the Helm chart, the `<release>-gateway` Service)
before upgrading the controller, or its controller-issued credentials are
rejected until you do. In the controller configuration, `fleetListen` is now
`fleetListener.listen` and `adminListen` is now `adminListener.listen`; the old
keys are rejected.

### Management audit log

The controller records every management mutation and every permission denial
for an authenticated caller. Requests refused before a caller is known are not
recorded: missing or invalid credentials, and requests the router rejects for
their `Host` or `Origin`. Each record has the actor (credential kind, issuer,
subject and, when the identity provider supplies them, email and name), the
action (a permission name such as `devices.delete`), the target, the outcome,
the time, and the request: method, path, peer address, `User-Agent`, and
`X-Forwarded-For` as received. Values that can come from the request are cut to
a fixed length: target IDs and names to 256 characters, the path to 2048 and
headers to 512. A mutation produces two records:

- `action.attempted` is written to stdout before the handler acts. If it cannot
  be written, the request fails with `503 audit_unavailable` and nothing
  changes; a `failed` completion with reason `audit_unavailable` is then stored
  in the table, so the Audit page shows the refusal. The attempt is not stored
  in the table, since the completion is stored with the change itself, so its
  line has no `seq`.
- `action.completed` carries the outcome. It is stored in the same database
  transaction as the change, so the table never shows a change without its
  completion. Once the attempt is written, the change and its completion finish
  even if the request times out or the client disconnects, so an attempt is not
  left without its completion. If the change or its completion cannot be
  stored, the change rolls back and a `failed` completion is recorded on its
  own.

Handlers make every change with `Context::mutate`, which checks the permission,
writes the attempt and commits the change with its completion.
`Context::require` is for reads and refuses a mutating permission with
`500 unaudited_mutation`. A mutating request that succeeds or fails with a
server error without going through `Context::mutate` is recorded with outcome
`unaudited` and the HTTP status. Allowed reads are not recorded. Compiled-in
authentication providers record their own sign-in, sign-out and
reauthentication events through `audit::AuditLog`.

The device-facing fleet API records:

- `action.attempted` and `action.completed` with action `devices.enroll`: a
  device enrolled. The actor is the signed-in user, or for a token enrollment
  the token (kind `enrollment_token`, its issuer and ID). The target is the new
  device, with the hostname it reported. The device is admitted only after the
  attempt is recorded; if it cannot be, the daemon gets `unavailable`. A retry
  answered from the enrollment receipt records nothing.
- `device.enrollment_denied`: an enrollment was refused after the user's ID
  token was verified. The reason is `nonce_mismatch`, `nonce_missing`,
  `access_token_rejected`, `token_subject_mismatch` or
  `invalid_certificate_request`. Earlier failures, rejected enrollment tokens
  and an unavailable identity provider are not recorded: the first two name
  nobody verified and anyone can cause them on the public fleet API, and an
  outage rejects nothing.
- `action.attempted` and `action.completed` with action
  `devices.renew_certificate`: a device renewed its certificate. The actor has
  kind `device` and the device ID as subject, and the target is the same
  device. The certificate is returned only after the completion is stored; it
  fails closed like enrollment.

Records are written to two places:

- **Stdout**, one JSON object per line, synchronously and separately from
  operational logs (`LOG_FORMAT` does not affect them). Route lines whose
  `schema` is `agentdesktop.audit.v1` to your SIEM with the cluster's log
  shipper. A write that is not done within 5 seconds fails, so if stdout
  stalls (nothing reads it), mutations are refused with `audit_unavailable`.
  Once 1024 lines are waiting, or 256 audit writes are in progress, further
  ones are refused at once.
- **The `admin_audit_events` table**, shown on the controller's Audit page
  (`GET /api/v1/audit?before=<seq>&limit=<n>`, permission `audit.read`). The
  table is append-only: triggers reject `UPDATE` and `DELETE` (and `TRUNCATE` on
  PostgreSQL, and on SQLite an insert that would replace a row), and the
  controller never prunes it.

A record that cannot be stored in the table is still written to stdout, without
a `seq`.

Without a SIEM, set `audit.stream: none` in the controller configuration (Helm:
`audit.stream`). Records are then only stored in the table and
`action.attempted` is not recorded. Neither the stream nor its limits can then
refuse a request; a change still rolls back if its completion cannot be stored
in the table.

Each stdout line also carries `stream: { "id": ..., "seq": ... }`. Every
controller process picks a random stream `id` at startup and numbers its lines
1, 2, 3, ... in the order it writes them. A number is used up even when its line
fails to write, so a gap within one stream means a line was lost on the way to
the SIEM; alert on such gaps in the SIEM. A restart starts a new stream at 1.
The record's own `seq` orders the Audit page and may have gaps, so it says
nothing about missing events. On PostgreSQL, an event whose transaction commits
after a later one may be missed while paging back through the Audit page;
reloading the page shows it.

Someone with database access can drop the triggers and edit the table, so treat
the SIEM as the record of truth. On PostgreSQL, also revoke `UPDATE`, `DELETE`
and `TRUNCATE` on `admin_audit_events` from roles that do not need them.

### Configuration assignments

The controller can send different devices different daemon configurations: a pilot ring before the whole fleet, one policy per team, or
an exception for one device. Each configuration is a complete document; the
controller picks one per device and merges nothing. In database mode they are
edited on the Configuration page (see [below](#assignments-in-database-mode)).
In file mode, point `daemonConfig.assignmentsPath` at a YAML file next to `daemonConfig.path`:

```yaml
# controller.yaml
daemonConfig:
  path: daemon.yaml              # devices that match no assignment get this one
  revision: 13
  assignmentsPath: assignments.yaml
```

```yaml
# assignments.yaml: the first match wins
assignments:
  - name: build-mac-01           # one device with its own policy
    match: device.hostname == "build-mac-01"
    path: devices/build-mac-01.yaml
  - name: engineering-next       # the next engineering policy, on pilot devices
    match: >-
      device.labels.?department.orValue("") in ["Engineering", "Platform"]
      && device.labels.?ring.orValue("") == "pilot"
    path: groups/engineering.next.yaml
  - name: engineering
    match: '"engineering" in user.claims.?groups.orValue([])'
    path: groups/engineering.yaml
  - name: next                   # the next default policy, on 10% of devices
    match: device.bucket < 10
    path: daemon.next.yaml
```

Each `match` is a [CEL](https://cel.dev) expression over two variables:

| Variable | Contents |
| --- | --- |
| `device.id` | The device ID from the device certificate |
| `device.hostname`, `device.os`, `device.architecture`, `device.agentVersion` | From the device's `Hello` |
| `device.labels` | `controller.labels` from the daemon's local configuration file, as sent in `Hello` |
| `device.claims` | The claims of the enrollment token the device enrolled with; empty for a device enrolled by a user |
| `device.bucket` | A stable number from 0 to 99 derived from the device ID, for percentage rollouts: a device in `device.bucket < 10` stays in at `< 20` |
| `user.issuer`, `user.subject` | The user who enrolled the device, or who is signed in on a token-enrolled device; absent without a user |
| `user.claims` | That user's ID token claims, as verified at enrollment or sign-in; empty without a user |

A device gets the configuration of the first assignment whose expression is
`true`, and `daemonConfig.path` (named `default`) when none is. An expression
that reads a key the device does not have fails, and a failed expression does
not match; use `has(...)` or optional access (`.?key.orValue(...)`) to choose
another outcome. A field `device` or `user` does not have (`device.hostnme`)
is rejected when the file is loaded, and any other failure, such as a
misspelled function or adding an int to a uint claim, or a result that is not
a boolean, is logged as a warning once per load. Hostnames, labels and token claims are only as trustworthy as
their source (see [What the controller knows about a device](docs/device-identity.md#what-the-controller-knows-about-a-device)):
do not use one that users can change to relax policy.

Names are 1 to 63 letters, digits, `.`, `_` or `-`, unique, and not `default`.
Paths are resolved from the assignments file's directory. The controller
watches the assignments file and every configuration it names; on any change
it loads and validates all of them again, and keeps serving the last good set
when one fails (the error shows on the Configuration page, as for
`daemon.yaml`). The files are also loaded again every 15 seconds, so a
configuration named before its directory exists, or a change the watcher
missed (a directory replaced by another, a symlink into an unwatched
directory), is picked up within that time. An empty file, or `assignments:`
with nothing under it, has no assignments: every device gets the default.
Every
configuration is sent under `daemonConfig.revision`, so the device list
compares revisions as before.

The controller sends a device its configuration after the device's `Hello`,
and sends it again only when the configuration assigned to it changes: after a
change to that document or to the assignments, a new `Hello`, or a sign-in or
sign-out on the device. A sign-in handled by another controller replica is
seen within 5 minutes. The device list and the device page show the name of
the configuration last sent to each device. An LLM gateway credential follows
the gateway settings of the configuration assigned to the device when it is
issued, from the device's last `Hello` and its current user.

Widening a rollout, promoting it (the candidate becomes the stable document
and its assignment is removed) and rolling it back (the assignment is removed)
are all edits of these files, or of the draft in database mode.

#### Assignments in database mode

With `daemonConfig.database`, the default configuration, the named ones, their
selectors and their order are stored together as one revision. The
Configuration page lists them in order and edits them as one draft; a save
validates all of them, publishes them under the next revision, and is refused
if another revision was saved in the meantime. History shows and restores
whole sets. `daemonConfig.database.seedPath` seeds only the default
configuration.

The management API has two ways to save:

| Request | Changes | Permission checked |
| --- | --- | --- |
| `PUT /api/v1/daemon-config` with `base_revision`, `yaml` and `assignments` (a list of `name`, `match` and `yaml`) | Everything. Without `assignments`, those of `base_revision` are kept; `[]` removes them, `null` is refused | `daemon-config.update` on no particular resource |
| `PUT /api/v1/daemon-config/configs/{name}` with `base_revision` and `yaml` | The document of one configuration (`default` for the default one), not its name, selector or place | `daemon-config.update` on the resource `{name}` |

`GET /api/v1/daemon-config/configs/{name}` returns one configuration and checks
`daemon-config.read` on `{name}`; a save by name returns only that
configuration too. The Configuration page saves by name when only one document
changed, so the audit log names it. A revision holds at most 256 KiB per
configuration and 1 MiB in total, and has to fit in a 2 MiB request as JSON.

Upgrade every controller replica before adding the first assignment: an older
replica sends every device the default configuration, and drops the
assignments from a revision saved through it.

### Configuration status

Each apply reports the outcome for every managed program, next to the
device-wide state. The device page in the controller lists them under
"Managed programs" (`GET /api/v1/devices/{id}` returns them as `programs`):

| State | Meaning |
| --- | --- |
| `applied` | The program is configured and its files were changed. |
| `unchanged` | The program is configured and nothing needed to change. |
| `removed` | The program is no longer configured and its managed content was removed. |
| `conflict` | A managed file holds configuration the daemon will not overwrite; the detail names the file. |
| `inactive` | The daemon's mode cannot manage the program, so its files are untouched and the detail names the required mode. Also used when the program uses the LLM gateway but the local LLM proxy is not running (see `llmProxy.error` in daemon-info): its entries were left pointing at the loopback port (`whenProxyUnavailable: failClosed`, the default; the detail says when no entries were in place, so the tool keeps its own settings) or removed (`failOpen`). |
| `blocked` | The program had changes, but none were written because another program conflicted or failed; the detail names that program. |
| `opted_out` | The program is configured, but the device user [opted out of it](#user-choice-of-managed-programs-opt-in); its managed content was removed. An older controller shows this as `unspecified`. |
| `failed` | Planning or writing this program failed; the detail carries the error. |

When several apply, the first in the list `failed`, `conflict`, `blocked`,
`inactive`, `opted_out`, `applied`/`removed`, `unchanged` is shown. An apply is all or
nothing across programs: one conflict or failure means no file is written for
any program, which is what `blocked` makes visible. Programs that are not
configured and have nothing to clean up, and discovery-only tools, are not
listed. After each push and startup apply the daemon logs one `program
configuration outcome` line (`program`, `state`, `detail`) per program that is
not `applied` or `unchanged`; a reconcile tick logs and reports only when the
outcome changed. A daemon restart reports again, because the controller re-sends
the configuration on every connection; the files are already written by the
startup apply of the saved configuration at that point, so the report after a
restart usually says `unchanged` (the startup apply's outcome lines for programs
that are not `applied` or `unchanged` are in the daemon log). If the controller
rejects a report (an agent outside the reporting limits), it keeps the device
status and the last accepted program rows; rows from an earlier revision show
that revision on the device page. Agents and controllers can be upgraded
in either order: an older agent shows as "Per-program status is not reported
by this agent version", and an older controller ignores the new fields. The
controller's database migration is one-way: once this controller has run, an
older controller refuses the same database, so roll back from a database
backup taken before the upgrade.

A configuration the device's [local limits](#limit-the-controllers-gateway-origins-opt-in)
refuse shows as **Rejected**. Nothing from it is applied, so the device
reports the programs of the configuration still in effect, from its last
apply, and the device page says the revision was not applied.

## Token and cost usage

A controller can record the tokens and cost of the LLM requests that
agentgateway proxies for enrolled devices. agentgateway (v1.6 or later) exports one OTLP log record per request to the controller's fleet API; the controller keeps the LLM requests and drops the rest. The controller UI shows usage across the fleet under **Usage**, by user, device, tool, model, and provider, and per device on the device page. The desktop app shows **Usage** for the device it runs on.

Turn collection on in the controller configuration with a token of at least 32
characters (for example `openssl rand -hex 32`):

```yaml
usage:
  tokenFile: /etc/agentdesktop/usage-token
```

Then send agentgateway's access log to the fleet API with that token. `root`
is the CA that signed the controller's TLS certificate. The added fields carry
the user, device, and tool from the controller JWT. The billing expression below
recognizes Claude and Codex composite subscription credentials with either controller-JWT
or OIDC gateway authentication. You can also use the controller JWT's
`billing` claim when available. Usage without the added identity fields is shown
as unknown.

```yaml
frontendPolicies:
  accessLog:
    otlp:
      host: https://controller.example.com:8443
      policies:
        backendTLS:
          root: /etc/agentgateway/controller-ca.pem
        backendAuth:
          key:
            value: $AGENTDESKTOP_USAGE_TOKEN
      fields:
        add:
          agentdesktop.subject: jwt.sub
          agentdesktop.device: jwt.act.sub
          agentdesktop.client: jwt.client_id
          agentdesktop.billing: >-
            request.headers["authorization"].startsWith("Bearer agentdesktop:")
              ? "subscription"
              : "api"
```

- **Cost** is the price agentgateway's model catalog gives each request.
  Requests to models without a catalog price count toward tokens but not
  cost, and the UI says how many there were.
- **Subscription (API rates)** is what requests billed to a Claude
  or Codex ChatGPT subscription (`auth: subscription`) would have cost at API
  rates, when the gateway exports priced token usage for those requests. It is
  shown on its own and never added to cost. The controller marks the
  credentials it issues for such requests with a `billing: subscription`
  claim; daemons older than the controller's usage support don't ask for the
  mark, so their subscription requests count as cost.
- **Not metered:** VS Code with `copilotChat: githubModels` reaches GitHub
  through the gateway's pass-through route, which is not an LLM route, so its
  requests leave no usage records. The desktop app says so when the program is
  configured that way. Codex's subscription example instead uses the LLM
  pipeline, which extracts token usage; configure the gateway's usage exporter
  to include it in Agentdesktop totals. The dedicated example listener marks
  its access logs as subscription-billed rather than organization API-key cost.
- Hourly totals are kept for 90 days and daily totals for 13 months.
  agentgateway does not retry an export, so requests made while the controller
  is unreachable are not counted. Usage stays after a device is deleted.
- `GET /api/v1/usage` on the admin listener returns the data behind the UI:
  `range` is `24h`, `7d` (default), `30d`, or `90d`; `by` lists breakdowns
  (`user`, `device`, `tool`, `provider`, `model`); the same names filter by
  value (`?device=<id>`).

### In standalone mode

A daemon without a controller (i.e., in standalone mode) can keep the usage of its own machine when agentgateway runs there too. Give the daemon a loopback address and a token
file:

```yaml
daemon:
  usage:
    listen: 127.0.0.1:4319
    tokenFile: /etc/agentdesktop/usage-token
```

Send agentgateway's access log to that address. The OIDC token a standalone
gateway sees doesn't name the tool, so also log the user agent, from which the
daemon recognizes Claude Code and Codex:

```yaml
frontendPolicies:
  accessLog:
    otlp:
      host: http://127.0.0.1:4319
      policies:
        backendAuth:
          key:
            value: $AGENTDESKTOP_USAGE_TOKEN
      fields:
        add:
          user_agent.original: request.headers["user-agent"]
```

The desktop app then shows **Usage**. [`examples/standalone`](examples/standalone)
runs this setup.

## Core capabilities

- **AI tool discovery:** detect supported developer tools and their versions
  across Linux, macOS, and Windows.
- **Secret-minimizing inventory:** report configured MCP servers and skills
  without collecting MCP command arguments, environment variables, HTTP
  headers, or skill bodies.
- **Tool-native configuration:** safely merge managed values into the formats
  expected by each tool while preserving unrelated user settings.
- **Shared sandbox policy:** translate filesystem and network restrictions into
  the native sandbox configuration supported by Claude Code and Codex.
- **User and device identity:** bind a locally generated device key and
  certificate to the user who enrolled the workstation through OIDC.
- **Runtime credentials:** give supported tools short-lived credentials instead
  of distributing long-lived provider keys to workstations.
- **Identity-aware gateway integration:** attach user, device, and allowed client
  context for gateway routing, policy, logging, and usage attribution.
- **Opt-in telemetry:** collect selected session and tool-use events when an
  organization enables them.

## Supported tools

| Tool | Discovery | Managed configuration | MCP and skills inventory | Sandbox policy |
| --- | --- | --- | --- | --- |
| Claude Code | Yes | Yes | MCP and skills | Yes |
| Claude Desktop | Yes | System mode | MCP | — |
| Codex | Yes | Yes | MCP and skills | Yes |
| Cursor | Yes | System mode (policy on macOS, telemetry hooks) | MCP and skills | — |
| OpenCode | Yes | Yes | MCP | — |
| VS Code | Yes | User mode (Copilot Chat) | MCP and skills | — |
| Grok Build | Yes | System mode | MCP and skills | — |
| GitHub Copilot CLI | Yes | User mode | — | — |
| Pi | Yes | User mode | MCP and skills | — |
| oh-my-pi | Yes | User mode | MCP and skills | — |

A fleet policy can include programs for both user and system mode. Each daemon
skips programs its mode cannot manage and reports them as **inactive** with a
reason; supported programs continue applying. Skipped programs' files are left
untouched, including when the program is removed from the policy. Cleanup requires
a daemon running in the program's supported mode.

> **Don't see your tool?** We're actively expanding this list and would love
> your help. [Open an integration request](https://github.com/agentdesktop-dev/agentdesktop/issues/new)
> to tell us what you use, or contribute discovery and configuration support
> for another AI developer tool or harness.

The project targets Linux, macOS, and Windows. Support varies where a tool or
operating system does not expose an equivalent native configuration surface.

## How it works

The daemon runs on each workstation and reconciles developer-tool
configuration. It can receive desired configuration from the controller or
read the same YAML directly in standalone mode. Managed tools continue to run
locally and can request credentials for an LLM gateway through the daemon.

![Agentdesktop controller, workstation daemon, and LLM gateway architecture](images/overview.png)

In controller-managed mode, the daemon starts user sign-in automatically using
read-only login configuration from the controller. It generates its private
device key on the workstation, authenticates directly with the identity
provider, then automatically enrolls with a certificate signing request and
the user's tokens. There is no separate manual enrollment step, pre-login
enrollment ticket, or pending-enrollment reservation on the controller.
After enrollment, protected controller operations require the device
certificate and a valid token for the user who enrolled it.
The [control-plane threat model](docs/threat-model.md) states what devices
should be protected from when the controller itself is compromised.

Browser sign-in uses PKCE and `state`, and its OIDC `nonce` is the SHA-256 of
the device public key. The controller validates the ID token and bearer access
token, binds enrollment to their verified user identity, and requires the
nonce to match the key in the CSR, so tokens from a refresh grant or from a
sign-in for another key cannot enroll a device. Headless device authorization
retains the verification URL/code experience; the daemon now contacts the
IdP's device-authorization endpoint directly, as well as its token endpoint.
That grant carries no nonce, so the controller accepts tokens without one only
when the IdP supports device authorization.

Enrollment retries reuse the same CSR. The controller atomically stores a
public-certificate receipt with the device, so the same user/CSR recovers the
original result across concurrent requests or controller restarts. Receipts
are removed with their device. Losing an unsaved device key in a daemon crash
does not resume that enrollment.

**Upgrade compatibility:** upgrade the controller and agents together.
`GetLoginConfiguration` and `EnrollDevice` replace the old two-step enrollment
RPCs; there is no legacy fallback. Existing enrolled-device connection,
refresh, and renewal behavior is unchanged.

When a supported tool requests gateway access, the controller can issue a
short-lived JWT containing the user, device ID, allowed client label, audience,
issuer, and expiry. The client label is asserted by the local helper; it is
useful for policy and attribution, but it is not cryptographic proof of the
calling executable.

Read the [announcement](https://agentdesktop.dev/blog/2026/09/introducing-agentdesktop/)
for a deeper walkthrough of standalone mode, enrollment, and short-lived tool
credentials.

## Project and community

Agentdesktop is fully open source under the [Apache License 2.0](LICENSE).

- Read the [documentation](https://agentdesktop.dev/docs/).
- Browse or report [issues](https://github.com/agentdesktop-dev/agentdesktop/issues).
- Help us [add support for another AI developer tool](https://github.com/agentdesktop-dev/agentdesktop/issues/new).
- Review the [Code of Conduct](CODE_OF_CONDUCT.md) before contributing.
- See the [production guide](https://agentdesktop.dev/docs/operations/production/)
  for Kubernetes, certificates, MDM, and endpoint enrollment.

<!-- markdownlint-disable-file first-line-heading no-inline-html -->
