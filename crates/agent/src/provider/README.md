# Provider support

Features currently implemented by agentdesktop.

A fleet policy can include programs for both daemon modes. Programs the current
mode cannot manage are skipped and reported as **inactive**, with a reason in
configuration status and dry-run output. Supported programs continue applying.
Skipped programs' files and ownership metadata are left untouched, even when
those programs are removed from the policy. Cleanup runs in the mode that manages
the program. Claude Desktop, Grok Build, and Cursor require system mode; Pi,
oh-my-pi, Copilot CLI, and VS Code require user mode.

Cursor managed configuration requires system mode. `programs.cursor` keys are
Cursor's own policy names (`AllowedTeamId`, `UpdateMode`, ...), passed through
as they are. On macOS they are written to the managed preferences property
list of Cursor's production channel,
`/Library/Managed Preferences/com.todesktop.230313mzl4w4u92.plist`. Cursor
reads no system policy file on Linux (`~/.cursor/policy.json`) or Windows
(Group Policy), so there the keys are reported as inactive unless
`daemon.cursor.config` names a file to write them to as JSON. Cursor reads
its policy when it starts: after a policy change or removal, a running Cursor
keeps the earlier policy until it is restarted. The Cursor CLI
(`cursor-agent`) does not enforce `AllowedTeamId`.
With `telemetry.events`, the daemon also writes Cursor's enterprise
`hooks.json` (`/Library/Application Support/Cursor/hooks.json`,
`/etc/cursor/hooks.json`, or `%ProgramData%\Cursor\hooks.json`) with
`sessionStart` and `preToolUse` hooks that report `session.new` and `tool.use`
events as `cursor`. The hooks print nothing and always succeed, so they never
decide whether a tool runs. Hooks under `programs.cursor.hooks` (for example
a `beforeMCPExecution` hook that denies an MCP server) are written to the same
file on every platform, also without telemetry, ahead of the telemetry hooks
of the same event. Cursor reads hooks when a session starts. A policy
or hooks file that agentdesktop did not write, such as one installed by an MDM
profile, is reported as a conflict and left as it is.

VS Code managed configuration (Copilot Chat custom models in the user's
`chatLanguageModels.json`, or the Copilot Chat API override in the user's
`settings.json` under `copilotChat: githubModels`) and GitHub Copilot CLI
managed configuration (the user's `providers.json`) require user mode; all of
these files point at the daemon's loopback LLM proxy. The Copilot CLI's MCP and skills inventory under
`~/.copilot` is read by the VS Code adapter.
Grok Build managed configuration requires system mode. Linux and macOS use
`/etc/grok/managed_config.toml`; Windows uses the system drive's
`\etc\grok\managed_config.toml`. User daemons skip `programs.grok` because
Grok's own configuration sync can delete or replace the user-level managed
file.

Pi stores configuration in `~/.pi/agent` (or `PI_CODING_AGENT_DIR`, with `~`
expanded to the user's home). Management requires `--user`; system daemons
skip `programs.pi` because Pi does not read `/etc/pi/agent`. In user mode,
authenticated gateway configuration also requires a running daemon and
rejects `--once`.
Pi executes its credential helper on every request. The daemon caches
controller-issued credentials for up to 60 seconds per allowed client,
gateway, audience, and enrolled device, with a 30-second expiry margin and
single-flight fetches. OIDC and subscription flows retain their own refresh
behavior. This removes repeated controller round trips; Pi still launches
the helper for each request.
User mode merges `providers.agentdesktop` into `models.json` and sets the
default model in `settings.json`. Model map keys determine catalog IDs, and
gateway URLs override per-model endpoints, using each model's API dialect.
The gateway owns the entire `providers.agentdesktop.models` catalog while
enabled; stale entries are replaced, and the prior catalog is restored on
cleanup. Other providers and user additions are preserved. On Unix,
`models.json` is written with owner-only permissions (`0600`), and
reconciliation repairs a looser mode on the managed file; cleanup keeps the
file's current mode. Dry runs report the `models.json` action and path
without its contents, which may include the user's own API keys.
Commented `models.json` files are accepted and rewritten as standard JSON,
preserving user configuration values. `settings.json` requires standard JSON.
Discovery recognizes npm's Windows command shims as well as symlinked launchers,
verifying the Pi package manifest without executing the launcher.
MCP inventory defaults to Pi's built-in user `mcp.json` and the working
directory's `.pi/mcp.json` only when saved project trust (or
`defaultProjectTrust: always`) permits it. Session-only trust cannot be
inferred. Disabling `builtin:mcp` excludes these sources. When an enabled,
installed `pi-mcp-adapter` is detected in Pi's package or extension settings,
or its auto-loaded extension directories, discovery instead uses adapter files
(`~/.pi/agent/mcp.json`, the working directory's `.pi/mcp.json` and
`.mcp.json`, and shared `~/.config/mcp/mcp.json` / `~/.agents/mcp.json` /
`~/.agents/mcp/mcp.json`). Ancestor project files are included only when a
user-global config sets `settings.ancestorConfigRoots` to an existing
directory under the home that contains the working directory. Both `.agents`
paths are supported by the [adapter's configuration loader](https://github.com/nicobailon/pi-mcp-adapter/blob/33bdc38d8dd3802f2b51ba1fe37e30ed7ae6a29a/config.ts#L15-L19).
`PI_MCP_CONFIG_MODE=exclusive` applies only to the adapter and inventories
only the Pi agent `mcp.json`.
Skill inventory reads `~/.pi/agent/skills`, `~/.agents/skills`, the working
directory's `.pi/skills`, and `.agents/skills` from the working directory
through the git repository root.
Host-specific Cursor/Claude
files are not scanned until the adapter imports them into a Pi-owned file.

oh-my-pi (`omp`) is discovered in both daemon modes and managed in user
mode: it stores configuration in `~/.omp/agent` (or `PI_CODING_AGENT_DIR`),
so system daemons skip `programs.omp`. The gateway provider and its model
catalog are merged into `models.yml` (or an existing `models.yaml`), and
`modelRoles` plus any `managedConfig` values into `config.yml` (or an
existing `config.yaml`); the user's other providers, roles and settings are
kept. If a `.yml` appears later next to a managed `.yaml`, the policy moves
to the `.yml` and the `.yaml` is restored. With no gateway and no
`managedConfig`, `config.yml` is not written. Both files may hold
credentials, so a file the merge writes is owner-only and the dry-run report
shows the action and path only. The `agentdesktop` provider is the policy's
as a whole: keys left or edited in it (such as `modelOverrides`) are
replaced, and cleanup restores the provider as it was before management.
Each `modelRoles` value is written as `agentdesktop/<model>`; a role the user
points at the managed provider while it is managed is theirs until the
provider goes, then their earlier role comes back. Both files are rewritten
as plain YAML, so comments and key order are not preserved. oh-my-pi runs
the `!command` when it needs a credential and runs it again after the
gateway rejects one with 401, so a long session picks up a refreshed
credential. A package install is recognized by its manifest. The release
binary is one self-contained file, so it is recognized only when an agent
directory exists (`~/.omp/agent`, or `PI_CODING_AGENT_DIR`), and its version
is the one oh-my-pi records there after an interactive start, which can trail
the binary until the next start. Besides `PATH`, the install scripts'
directories are searched (`PI_INSTALL_DIR`, `~/.local/bin`, and
`%LOCALAPPDATA%\omp` on Windows). Named profiles and `PI_CONFIG_DIR` are not
followed. MCP inventory reads the `mcpServers` of the agent directory's
`mcp.json` and `.mcp.json`, the working directory's `.omp/mcp.json` and
`.omp/.mcp.json`, and its root `mcp.json` and `.mcp.json`, with oh-my-pi's
rules for `enabled`; servers imported from other tools' project
configuration are not listed. Skill inventory reads the agent directory's
`skills` and `managed-skills`, `~/.agent/skills` and `~/.agents/skills`, and
`.omp/skills`, `.agent/skills` and `.agents/skills` from the working
directory through the git repository root, or through the home directory
outside a repository (the home directory itself is not a project).

✅ Implemented · ◯ Not implemented · — Not applicable

| Feature | [Claude Code](claude_code/) | [Claude Desktop](claude_desktop/) | [Codex](codex/) | [OpenCode](opencode/) | [VS Code](vscode/) | [Ollama](ollama/) | [Cursor](cursor/) | [Grok Build](grok/) | [GitHub Copilot CLI](copilot/) | [Pi](pi/) | [oh-my-pi](omp/) |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Installation and version discovery | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ | ✅ | ✅ | ✅ | ✅ |
| Local model discovery | — | — | — | — | — | ✅ | — | — | — | — | — |
| MCP server discovery | ✅ | ✅ | ✅ | ◯ | ✅ | — | ✅ | ✅ | — | ✅ | ✅ |
| Skill discovery | ✅ | ◯ | ✅ | ◯ | ✅ | — | ✅ | ✅ | — | ✅ | ✅ |
| Managed configuration | ✅ | ✅ | ✅ | ✅ | ✅ | ◯ | ✅ | ✅ | ✅ | ✅ | ✅ |
| LLM gateway routing | ✅ | ✅ | ✅ | ✅ | ✅ | — | — | ✅ | ✅ | ✅ | ✅ |
| Gateway credentials | ✅ | ✅ | ✅ | ✅ | ✅ | — | — | ✅ | ✅ | ✅ | ✅ |
| Sandbox configuration | ✅ | ◯ | ✅ | ◯ | ◯ | — | ◯ | ◯ | ◯ | ◯ | ◯ |
| Tool-use telemetry | ✅ | ◯ | ◯ | ◯ | ◯ | — | ✅ | ◯ | ◯ | ◯ | ◯ |
| Session-start telemetry | ✅ | ◯ | ◯ | ◯ | ◯ | — | ✅ | ◯ | ◯ | ◯ | ◯ |

- ◯ describes a gap in agentdesktop; it does not mean the upstream provider
  cannot support the feature.
- Managed configuration includes dry runs and removal of agentdesktop-owned
  settings (no dry run for the GitHub Copilot CLI providers file and the VS
  Code chat language models and settings files: their loopback proxy cannot
  run in one-shot mode). Claude Code also supports merging into user settings; Claude Desktop
  requires system-managed settings.
- Discovery is best effort; versions may be unavailable. Ollama discovers models
  through its running local API. Grok Build versions require its optional
  `version.json` update cache; fresh installs may have no discovered version.
- Each program's discovery runs on its own and is given 60 seconds. Every
  inventory lists each program the daemon scans as found, not found, or stale.
  A program is stale when its discovery failed, timed out, or is still running
  from an earlier scan: the inventory keeps its entries from its last finished
  scan (the other programs are updated as usual), with when that scan finished
  and why the latest did not. The controller replaces each program's stored
  entries with the reported ones, except a stale program that reports none (its
  scan has not finished since the daemon started), whose stored entries it
  keeps. It shows stale programs, and known programs the agent does not scan,
  on the device page.

See [provider integration tests](../../tests/README.md) for the Docker suite.
