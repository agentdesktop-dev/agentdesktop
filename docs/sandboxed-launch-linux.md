# Sandboxed launch on Linux (preview)

`agentdesktop run claude` (and `opencode`, `copilot`) works on Linux as it
does on Windows (see **Sandboxed launch** in the README): the daemon starts
the program in an OS container with the workspace, its own state and little
else, no credential inside, and the daemon's relay as its only way to the
model and to git.

On Linux the container is the **bubblewrap backend of Microsoft's MXC
executor** (`lxc-exec`). This page covers what a Linux host needs and where
the Linux box differs from the Windows one.

The design in pictures, with the list of what is enforced where, is in
[sandboxed-launch-overview.md](sandboxed-launch-overview.md).

## Host requirements

- An x86-64 or AArch64 Linux host with unprivileged user namespaces.
- `bubblewrap` 0.5.0 or newer, `slirp4netns`, `iptables`, `iproute2` and
  `util-linux` (`unshare`, `nsenter`).
- The MXC executor `lxc-exec` (tested with MXC 1.1.0).
- A user-mode daemon with the executor named in its local configuration:

  ```yaml
  daemon:
    llmProxy:
      listen: 127.0.0.1:18095
    containment:
      executor: /opt/mxc/lxc-exec
  ```

Debian and Ubuntu:

```bash
sudo apt install bubblewrap slirp4netns iptables iproute2 util-linux
```

### Ubuntu 24.04: AppArmor profile

Ubuntu 24.04 sets `kernel.apparmor_restrict_unprivileged_userns=1`, which
stops an unconfined program from creating the user namespace the box needs.
Give the executor a profile that allows it (adjust the path to where
`lxc-exec` is installed):

```
# /etc/apparmor.d/mxc-lxc-exec
abi <abi/4.0>,
include <tunables/global>

profile mxc-lxc-exec /opt/mxc/lxc-exec flags=(unconfined) {
  userns,
  include if exists <local/mxc-lxc-exec>
}
```

```bash
sudo apparmor_parser -r /etc/apparmor.d/mxc-lxc-exec
```

### Checking a host

The daemon asks the executor at startup whether it can confine a box to the
relay on this host (`lxc-exec --available-backends`). When it cannot,
`containment.available` in daemon-info is `false` and `containment.error`
carries the executor's reason, for example a missing `slirp4netns` or refused
user namespaces. `agentdesktop run` then fails with that reason instead of
starting a weaker box.

## What the box sees of the host

The backend's baseline is the system directories read-only (`/usr`, `/bin`,
`/lib*`, `/etc`) and nothing of the home directory. The daemon adds the
workspace and the program's own state read-write, and `/usr/local` and `/opt`
read-only, so tools an administrator installed there (Node.js, an MCP server,
a browser for Playwright) work in the box. The box's temp directory is its own
private `/tmp`, which lives in memory.

## How the box reaches the relay

A Linux box has a private network namespace; it does not share host loopback.
The daemon names its relay as the box's proxy (`runtimeConfig.networkProxy`
in the MXC request), and MXC opens exactly that one port, at the gateway
address of the box's network (`10.0.2.2`). Everything else is dropped:

- direct connections to the internet,
- every other port on host loopback,
- inbound connections.

Each launch gets a relay listener of its own on a host loopback port, bound to
that launch's session and closed when the session ends. It answers under the
gateway address for its session only. With `egress: gateway` it also accepts
connections only from sockets owned by the daemon's user (the box's traffic
arrives through that user's `slirp4netns` process), so another local user
cannot send outbound requests through it. A process of the same user outside
the box can connect to it while the launch runs.

MXC also points the box's `HTTP_PROXY` and `HTTPS_PROXY` at the relay. With
the default `egress: deny` the relay serves requests addressed to itself and
refuses to forward anything else (`CONNECT` and requests for other hosts get
`403 egress_not_supported`), so a tool in the box that tries to reach another
site through the proxy fails.

## Outbound requests through a gateway

With `daemon.containment.egress: gateway` the relay hands a boxed program's
`CONNECT` and plain-HTTP proxy requests to an agentgateway egress listener:

```yaml
daemon:
  containment:
    egress: gateway
    egressProxy:
      url: https://egress.example.com:8443
```

```
box -> relay (one listener per launch) -> agentgateway egress listener -> destination
```

- The relay never connects to a destination. Without a matching route on the
  gateway a `CONNECT` fails with `403 egress_refused`; a plain-HTTP request
  gets the gateway's own answer (`404`).
- A `401` or `407` from the gateway on a `CONNECT`, or a `407` on a
  plain-HTTP request, means it rejected the credential: the relay fetches a
  fresh one and tries once more, then answers `502 egress_gateway_denied`. A
  `401` on a plain-HTTP request is passed through, because it can be the
  destination's. agentgateway answers `401`, not `407`, when it rejects the
  credential, so a plain-HTTP request sent with an expired cached credential
  gets that `401` too; the next `CONNECT` or model request renews the
  credential.
- A target with credentials in it (`http://user:password@host/`) is refused
  (`400 egress_bad_target`).
- The relay authenticates with the device's LLM gateway credential
  (`Proxy-Authorization: Bearer ...`) and, on `CONNECT`, adds
  `x-agentdesktop-session` and `x-agentdesktop-program`. Plain-HTTP requests
  carry the credential only: the gateway forwards their headers to the
  destination.
- A tunnel ends when the launch or its session ends. It is not cut when the
  credential expires.
- The relay log has one line per request (`decision="gateway"` or `"refuse"`)
  and one `egress tunnel closed` line per tunnel with the byte counts and
  `reason` (`closed`, or `revoked` when the session ended first).
- At most 128 tunnels are open per launch (`429 egress_tunnels_exhausted`).

A listener for it (agentgateway standalone, v1.7.0 or newer), with an
allowlist:

```yaml
frontendPolicies:
  connect:
    mode: route
  accessLog:
    add:
      agentdesktop.session: 'request.headers["x-agentdesktop-session"]'
      agentdesktop.program: 'request.headers["x-agentdesktop-program"]'
binds:
- port: 8443
  listeners:
  - name: egress
    protocol: HTTPS
    tls:
      cert: cert.pem
      key: key.pem
    policies:
      jwtAuth:
        mode: strict
        location:
          header:
            name: proxy-authorization
            prefix: "Bearer "
        issuer: https://issuer.example.com
        audiences: [agentgateway]
        jwks:
          url: https://issuer.example.com/jwks
    routes:
    - name: allowlist
      hostnames:
      - registry.npmjs.org
      - pypi.org
      - files.pythonhosted.org
      backends:
      - dynamic: {}
```

For open outbound through the proxy, the route has no `hostnames`: every
destination is allowed, and every request is still authenticated and logged.
The rest of the listener stays the same.

```yaml
    routes:
    - name: open
      backends:
      - dynamic: {}
```

Limits to know:

- The gateway sees destinations, not content. With an open route a boxed
  program can send workspace content to any host; the log shows where to.
- `hostnames` do not restrict ports: a listed host is reachable on every
  port.
- The relay refuses targets written as `localhost` or as a loopback,
  link-local or unspecified IP address (`403 egress_refused`) before the
  gateway sees them. It does not resolve names: a name that resolves to such
  an address is the gateway's to refuse, and agentgateway v1.7.0 does so for
  plain-HTTP requests but tunnels a `CONNECT`. With an open route, private
  networks the gateway host can reach are reachable from the box through it.
  An allowlist has neither problem: a name that is not listed is refused.
- With an open route, OpenCode and Copilot CLI can reach other model
  providers and sign-in pages. List hosts if that matters.
- Programs that ignore the proxy variables cannot reach anything. Node.js
  `fetch` and `https` (22.11) are among them; curl, git, npm, Python
  `urllib` and Chromium honour the variables.

## Differences from the Windows box

| Topic | Windows | Linux |
|---|---|---|
| Programs | Claude Code, OpenCode, Copilot CLI | Claude Code, OpenCode, Copilot CLI |
| Network | egress denied by default, host loopback shared; `egress: allow` available; under `egress: gateway` the box reaches only a relay listener of its own launch, which takes only the box's connections and sends outbound requests through the agentgateway egress listener | the relay is the only destination, one relay listener per launch; `egress: gateway` sends outbound requests through an agentgateway egress listener; `egress: allow` is refused |
| Git over HTTPS through the relay | yes | yes |
| Git over ssh (`daemon.containment.git.ssh`) | agent broker on a named pipe, one host-loopback port per host | agent broker and one leg per host on Unix sockets in the launch directory; the same `hosts` and `keys` settings |
| Configuration files that do not exist yet (`.mcp.json`, `.claude/settings.json`, `.git/hooks`, ...) | creation is denied | creation is denied; an empty directory stands at each such path while the launch runs |
| Configuration files that exist | read-only | read-only |
| Terminal | same-terminal hosting, or a window | the caller's terminal, pipes or files; there is no window |
| Wrap mode | launchers on the machine PATH, MSI recipe, violation scan, posture | launcher scripts, `linuxExecutable`, `.deb` recipe for Claude Code, violation scan, posture |
| Cleanup of launches left by a previous daemon | at startup | at startup |

OpenCode: the box masks `/etc/opencode`. The system-wide configuration there
carries the daemon's credential plugin, which needs the daemon's socket; the
box gets its provider inline instead.

Copilot CLI: the box masks `/etc/github-copilot`. Copilot accepts its managed
settings only from a file owned by root, and inside the box's user namespace a
root-owned file does not show root as its owner. Copilot then treats the device
policy as undetermined and turns its own sandbox on, which cannot run inside
the box. So the device's managed settings do not apply to a boxed Copilot CLI
on Linux; the daemon's pre-flight still reads the real file and refuses the
launch when it requires Copilot's sandbox. The package cache is primed as on
Windows, once outside the box:
`COPILOT_PKG_CACHE_HOME=~/.agentdesktop/harness/copilot-pkg copilot --version`.
With more than one primed version the launch is refused, because a Linux
executable carries no version the daemon could read without running it.

An absent configuration file whose name ends in `.json` or `.jsonc`
(`.mcp.json`, `opencode.json`, `.claude/settings.json` in a workspace that has
a `.claude` directory) is held by an empty file that the box gets read-only,
not by a directory and not by a masked path. The programs read those files:
OpenCode and Copilot CLI fail on a directory, and Claude Code reports a
settings error on a directory or a device file. The daemon removes the empty
file when the launch ends.

The box's environment: the bubblewrap backend passes the environment in its
request to `bwrap` as arguments, and process arguments are readable by every
local user. The environment carries the session pairing, so the request has no
environment; the box's shell reads it from a file in the launch directory
(mode 0600) before it starts the program.

Git over ssh: the box reaches no port but the relay's, so the daemon serves
ssh on Unix sockets in the launch directory. `SSH_AUTH_SOCK` names the agent
broker (only listing and signing with the keys in `git.ssh.keys`, as on
Windows), and the generated `ssh_config` sends each host in `git.ssh.hosts`
through its socket with `ProxyCommand`; the daemon connects to the host's port
22. The daemon needs `SSH_AUTH_SOCK` in its own environment (the user's
agent); without it a launch with ssh hosts fails. Terminal mode stays on with
ssh hosts, as on Windows.

`.git/commondir`: git fails on anything there that is not a valid pointer, so
an absent one is not denied. If the box creates one, the daemon removes it
when the launch ends and logs a warning.

Placeholder directories: the bubblewrap backend masks a denied path by
mounting over it, and for a path that does not exist inside a writable
directory it first creates an empty directory there on the host. While a launch
runs, the workspace therefore shows empty directories such as `.mcp.json`,
`HEAD`, `.claude` or `.github`. The daemon records these paths before the box
starts and removes the empty directories when the launch ends, or at its next
start when it was stopped while a launch ran. Another program that reads the same
workspace during the launch sees a directory where it expects a file.

### Terminal behaviour

`agentdesktop run claude --wait` from a terminal runs Claude Code on that
terminal. The box has no controlling terminal, so the terminal's signals go
to `agentdesktop run`, not to the program:

- Inside Claude Code's interactive UI, Ctrl+C is a key press the program
  handles itself.
- Outside it (`claude -p ...`), Ctrl+C ends `agentdesktop run`, and the daemon
  then stops the box. Closing the terminal does the same.
- Claude Code hands the terminal back about a second before it has ended.
  A Ctrl+C pressed in that second ends `agentdesktop run` in the same way;
  the launch is then recorded without an exit code.
- Resizing the terminal window reaches the program within a quarter of a
  second: the daemon watches the terminal's size and signals the box.

Without a terminal, `run --wait` hands the program the caller's standard
streams as they are: a pipe, a redirect to a file (appended to), or
`/dev/null`. `agentdesktop run claude --wait -- -p "..." > answer.txt` and
`echo "..." | agentdesktop run claude --wait -- -p` work as they do without a
box, and the program's exit code is the command's exit code. A stream the
daemon cannot open (a socket) falls back to the launch log.

### The plain `claude` command (wrap mode)

With wrap mode a user types `claude` as before and gets Claude Code in the
box. Three pieces, all installed by an administrator:

1. The vendor binary in a root-owned directory that is not on PATH, for
   example `/opt/anthropic/claude-code/claude`. No copy in the user's home
   (`~/.local/bin/claude` precedes the system directories on PATH in most
   login shells and would run unboxed).
2. The launcher `claude` in a directory on PATH, for example
   `/usr/local/bin`. Render it from
   `scripts/linux-package/templates/claude.tmpl` with the path of the
   `agentdesktop` binary:

   ```sh
   sed 's|{{agentdesktopPath}}|/usr/bin/agentdesktop|' \
     scripts/linux-package/templates/claude.tmpl > claude
   sudo install -m 755 claude /usr/local/bin/claude
   ```

   The launcher runs `agentdesktop run --wait claude -- "$@"` against the
   user's daemon socket and refuses to run inside a box.
3. The policy, delivered by the controller:

   ```yaml
   containment:
     programs:
       claudeCode:
         linuxExecutable: /opt/anthropic/claude-code/claude
   ```

   A Linux daemon in wrap mode launches only this file. It must be an absolute
   path, named `claude`, and outside every home directory. `executable` (the
   Windows path) and `linuxExecutable` can stand side by side in one policy;
   each daemon uses its own.

Arguments, piped input and output, the exit code and the terminal behave as
with `agentdesktop run claude --wait`.

OpenCode and Copilot CLI work the same way, with the templates
`opencode.tmpl` and `copilot.tmpl` and the policy entries `openCode` and
`copilot`:

```yaml
containment:
  programs:
    openCode:
      linuxExecutable: /opt/opencode/opencode
    copilot:
      linuxExecutable: /opt/github-copilot/copilot
```

With the `copilot` launcher installed, prime the package cache with the vendor
binary's full path, not with `copilot`.

Posture and the violation scan work as on Windows. Every 30 seconds the daemon
looks for processes of its user whose executable is a managed one and that run
in the daemon's own user namespace, that is, outside a box; each such run
counts once in `containment.programs.<program>.violations` of daemon-info. A
copy of the program somewhere else (in the home directory, for instance) is
not the managed executable and is not counted. `aliasesPresent` is true when
`/usr/local/bin/<program>` is a launcher script.

A package recipe for Claude Code does steps 1 and 2 and turns the
self-updater off. It runs on your infrastructure; the project distributes
neither the binary nor a package:

```sh
scripts/linux-package/build-package.sh --claude-code-version 2.1.260 \
  --agentdesktop-path /usr/bin/agentdesktop
```

It fetches the pinned version from Anthropic's release bucket, checks its
SHA256 against the release manifest (and the manifest's GPG signature with
`--vendor-public-key`), and builds
`claude-code-managed_<version>-<revision>_<arch>.deb` with `dpkg-deb`. The
package holds `/opt/anthropic/claude-code/claude`, the launcher
`/usr/local/bin/claude` and
`/etc/claude-code/managed-settings.d/40-agentdesktop-package.json`. There is no
recipe for OpenCode, Copilot CLI or rpm.

In `mode: native` the daemon searches `~/.local/bin` and PATH; with the launcher
installed and no copy in the home directory it finds the launcher itself, and
the launch fails with the launcher's refusal.
