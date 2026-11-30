# Sandboxed launch in WSL (preview)

A harness started inside a WSL2 distro can run in the same box as on Linux
(see [sandboxed-launch-linux.md](sandboxed-launch-linux.md)), governed by the
agentdesktop daemon on Windows. There is one daemon, the Windows one. Nothing
in the distro runs as a daemon and nothing in the distro holds a gateway
credential.

## How it works

![A sandboxed launch in a WSL distro: the Windows daemon, the launch pipe, the helper and the box in the distro](sandboxed-launch-wsl.svg)

The red marks name the enforcement points listed in
[sandboxed-launch-overview.md](sandboxed-launch-overview.md). The same in
text:

```
WSL distro (your shell)                      Windows
-----------------------------------------    ----------------------------------------
launcher `claude` -> helper                  agentdesktop daemon (user mode)
                     agentdesktop wsl-run      session, pairing, policy, credential
                       |                       relay for this launch (no port)
                       | channel on the          ^
                       | client's stdio          | \\.\pipe\agentdesktop-wsl-<launchId>
                       | (interop)               |
                       +---------------------> agentdesktop.exe wsl-launch
                       +-> lxc-exec (MXC bubblewrap) on your terminal
                           box -> 10.0.2.2:<port> -> the helper's forwarder
```

1. The launcher (`claude`, `opencode`, `copilot`) starts the helper,
   `agentdesktop wsl-run`, which is the Linux build of agentdesktop. It runs
   for this one launch, as you, on your terminal.
2. The helper binds its forwarder on the distro's `127.0.0.1` and starts the
   Windows agentdesktop client through WSL interop
   (`wsl-launch --box-port <port> --channel 1`). The client asks the daemon
   for the launch. The daemon checks the policy, obtains the gateway
   credential (signing you in on Windows if needed), registers a session,
   opens the launch's relay and creates a named pipe for this launch, then
   answers with the session pairing.
3. The client opens the launch's pipe and only then prints the grant to the
   helper. From then on it passes bytes between its stdin and stdout and the
   pipe, and nothing else. On these bytes the helper and the daemon speak one
   channel: the box's connections, the launch's reports (start and end), and
   the daemon's word when it ends the launch.
4. The helper waits for the daemon to answer on the channel (at most 5
   seconds), builds the box in the distro, exactly as a Linux daemon would,
   and runs the MXC executor on your terminal. The box reaches the forwarder
   and nothing else; each of its connections goes over the channel to the
   relay.
5. When the program ends, the helper reports the end and closes the channel.
   If the daemon stops or the session ends, the channel ends and the helper
   stops the box. If the helper or the client dies, the daemon ends the
   launch and revokes its session.

A launch in a distro ends with its session. When the session is revoked, or
expires after its idle time without a request (8 hours by default), the
daemon ends the channel and the helper stops the box, saying "the launch's
session was revoked on Windows". A signal to the helper
(the terminal closing, `kill`) asks the program to end and stops the box 5
seconds later.

Resizing the terminal window reaches the program: the helper watches the size
of its terminal and signals the box's processes. Ctrl+C in a full-screen
session is a key press for the program, as without a box; in a line-mode run
(`claude -p`) it ends the launch.

## What is needed

On Windows:

- The agentdesktop daemon in user mode with `daemon.containment` configured
  (the Windows executor is still required there) and the `wsl` block:

  ```yaml
  daemon:
    user: true
    llmProxy:
      listen: 127.0.0.1:4000
    containment:
      executor: C:\Program Files\mxc\x64\wxc-exec.exe
      wsl:
        executor: /opt/mxc/lxc-exec
  ```

  `wsl.executor` is the path of `lxc-exec` inside the distros; it is one path
  for every distro on the machine.
- WSL2, in either networking mode (NAT, the default, or mirrored): the box
  does not reach Windows over the network, so the mode does not matter.

In each distro:

- The packages the Linux box needs (`bubblewrap`, `slirp4netns`, `iptables`,
  `uidmap`) and the MXC executor at the path named in `wsl.executor`.
- The Linux build of agentdesktop and the WSL launchers. The package recipe
  renders the Claude Code launcher with
  `scripts/linux-package/build-package.sh --windows-client-path
  "/mnt/c/Program Files/agentdesktop/agentdesktop.exe" --agentdesktop-path
  /usr/bin/agentdesktop ...`; the templates for the other two programs are
  `opencode-wsl.tmpl` and `copilot-wsl.tmpl`. The launchers reach the daemon
  on its default endpoint; for a daemon that listens elsewhere, the helper
  takes `--windows-socket <endpoint>` next to `--windows-client`.
- The harness itself, installed in the distro.
- The launcher runs as your user in the distro. The helper refuses to run as
  root ("run the launcher as your distro user, not as root").

Which program a launch runs:

1. The path in the daemon's `containment` policy, when it names one for the
   distro (`containment.programs.<program>.linuxExecutable`).
2. Otherwise the path the launcher names with `--executable`. The Claude Code
   launcher from the package recipe names the binary the same package
   installs (`/opt/anthropic/claude-code/claude`), so the daemon needs no
   entry for it.
3. Otherwise the program on `PATH`. The launchers pass their own path
   (`--launcher "$0"`), so the search does not find the launcher again and
   takes the vendor binary after it.

A path from 1 or 2 must be a file named like the program and must not be
under the user's home directory. When the policy wraps the program (a
`containment.programs` entry in wrap mode, with or without
`linuxExecutable`), `PATH` is never searched: the launch needs 1 or 2.

The daemon enforces 1 only as far as the helper follows it: the helper runs as
the user in the distro, and a path named with `--executable` is whatever the
caller of the helper names. What the policy does guarantee is on the Windows
side: no credential in the distro, and nothing through the relay that the
session does not give.

Update the Linux build in the distro together with the Windows installation
(and restart the daemon after it). The helper, the client and the daemon
speak channel 1; until all three do, WSL launches are refused before any box
is built, and native launches are not affected:

- An older helper (no `--channel`): the daemon answers `409 this launch needs
  agentdesktop with channel 1 in the distro and on Windows; update
  agentdesktop in the distro`, and the helper prints it.
- An older Windows installation: its client rejects `--channel` and exits;
  the helper prints "the Windows agentdesktop is older than this helper;
  update agentdesktop on Windows".
- A daemon that was not restarted after the update: it grants without a
  channel, and the client prints "the Windows agentdesktop daemon is older
  than this client; restart it after the update" without opening a pipe.

A launcher from this version also needs a helper that knows `--launcher` and
`--executable`; an older helper ignores `managedOnly` and searches `PATH`.

## The channel

- The daemon creates `\\.\pipe\agentdesktop-wsl-<launchId>` before it
  answers the launch: the first and only instance of that name, for local
  clients, owned by your user with access for your user and SYSTEM. If the
  name exists already the launch is refused (`500 the launch's channel pipe
  exists already`) and its session revoked. It admits only the client
  process the grant went to (by process id); any other process that
  connects is disconnected and logged, and the pipe waits for the client
  again. A client that does not connect within 10 seconds ends the launch.
  The pipe goes when the launch ends.
- The client tries a busy pipe again for up to 5 seconds; a pipe that does
  not exist or is not accessible fails at once. If it cannot open the pipe it
  prints an error instead of the grant and nothing is built.
- Every connection of the box is one stream of the channel, with its own
  flow control (128 KiB in flight each way), so a stream whose reader stops
  holds up only itself. The daemon admits at most 192 streams per launch;
  the relay's limits on tunnels apply as for other launches.
- The helper reports the start and the end of the launch on the channel. The
  end carries the exit code, the integrity result and as many of the changed
  paths as fit one frame (16 KiB), with their total.
- A broken rule of the channel (a malformed frame, data past its flow
  control) ends the channel; the daemon logs the rule, the helper stops the
  box and says "the channel to the Windows agentdesktop daemon failed".

## The forwarder and outbound requests

The box's proxy, base URL and gitconfig name the forwarder, under `deny`
and `gateway` alike:

```
box -> 10.0.2.2:<forwarder port> -> distro 127.0.0.1:<forwarder port> (helper)
    -> channel stream -> the launch's relay on Windows -> model, git, egress
```

- The forwarder takes connections only from sockets of the helper's uid (read
  from `/proc/net/tcp`); others are closed before anything is sent on. A
  connection from Windows to the forwarder's port, which reaches it in both
  networking modes, has no such socket (mirrored) or one of uid 0 (NAT), and
  is closed. It holds at most 160 connections.
- Each admitted connection opens a stream on the channel; bytes pass both
  ways, and a half-close passes as such. When the stream or the channel ends,
  the connection is closed.
- With `daemon.containment.egress: gateway` on the Windows daemon (and its
  `egressProxy`, see the README), the relay sends a WSL box's outbound
  requests to the agentgateway egress listener, as on Linux.

Limits:

- A process of your uid in the distro, outside the box, can use the
  forwarder while the launch runs, and its requests are logged as the
  launch's. It can already read the pairing (see below). It gains
  attribution, not the gateway credential, and the distro has direct network
  outside the box anyway. Whether other distros share the network namespace
  of this one, and so reach the forwarder as the same uid, is not verified.
- The uid check depends on how WSL presents a connection from Windows in NAT
  mode (a socket of uid 0); this was observed on WSL 3.0.5.0.
- Programs in the box that ignore `HTTP_PROXY` and `HTTPS_PROXY` (Node.js
  `fetch` without `NODE_USE_ENV_PROXY=1`) cannot reach the network.

## Git over ssh

With `daemon.containment.git.ssh.hosts` set on the Windows daemon, git over
ssh works in a WSL box for those hosts, as on Linux and Windows. The box
holds no key.

```
box ssh -> SSH_AUTH_SOCK = <launch>/ssh/agent.sock (helper)
             -> Windows OpenSSH agent: a stream of the channel, filtered by the daemon
             -> your distro ssh agent (SSH_AUTH_SOCK of the launching shell), filtered by the helper
box ssh -> ProxyCommand <helper binary> --box-ssh-relay 10.0.2.2:<port> ssh-leg-<n>.agentdesktop.invalid:<ssh's port>
             -> forwarder -> channel -> relay on Windows -> host:22
```

- The grant names the hosts (a snapshot of `git.ssh.hosts` taken for the
  launch), the keys (`git.ssh.keys` as configured) and the `known_hosts`
  lines the daemon read for those hosts on Windows. It carries no key.
- The helper writes `ssh_config`, `known_hosts` and the agent socket into the
  launch directory before the box starts. The box gets `SSH_AUTH_SOCK` and
  `GIT_SSH_COMMAND`. The socket's directory and `ssh_config` are read-only in
  the box; `known_hosts` is writable, so a new host key is kept for the
  launch (`StrictHostKeyChecking accept-new`). `known_hosts` holds the
  daemon's lines first, then your distro entries for the same hosts
  (`ssh-keygen -F`).
- The box's ssh reaches a host through the agentdesktop binary the launcher
  started (`--box-ssh-relay`): with the packaged launchers that is
  `/usr/local/bin/agentdesktop` or `/usr/bin/agentdesktop`, whichever the
  launcher names. Then through the forwarder and the channel. The daemon
  dials the host itself, only for the hosts of the snapshot and only on
  port 22. The daemon dials before the box's connection is answered, so a
  host it cannot reach is refused with the reason.
- The agent socket serves only your uid and at most 8 connections. The box
  can list keys and sign. Adding, removing, locking and extension requests
  are refused.

Where the keys come from:

- The Windows OpenSSH agent. Its service (`ssh-agent`) does not run by
  default (it is stopped, with startup type Manual or Disabled). Start it on
  Windows (the first two commands in an administrator PowerShell), or use an
  agent in the distro:

  ```powershell
  Get-Service ssh-agent | Set-Service -StartupType Automatic
  Start-Service ssh-agent
  ssh-add $env:USERPROFILE\.ssh\id_ed25519
  ```

  The daemon filters its keys with `git.ssh.keys` for every request,
  whatever the helper asks.
- The ssh agent of the shell that starts the launch in the distro (its
  `SSH_AUTH_SOCK`). The helper filters its keys with the keys of the grant.
  The daemon logs the use of this agent with `source="distro"`, as the
  helper reports it.

How agent use is logged by the daemon:

- Windows agent: one line per sign, as for a launch on Windows. A sign the
  agent answers with a refusal is `decision=agent_refused`. Lists are
  counted: at most one line per second for each outcome (`allow`,
  `upstream_unreachable`), with `count`. Refused `session-bind@openssh.com`
  extensions, which OpenSSH asks for on every connection, are counted the
  same way. This also holds for launches on Windows and Linux. The
  session-bind refusal has the same form wherever it is logged:
  `request=extension:session-bind@openssh.com` and `key="-"`, for a box on
  Windows, on Linux and in a distro.
- Agent requests from the box are limited per launch: signs to 10 a
  second with a burst of 20, lists and all other requests together to 20 a
  second with a burst of 40. One ssh connection makes one list, one sign
  and one refused `session-bind`, so the bursts let many connections start
  at once (parallel submodule fetches, eight sessions per host). A request
  over the limit is answered with the agent's refusal at once and reaches
  no agent. ssh then reports "agent refused operation" (a sign:
  `sign_and_send_pubkey: signing failed ... agent refused operation`, and
  ssh goes on with its other ways to log in; `ssh-add -l` says "error
  fetching identities: agent refused operation"). The daemon writes one
  line per second and request with `decision=rate_limited` and the count
  (`source="helper"` for a box in a distro). The same limits hold for
  launches on Windows and Linux. With them every served sign has a line of
  its own; the count path above is only a backstop. The helper applies
  these limits to the box; the daemon applies twice them to the helper's
  requests to the Windows agent (a list for each sign included), so an
  honest helper never reaches the daemon's limit and a list is never empty
  because of it.
- A refused request keeps its number in `op_name` (`refused:17`) and has
  its name in `request` (`add_identity`, `remove_identity`,
  `remove_all_identities`, `lock`, `unlock`, `add_id_constrained`,
  `extension`, ...).
- Distro agent: signs are logged one by one, up to 100 in each second of
  the log's clock per launch; more are counted by key and outcome and
  written the next second and when the launch ends. Lists are counted like
  the Windows agent's. Outcomes: `allow`, `agent_refused` (the agent
  answered and refused, for example a key added with a destination
  constraint), `upstream_unreachable` (no answer, or not one that can be
  read), `canceled` (the box went away while the sign waited, or the
  launch ended while it was open). Any other outcome a helper reports is
  counted as `other`.
- Refusals in the helper (adding, removing, locking, extensions, a sign for
  a key that was not listed or is outside the keys) are logged with
  `source="helper"` and `decision="refuse"`, counted like lists. So are box
  connections the agent socket closed (`op_name="connection"`,
  `decision="over_cap"` or `"other_uid"`) and notices
  (`decision="no_allowed_key"`, `"list_cut"`).
- The helper tells the daemon when it sends a sign to the distro agent,
  waiting for room on the channel as for the sign's outcome. A sign still
  open when the launch ends (its session was revoked, the daemon stops) is
  logged then, as `canceled`, with the line "open when the channel ended".
  A start the helper could not send because the channel had ended is
  counted with the reports it could not send; after a revocation that count
  does not reach the daemon either.
- The helper's own log line for a sign answered with a refusal says
  `decision=failure`: the refusal may come from either agent or from the
  helper itself (a key not listed, an agent down). The daemon's line above
  names the source.
- The helper sends a sign's reply to the box only after the report of the
  sign is queued on the channel. One case is not logged: a sign completed
  at the instant the launch is revoked or the daemon stops (the report is
  queued, the daemon no longer reads it). Reports the helper could not send
  are counted and logged by the daemon with the end of the launch.

A list asks both agents at once, 5 seconds each. An agent that is not
running, locked, slow or answering wrongly lists nothing; the other agent's
keys are still listed. A key held by both agents is listed once and signed
by the Windows agent. A key that was not listed is not signed.

When no agent holds an allowed key, the box's ssh offers no key and the
server answers `Permission denied (publickey)`. The helper lists both
agents once before the box starts. If that list is empty, it prints one
line on your terminal before the program starts, one of:

```
agentdesktop: git over ssh: the Windows OpenSSH agent holds no key the policy allows, and this shell has no ssh agent (SSH_AUTH_SOCK is not set); start the Windows ssh-agent service and add a key, or start an agent in the distro
agentdesktop: git over ssh: neither the Windows OpenSSH agent nor the ssh agent of this shell holds a key the policy allows; start the Windows ssh-agent service and add a key, or add an allowed key to the agent in the distro
```

The usual causes: the Windows `ssh-agent` service is not running, no agent
runs in the distro, or the keys there are not in `git.ssh.keys`. Nothing
is written to the terminal while the program runs: if a list becomes empty
later, the daemon logs it (`decision="no_allowed_key"`). The list before
the start takes at most a few seconds, and only when an agent is slow.

The box's ssh uses only the `ssh_config` of the launch. Your `~/.ssh/config`
and the system's ssh configuration are not read in the box, and the box
cannot read `~/.ssh`.

Limits:

- Port 22 only. `ssh -p 2222 host` or a remote `ssh://host:2222/...` is
  refused by the connector: `agentdesktop: git over ssh in the box reaches
  port 22 only; port 2222 was asked for`. Boxes on Linux and Windows boxes
  under `egress: gateway` say the same.
- The host name must resolve on Windows: the daemon dials the leg. A host
  only the distro knows (its `/etc/hosts`, a DNS server only the distro
  uses) fails with a line that names the cause, for example `agentdesktop:
  the launch listener refused the ssh leg ssh-leg-1.agentdesktop.invalid:22:
  HTTP/1.1 502 Bad Gateway: agentdesktop proxy: cannot connect to
  distro-only.example:22: <the resolver's error>; the host name is resolved
  where the agentdesktop daemon runs, not in the box`. The daemon logs the
  leg with `outcome=failed` and the reason.
- A host that is not in `git.ssh.hosts`: git says `fatal: remote error: ssh
  remotes are not enabled for this host; use the https remote or add the
  host to daemon.containment.git.ssh.hosts`; a plain `ssh` to it says
  `ssh: Could not resolve hostname <host>` (the box has no DNS).
- Keys added with destination constraints (`ssh-add -h`) cannot sign: they
  need the `session-bind` extension, which the box's agent refuses.
- The box is offered at most 256 keys, and at most 256 KiB of key list, the
  Windows agent's keys first. If the agents hold more, the helper says so
  once per launch (before the program starts, or later in the daemon log),
  and the keys after the cut are not offered.
- `ssh` must be installed in the distro, and the agentdesktop binary must be
  inside a read-only grant of the box (`/usr/bin/agentdesktop` is). Otherwise
  the helper prints one line and the launch runs without git over ssh.
- Hosts and keys are those of the launch's grant. A configuration reload on
  Windows does not change a running launch.
- When the launch's session is revoked or expires, open legs are cut and
  logged with `outcome=canceled`, and the launch ends with the line "the
  launch's session was revoked or expired; the launch ends".

What a user in the distro can and cannot do:

- Can: change the helper, and with it the filter for the distro agent's keys
  (these are the user's keys anyway). Use the box's agent socket or the
  forwarder as the same uid while the launch runs: signatures with the
  allowed Windows keys and legs to the allowed hosts, logged as the launch.
  The same user can already run `ssh-add.exe` and `ssh.exe` through interop
  with the whole Windows agent, so this adds nothing.
- Cannot: get a Windows key outside `git.ssh.keys` (the daemon filters
  again); add a host or change the port (the legs come from the daemon's
  snapshot); reach a leg of another launch; make the daemon log a distro sign
  as a Windows one.

## Violation scan in distros

The Windows daemon looks for runs of a managed program outside a box in the
running WSL 2 distros. It does this only in user mode, only on Windows, and
only when `daemon.containment.wsl` is set.

Every 60 seconds the daemon asks `wsl.exe` which distros are running. It
calls only those, and only the ones the registry lists as WSL 2. A stopped
distro is never called, so the scan never starts it. A distro stops about 16
seconds after its last command, so a scan every 60 seconds does not keep it
running. A distro that stops just between the list and the call is started
once by that call and stops again on its own.

In each running distro the daemon runs `agentdesktop wsl-scan` as root, at
the path in `daemon.containment.wsl.agentdesktop` (default
`/usr/bin/agentdesktop`). The list of watched paths goes on standard input,
not on the command line. The daemon stops `wsl.exe` when a call takes longer
than 15 seconds, and the scanner ends itself after 10 seconds. The scanner
makes no network call and writes nothing.

Install the Linux build at a root-owned path in each distro: the default
`/usr/bin/agentdesktop`, or the path set in `wsl.agentdesktop`. The scanner
runs as root, so it refuses to run when its own binary is not owned by root
or can be written by group or others; the scan then shows `failed` with that
reason. A copy in a home directory (such as `~/.local/bin/agentdesktop`)
is not found at the configured path and shows as `missing`. It is not
supported for the scan.

A watched path that is a link, or that has `..` in it, also matches the
file it resolves to.

The paths watched for a program in a distro come from three places:

- `policy`: `containment.programs.<program>.linuxExecutable`.
- `launcher`: the `--executable` the program's WSL launcher in
  `/usr/local/bin` names.
- `launch`: the executable a launch in that distro ran, as its helper
  reported it. The daemon keeps these until it restarts. This covers a WSL
  launcher installed outside `/usr/local/bin` (for example `/usr/bin` or
  `/opt/bin`), which the scanner does not read: its `--executable` is watched
  from the first launch through it.

The scan sees a program only by the image named in the policy, a launcher
or a launch. A program started through an interpreter runs as that
interpreter. Example: GitHub Copilot CLI installed with npm starts as
`node`, and the program runs in a child process from the native binary
`.../node_modules/@github/copilot/node_modules/@github/copilot-linux-x64/copilot`.
Neither process is watched, so such a run is not counted. Set
`containment.programs.copilot.linuxExecutable` to that native binary to make
it visible.

OpenCode installed with npm (`opencode-ai`) runs its native Linux binary
`.../opencode-ai/bin/opencode.exe`. That file name is accepted for OpenCode as
the policy's or the launcher's executable, like `opencode`. It must still not
be under a home directory, so npm's global prefix must be a system path for
it to be used.

A process counts as a violation when it runs a watched path and is not in a
box, whatever its uid in the distro. Every account in a distro belongs to
the Windows user, who can become root there. Each process is counted once
while it runs and stays watched, by distro, pid and start time, and logged
once with the distro, program, pid and uid: at most 16 one by one per scan,
the rest as one line with their count.

The daemon logs each change of a distro's scanner state: to `ok` at info,
to any other state at warn with the reason. An unchanged state is not
logged again.

Once an hour, on the first scan after a distro appears in the running
list, and on the first scan after a new path is watched (a launch reported
an executable), the scanner also reports the posture: whether each program
has a WSL launcher, whether it names an executable, and for each watched
path whether it is there, owned by root, and writable by another account.
Until the posture of a path has been asked for, its three facts are empty.
The scanner looks for launchers in `/usr/local/bin` only: a launcher
elsewhere (for example `/usr/bin`) shows as `launcherPresent: false`,
though its executable is watched from its first launch on.

`daemon-info` reports the result per distro under `containment.wslDistros`:
the scanner state (`ok`, `missing`, `failed`, `timeout`, `tooOld`), the time
of the scan, the agentdesktop version in the distro, and per program the
watched paths, the posture and the violation count. A distro that stopped
keeps its last result; one that is no longer registered (unregistered) is
dropped. The counts start at zero when the daemon restarts. A failed call
with nothing on standard error names what its standard output began with.

What the scan does not do:

- It relies on the distro's own agentdesktop, run as root in the distro. The
  user controls the distro and can change or remove that binary. A missing
  or failing scanner shows as `missing` or `failed`, not as zero violations.
  A scanner that cannot read the process list or its own user namespace
  shows as `failed`. When it can, but some processes could not be read, the
  result is `ok` and its `error` names the first of them.
- A user in the distro can hide a run: copy or rename the program to another
  path, run it under another name, or stop the scanner. The scan finds the
  default path and the accidental run, not someone who wants to hide.
- A process counts as boxed when it is in another user namespace than the
  scanner. Any other user namespace counts: a rootless container (podman,
  distrobox, toolbox) or `unshare -U` also hides a run from the scan.
- A distro cannot report a violation in another distro. Its answer only
  changes its own result.
- The control stays the credential: outside a granted session a program has
  no model access, whether the scan sees it or not.
- The scanner of an older agentdesktop in the distro shows as `tooOld`, and
  nothing is counted there until it is updated.

## What is not provided in this version

- A workspace on a Windows drive (`/mnt/c/...`): the launch is refused. Use a
  directory in the distro. Programs on Windows drives are not started either,
  and Windows entries in `PATH` are not searched.
- An inventory of distros.
- Windows Copilot policies do not apply to a WSL launch.

## Limits

- A launch opens no port on Windows. Its relay is reached only through the
  channel, which only the launch's client process can open. Under `deny`
  every request the relay serves needs the session pairing; under `gateway`
  a `CONNECT` without it is sent to the egress listener, as the box's own
  requests are. The pairing exists in the launch's own files (owner-only)
  and in the box.
- The helper runs as you and reports the exit code, the integrity result and
  the managed-settings state of the launch to the daemon itself. Someone who
  replaces the helper in their own distro gets a session, not a credential.
  This is the same position a user-mode Linux daemon is in.
- A box that is running when the daemon stops is stopped (the helper says
  "the Windows agentdesktop daemon ended the launch"); it is not picked up
  again by the next daemon.
- A helper that is killed cannot clean up: its box ends and the daemon
  records the launch as ended without an exit code, but the launch
  directory stays in the distro until the next launch from that distro
  removes it. The session it names is revoked by then.
