# Sandboxed launch in WSL (preview)

A harness started inside a WSL2 distro can run in the same box as on Linux
(see [sandboxed-launch-linux.md](sandboxed-launch-linux.md)), governed by the
agentdesktop daemon on Windows. There is one daemon, the Windows one. Nothing
in the distro runs as a daemon and nothing in the distro holds a gateway
credential.

## How it works

```
WSL distro (your shell)                      Windows
---------------------------------------      ---------------------------------------
launcher `claude` -> helper                  agentdesktop daemon (user mode)
                     agentdesktop wsl-run      session, pairing, policy, credential
                       |  through interop      relay listener for this launch
                       +-> agentdesktop.exe -> on 127.0.0.1
                       |   wsl-launch
                       +-> lxc-exec (MXC bubblewrap) on your terminal
                           box -> relay only
```

1. The launcher (`claude`, `opencode`, `copilot`) starts the helper,
   `agentdesktop wsl-run`, which is the Linux build of agentdesktop. It runs
   for this one launch, as you, on your terminal.
2. The helper starts the Windows agentdesktop client through WSL interop. The
   client asks the daemon for the launch. The daemon checks the policy,
   obtains the gateway credential (signing you in on Windows if needed),
   registers a session, opens a relay listener for this launch on Windows
   loopback, and answers with the session pairing and the relay address.
3. The helper builds the box in the distro, exactly as a Linux daemon would,
   and runs the MXC executor on your terminal. The box reaches the relay and
   nothing else.
4. The Windows client stays for as long as the launch runs and holds a
   request open to the daemon. If the daemon stops, the client exits and the
   helper stops the box. If the helper or the client dies, the daemon ends the
   launch and revokes its session.

A launch in a distro ends with its session. When the session is revoked, or
expires after its idle time without a request (8 hours by default), the
daemon ends the launch and the helper stops the box. A signal to the helper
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
- WSL2 with mirrored networking, in `%USERPROFILE%\.wslconfig`:

  ```ini
  [wsl2]
  networkingMode=mirrored
  ```

  The box reaches the relay on Windows loopback; in the default NAT mode it
  cannot, and a launch fails when the program first asks for the model.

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

Update the Linux build in the distro together with the Windows installation.
A launcher from this version needs a helper that knows `--launcher` and
`--executable`; an older helper ignores `managedOnly` and searches `PATH`.

## Outbound requests through a gateway

With `daemon.containment.egress: gateway` on the Windows daemon (and its
`egressProxy`, see the README), a WSL box's outbound requests go through the
agentgateway egress listener, as on Linux:

```
box -> 10.0.2.2:<forwarder port> -> distro 127.0.0.1:<forwarder port> (helper)
    -> Windows 127.0.0.1:<relay port> -> egress listener -> destination
```

- Before it asks for the launch, the helper binds a forwarder on the distro's
  `127.0.0.1` and passes its port to the Windows client
  (`wsl-launch --box-port <port>`), which passes it to the daemon. The box's
  proxy, base URL and gitconfig name the forwarder, not the Windows port.
- The forwarder takes connections only from sockets of the helper's uid (read
  from `/proc/net/tcp`); others are closed. For each one it dials the
  Windows relay port and sends `AGENTDESKTOP-WSL/1 <pairing>` as the first
  line. The relay port checks that line against the launch's session (it
  closes a connection without it, with a wrong pairing, or without it within
  5 seconds), answers `OK`, and only then does the forwarder pass the box's
  bytes on. It holds at most 160 connections. After a refused dial it dials
  no more: the daemon is gone and the port may be someone else's.
- The forwarder runs for as long as the helper; its connections end when the
  Windows side closes them, which it does when the session ends.
- Under `deny` the forwarder is not used and nothing changes.
- An older helper does not send the port: the daemon refuses the launch under
  `gateway` with `409 egress: gateway needs the WSL helper of this version`.
  A helper of this version with an older Windows client fails with the
  client's "unexpected argument" error before any box starts.

Limits:

- A process of your uid in the distro, outside the box, can use the
  forwarder while the launch runs, and its requests are logged as the
  launch's. It can already read the pairing (see below). It gains
  attribution, not the gateway credential, and the distro has direct network
  outside the box anyway. Whether other distros share the network namespace
  of this one, and so reach the forwarder as the same uid, is not verified.
- The pairing crosses Windows loopback in clear, as every model request's
  pairing does.
- Programs in the box that ignore `HTTP_PROXY` and `HTTPS_PROXY` (Node.js
  `fetch` without `NODE_USE_ENV_PROXY=1`) cannot reach the network.

## What is not provided in this version

- Git over ssh: a WSL launch has no ssh agent broker. Git over HTTPS through
  the relay works as on Linux.
- A workspace on a Windows drive (`/mnt/c/...`): the launch is refused. Use a
  directory in the distro. Programs on Windows drives are not started either,
  and Windows entries in `PATH` are not searched.
- The violation scan and the launcher posture for distros, and an inventory
  of distros.
- Windows Copilot policies do not apply to a WSL launch.

## Limits

- The relay listener of a launch is on Windows loopback and can be reached
  from Windows and from every WSL distro of the machine. Under `deny` every
  request it serves needs the session pairing; under `gateway` every
  connection does. The pairing exists in the launch's own files (owner-only)
  and in the box.
- The helper runs as you and reports the exit code, the integrity result and
  the managed-settings state of the launch to the daemon itself. Someone who
  replaces the helper in their own distro gets a session, not a credential.
  This is the same position a user-mode Linux daemon is in.
- A box that is running when the daemon stops is stopped; it is not picked up
  again by the next daemon.
