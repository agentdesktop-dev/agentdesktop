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
- The managed program for each harness, in the `containment` policy (local
  config or delivered by the controller):

  ```yaml
  containment:
    programs:
      claudeCode:
        linuxExecutable: /opt/anthropic/claude-code/claude
  ```

  The launcher is installed under the harness's own name ahead of the vendor
  binary on PATH. Without this entry the helper looks the program up on PATH,
  finds the launcher, and the launch ends with "refusing to launch ... from
  inside an agentdesktop box". A Windows native launch of the same program
  additionally needs `executable` in that entry.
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

## What is not provided in this version

- Outbound requests through a gateway (`egress: gateway`): WSL launches run
  with the box's outbound network denied.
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
  from Windows and from every WSL distro of the machine. Every request it
  serves needs the session pairing, which exists in the launch's own files
  (owner-only) and in the box.
- The helper runs as you and reports the exit code, the integrity result and
  the managed-settings state of the launch to the daemon itself. Someone who
  replaces the helper in their own distro gets a session, not a credential.
  This is the same position a user-mode Linux daemon is in.
- A box that is running when the daemon stops is stopped; it is not picked up
  again by the next daemon.
