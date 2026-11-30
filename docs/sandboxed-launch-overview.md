# Sandboxed launch: overview (preview)

A sandboxed launch runs a managed program (Claude Code, OpenCode, Copilot CLI)
in an operating-system box. The program is the untrusted part: it holds no
credential and no key, and what it sends leaves through the agentdesktop
daemon, which checks the launch's session, applies the policy and adds the
credential outside the box.

This page shows the design in pictures. The settings and the behaviour per
system are in the README (**Sandboxed launch**),
[sandboxed-launch-linux.md](sandboxed-launch-linux.md) and
[sandboxed-launch-wsl.md](sandboxed-launch-wsl.md). What was checked on which
system is in [sandboxed-launch-checks.md](sandboxed-launch-checks.md).

## The idea

![The box, the daemon and what is outside the device, with the paths that are open and the ones that are blocked](sandboxed-launch-overview.svg)

## The parts

On Linux and on Windows the daemon and the box are on the same system. The
red marks (E1, E2, ...) name the enforcement points in the table below.

![The parts of a sandboxed launch on Linux and on Windows](sandboxed-launch-native.svg)

For a launch from a WSL 2 distro the daemon is the one on Windows and the box
is in the distro; the picture is in
[sandboxed-launch-wsl.md](sandboxed-launch-wsl.md).

## One launch, request by request

![The requests of one launch in order: start, model, outbound, git, end](sandboxed-launch-flow.svg)

## Enforcement points

Each row names what could go wrong, which part stops it and what happens
then.

| # | Enforcement point | Threat | Enforced by | What is enforced | On violation |
|---|---|---|---|---|---|
| E1 | Launch admission | Another user, or a crafted request, starts a launch or gets a weaker box. | daemon | Caller identified from the socket or pipe peer. Program arguments, working directory, policy, executor state and egress mode are checked before anything starts. | Launch refused with the reason. No weaker box is started. |
| E2 | Box file system | The program reads credentials or keys, or rewrites the config that steers it. | MXC executor | The box sees the workspace and the program's own state read-write, system directories read-only (bubblewrap on Linux and in WSL, AppContainer on Windows). No home directory, no credential files, no ssh keys. Secret files are denied. Config files that could change the program's behaviour are read-only. | Access fails inside the box. |
| E3 | Box network | The program sends data to any host directly. | MXC executor | The only open destination is this launch's relay port; in WSL it is the helper's forwarder at 10.0.2.2. Direct connections and inbound connections are dropped. Exceptions, Windows only: under egress: deny the box still reaches all of host loopback; under egress: allow its network is open. | Connection fails inside the box. |
| E4 | Relay session | Another process on the machine uses the relay, or a session is used after its launch. | daemon (relay) | Linux, and Windows under egress: gateway: a relay listener of its own per launch on a loopback port. Windows under egress: deny or allow: the daemon's shared listener. A WSL launch has no port: its relay is reached only through the channel (E11). Model and git requests need the launch's session pairing. On Windows under egress: gateway the launch port takes only connections of that launch's box. | 403, or closed without a byte. A launch port is closed when the launch ends. |
| E5 | Credential | The gateway credential is stolen from the box. | daemon | The gateway credential stays in the daemon and is added on the leg from the relay to the gateway. It is never in the box, in a WSL distro, in process arguments, environments or the launch directory. | Nothing to steal from the box. |
| E6 | Outbound requests | Data leaves to hosts nobody approved. | relay, then agentgateway | egress: deny: the relay forwards nothing. egress: allow (Windows only): the box connects directly; the relay still keeps the credential. egress: gateway (Linux, Windows native, WSL): the relay hands CONNECT and proxy requests to the agentgateway egress listener, whose allowlist decides. The relay itself refuses loopback, link-local and metadata addresses; names and other private addresses are the gateway policy to refuse. | deny: 403 egress_not_supported, logged with the session. gateway: 403 egress_refused, logged with session and program. |
| E7 | Git over HTTPS | Fetch from or push to a git host that is not approved; use of the user's git credentials. | daemon (relay git route) | Only hosts on the git allow list, through the relay. Git over ssh: E12 and E13. | Request refused. |
| E8 | Integrity | Hooks, settings or MCP config are changed to steer this or a later run. | daemon (WSL: helper reports) | Managed settings locks are read at launch. Watched config files are compared while the launch runs. | Launch record gets integrityDrift; warning in the log with the changed path. Nothing is restored or blocked. |
| E9 | Lifecycle | A box keeps running with nobody supervising it. | daemon, operating system | Box exit: the session is revoked, tunnels and ssh legs are cut, the launch port or channel is closed, the launch secrets are removed. Session revoke while the box runs: access is cut at once (model requests get 403); on Linux and Windows the program keeps running without access, in WSL the launch ends. A daemon stop ends its boxes on every system: kill-on-close job (Windows), parent-death signal (Linux), end of the channel (WSL). The next daemon start ends leftovers. | No box outlives its daemon. The waiting launcher says why and exits 3. |
| E10 | Use outside the box | The user runs the program natively and so outside the box. | daemon (scan, wrap posture) | A harness started natively, outside the box, is detected and reported. The launcher posture is reported in daemon-info. In WSL distros: E14. | Counted and logged as a violation. |
| E11 | WSL channel | Another process takes over the path between distro and daemon. | daemon, Windows client, helper | One named pipe per launch, named after the launch id: a single instance, access for the user and SYSTEM only. Only the client process the grant went to may connect (process id), and the client checks that the daemon serves the pipe. The first frame carries the launch id. The helper's forwarder accepts only sockets of its own uid. | Another process is disconnected and logged; it reads 0 bytes. A broken channel rule ends the launch. |
| E12 | ssh agent requests | An ssh key is copied, or used for more than signing. | daemon (WSL: also the helper) | The box can only list keys and sign. Keys are filtered by git.ssh.keys: Windows keys by the daemon, distro keys by the helper. Adding, removing, locking and extensions are refused. Rate limit per launch: signs 10 a second (burst 20), other requests 20 a second (burst 40). No key in the box. | The agent's refusal. Logged as refuse or rate_limited, counted per second. |
| E13 | ssh hosts and port | ssh from the box to any host or port. | daemon (ssh legs) | The daemon dials every ssh connection itself: only hosts of git.ssh.hosts as they were at the launch's start, only port 22, at most 8 connections per host at a time. Host keys are checked against the launch's known_hosts. | Refused: host not enabled, or port 22 only. Each leg is logged with its outcome. |
| E14 | Scan in WSL distros | The program is run natively inside a WSL distro. | Windows daemon, scanner in the distro | Every 60 s the Windows daemon runs the scanner (agentdesktop wsl-scan) as root in each running WSL 2 distro. A harness process outside a box counts, whatever its uid. The scanner binary must be root-owned. A stopped distro is never started. | Counted and logged per process. A missing or failing scanner shows as such, not as zero. |
| E15 | Log bounds | Log lines fill the disk or slow the daemon. | daemon | Daemon log files: a new file each day and at 20 MiB, 200 MiB in total, 14 days, the oldest removed first with a note in the next file. Repeated ssh agent lines are counted instead of written one by one. Writing never blocks the daemon. | Old lines go first. A full disk costs log lines, not the daemon. |
