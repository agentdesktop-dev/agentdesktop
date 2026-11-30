# Sandboxed launches: what was checked where

This table lists the checks that were run by hand and by script against real
boxes, per system, with the commit each result was last measured on. It
complements the unit and integration tests; it is a record, not a test suite.

## Systems

| Column | System |
|---|---|
| Linux | Two virtual machines, Ubuntu 24.04, kernel 6.8.0-151, MXC 1.1.0. A cell holds for both unless it names one. |
| Windows | One virtual machine, Windows 11 Enterprise build 26300.9974, MXC 1.1.0. |
| WSL | Ubuntu 24.04 in WSL 2 on that Windows machine (WSL 3.0.5.0, kernel 6.18.58), MXC 1.1.0 in the distro. The Windows daemon holds session, relay and credential. A cell holds for NAT and for mirrored networking unless it names one. |

Model requests went to an agentgateway; the egress listener for
`egress: gateway` was agentgateway OSS v1.7.0 in standalone mode. Binaries were
cross-built on Linux and their hashes compared on each machine before the
install.

## Reading the cells

- **pass (`commit`)**: measured on that commit of this branch. Later commits
  did not touch the code behind the check, or the cell would name them.
- **n/a**: does not apply to the system; the cell says why where it is not
  obvious.
- Text after the commit is a restriction or a measured value.

## Launch and box boundary

| Check | Linux | Windows | WSL |
|---|---|---|---|
| Claude Code answers in the box (`deny`) | pass (`5427295f`) | pass (`5427295f`) | pass (`5427295f`) |
| OpenCode answers in the box (`deny`) | pass (`5427295f`) | pass (`5427295f`) | pass (`5427295f`) |
| Copilot CLI answers in the box (`deny`) | pass (`5427295f`) | pass (`5427295f`) | pass (`5427295f`) |
| The box is an AppContainer; the executor request says egress `deny` | n/a | pass (`5427295f`, Claude Code; all three programs `a6664210`) | n/a |
| A relay listener of its own per launch, closed after exit | pass (`5427295f`) | n/a under `deny` (the daemon's listener) | pass (`5427295f`): no port on Windows; one named pipe, one client and one forwarder port in the distro, all gone 3 s after exit |
| Six configuration paths in the workspace cannot be written; a normal file can | pass (`5427295f`) | pass (`5427295f`) | pass (`5427295f`) |
| The workspace has no leftover entries after the box | pass (`5427295f`) | pass (`5427295f`) | pass (`5427295f`) |
| `~/.ssh` is empty or unreadable in the box | pass (`5427295f`) | pass (`5427295f`) | pass (`5427295f`) |
| No direct network from the box | pass (`5427295f`) | pass (`5427295f`) | pass (`5427295f`) |
| An outbound request through the relay is refused under `deny` and logged with the session | pass (`5427295f`) | pass (`a6664210`) | pass (`5427295f`) |
| No gateway credential and no pairing in process arguments | pass (`5427295f`) | pass (`a6664210`) | pass (`5427295f`); on Windows 63 of 190 command lines were readable for the search |
| Nothing of Windows visible in the box (`/mnt/c`, interop) | n/a | n/a | pass (`5427295f`) |
| A workspace on a Windows drive is refused | n/a | n/a | not checked |
| Session revoke: the next model request gets `403 pairing_invalid` | pass (`a6664210`) | pass (`a6664210`) | pass (`5427295f`): the launch ends, launcher exit 3 with the revoke line |
| Managed hook and MCP locks reported with the launch | pass (`5427295f`) | pass (`a6664210`, machine policy) | pass (`5427295f`) |
| Integrity watch: a configuration change during the launch is logged and sets `integrityDrift` | pass (`5427295f`) | pass (`a6664210`) | pass (`5427295f`) |
| Read-only configuration from inside the box: in-place write, rename of another file over it, delete and recreate are refused | pass (`2d55506e`) | pass (`43a994a8`), also `ReplaceFile` | pass (`2d55506e`, mirrored) |
| Read-only configuration: a hard link to it is refused | pass (`43a994a8`): "Invalid cross-device link", each such file is a mount of its own | pass (`43a994a8`) | pass (`43a994a8`, mirrored) |
| Read-only configuration: the Windows rename calls (`MoveFileExW` with replace, `FileRenameInfo` and `FileRenameInfoEx` with POSIX semantics) are refused with "Access is denied" | n/a | pass (`43a994a8`): file content and file id unchanged, no drift | n/a |
| Renaming the folder that holds read-only configuration is possible and reported as drift (known limit) | pass (`2d55506e`) | pass (`2d55506e`) | pass (`2d55506e`, mirrored) |
| A worktree's `.git` file is writable and a change is reported as drift (known limit) | pass (`2d55506e`) | pass (`2d55506e`) | pass (`2d55506e`, mirrored) |

## Terminal and endings

| Check | Linux | Windows | WSL |
|---|---|---|---|
| Interactive session on a terminal (prompt, answer, `/exit`) | pass (`5427295f`) | pass (`a6664210`, same terminal) | pass (`5427295f`) |
| Resizing the terminal makes the program redraw at 80 and at 100 columns | pass (`5427295f`) | pass (`a6664210`) | pass (`5427295f`, pseudo-terminal in the distro) |
| Claude Code ended with Ctrl+C: recorded exit code 0, launcher exit 0 | pass (`1f5fcaf7`, one machine, 10 of 10). A further Ctrl+C in the second in which Claude Code shuts down ends the launcher; the launch is then recorded without exit code (10 of 10; documented) | pass (`7bdb40ad`); the recorded code was not read | pass (`1f5fcaf7`, mirrored, 5 of 5) |
| A launch that ends at once (`claude --version`) is recorded as exited with code 0 | pass (`1f5fcaf7`) | pass (`1f5fcaf7`, in a window and in the same terminal) | pass (`1f5fcaf7`, mirrored; both modes `5427295f`) |
| The program's own non-zero exit code is recorded and returned | pass (`1f5fcaf7`) | not checked | pass (`2d55506e`, mirrored) |
| Window or terminal close ends the box | n/a (no window) | pass (`7bdb40ad`) | pass (`5427295f`): box gone after 23 to 62 ms, recorded code 143 |
| Launcher process killed: the box ends | pass (`1f5fcaf7`): box gone after 83 to 183 ms, recorded code 0 (the program ends by itself) | pass (`1f5fcaf7`): box gone after 1.1 s, recorded without exit code | pass (`1f5fcaf7`, mirrored): box gone after 35 ms, recorded without exit code; both modes `5427295f` |
| Daemon stopped during a launch: the box ends, the launcher says why and exits 3 | pass (`5427295f`) | pass (`7bdb40ad`); box gone again on `5427295f`, exit code not read there | pass (`5427295f`), during a clone over ssh |

## Git

| Check | Linux | Windows | WSL |
|---|---|---|---|
| Clone over HTTPS through the relay; a repository outside the allowed prefix is refused | pass (`5427295f`) | pass (`5427295f`) | pass (`5427295f`) |
| Clone and push over ssh through the agent broker | pass (`5427295f`) | pass (`5427295f`, clone) | pass (`5427295f`), with a key in the Windows OpenSSH agent and with a key in the distro's agent |
| A host outside `git.ssh.hosts` is refused with a message that names the setting; a second configured host works | pass (`1f5fcaf7`, one machine) | pass (`a98515f9`) | pass (`5427295f`) |
| Keys outside `git.ssh.keys` are not listed and cannot sign; `['*']` offers all keys, an empty list none | pass (`1f5fcaf7`, one machine) | pass (`1f5fcaf7`) | pass (mirrored `139ed831`, NAT `1c5f882c`) |
| Add, remove, lock, unlock and extension requests to the agent are refused and logged with their name; the agent's keys are unchanged | pass (`1f5fcaf7`, one machine) | pass (`1f5fcaf7`) | pass (mirrored `139ed831`, NAT `1c5f882c`) |
| A port other than 22 is refused with a message that names the rule | pass (`5427295f`) | pass under `gateway` (`5427295f`); under `deny` ssh reports its own "Connection refused" (documented limit) | pass (`5427295f`) |
| Agent requests are limited per launch (10 signs a second, burst 20; 20 other requests a second, burst 40) | pass (`5427295f`) | pass (`5427295f`) | pass (`5427295f`); with a distro key mirrored only |
| Session revoke during a clone over ssh cuts the transfer; the agent and the ssh legs are closed afterwards | pass (`1f5fcaf7`, one machine): ssh gone after 32 to 53 ms. The launch keeps running without access | pass (`1f5fcaf7`): ssh gone after 109 ms. The launch keeps running; its model requests get `403 pairing_invalid` | pass (`5427295f`): ssh gone after 239 to 343 ms. The launch ends |
| `known_hosts`: the user's entries for configured hosts are seeded, a wrong host key is refused, a first contact is written to the launch's file only | pass (`1f5fcaf7`, one machine) | pass (`1f5fcaf7`) | pass (mirrored `139ed831`, NAT `1c5f882c`) |

## Outbound requests through a gateway (`egress: gateway`)

| Check | Linux | Windows | WSL |
|---|---|---|---|
| `gateway` without `egressProxy`, or with an `http://` URL, is refused at daemon start | pass (`5427295f`) | pass (`5427295f` for the URL, `60edfd74` for the missing key) | n/a (the Windows daemon's configuration) |
| An allowed host is reached; the gateway's log line carries session and program | pass (`5427295f`) | pass (`5427295f`) | pass (`5427295f`) |
| A host that is not listed is refused (`403 egress_refused`); plain HTTP 200 and 404 | pass (`5427295f`) | pass (`5427295f`) | pass (`5427295f`) |
| The daemon logs each closed tunnel with byte counts | pass (`5427295f`) | pass (`5427295f`) | pass (`5427295f`) |
| Still no direct network | pass (`5427295f`) | pass (`5427295f`) | pass (`5427295f`) |
| Session revoke cuts a running download | pass (`5427295f`) | pass (`e31a9cda`) | pass (`5427295f`): gone after 151 to 198 ms |
| The launch's listener refuses other processes and users | pass (`5427295f`) | pass (`e31a9cda`): same user outside the box, SYSTEM and a second box | pass (`6d9236b7`): another uid on the forwarder port, another process on the pipe. The same uid in the distro outside the box is served (documented limit) |
| The gateway credential is not in process arguments, environments or the launch directory | pass (`5427295f`) | pass (`e31a9cda`) | pass (`5427295f`) |
| The launch's listener is closed after exit | pass (`5427295f`) | pass (`e31a9cda`) | pass (`5427295f`) |
| Node.js `fetch` fails closed | pass (`5427295f`) | pass (`e31a9cda`) | pass (`5427295f`), also with `NODE_USE_ENV_PROXY=1` |
| Git over HTTPS and over ssh still work | pass (`5427295f`) | pass (`5427295f`) | pass (`5427295f`) |
| Claude Code, OpenCode and Copilot CLI answer | pass (`5427295f`) | pass (`5427295f`) | pass (`5427295f`) |
| Playwright in the box: an external page is refused under `deny` and opens under `gateway` when allowed | pass (`5427295f`) | n/a (no Node.js in the Windows box) | `gateway`: pass (`270d07be`). `deny`: pass with curl (`5427295f`); Playwright itself `a6664210`, mirrored |
| A gateway route without host names: an unlisted host is reached | pass (`5427295f`) | pass (`5427295f`) | pass (`5427295f`) |
| Such a route: loopback, link-local and metadata addresses are refused by the relay itself | pass (`5427295f`) | pass (`5427295f`) | pass (`5427295f`) |

With a route without host names the relay passes names and other private
addresses on to the gateway: the name `metadata.google.internal` and a private
address the gateway host can reach were not refused by the relay. The
gateway's policy decides for both.

## Wrap mode, scan, packaging, logs, tests

| Check | Linux | Windows | WSL |
|---|---|---|---|
| Violation scan and wrap posture: a run outside the box is counted, a boxed run is not | pass (`5427295f`) | pass (`a6664210`) | pass (`ca6d17c4`); scanner states, posture and a second distro mirrored only (`ca6d17c4` to `1c5f882c`); scanner state `ok` read on `5427295f` |
| The package recipe builds; the launcher equals the template | pass (`5427295f`, `.deb`) | pass (`a6664210`, MSI built and signature checked, not installed) | pass (`5427295f`): the package's launcher starts a launch from the distro and refuses to run inside a box |
| Daemon log files: permissions, restart continues the file, age limit, size limits under a flood, a full disk costs lines and not the daemon | pass (`5427295f`) | pass (`5427295f`) | n/a (logged by the Windows daemon) |
| Unit tests | pass (`1f5fcaf7`, on the build machine: agent 1,821, integration 16, core 179) | pass (`1f5fcaf7`, agent: 1,372 passed, 2 ignored, three runs) | n/a (the helper is the Linux build) |

## Not checked

- The service executables on Windows and Linux, and so the system daemon with
  its default log location.
- macOS (not changed by this work), AArch64, distributions other than
  Ubuntu 24.04, Windows 10, a physical Windows machine, MXC versions other
  than 1.1.0.
- Installing the MSI; the per-user variant of the managed locks on Windows.
- A workspace on a Windows drive in WSL (refused by design).
- Terminal resize by hand in Windows Terminal for a WSL launch (checked with a
  pseudo-terminal in the distro).
- Ending Claude Code with Ctrl+C on Windows with the recorded exit code read.
- WSL in one networking mode only: the scan checks beyond counting, the key
  policy and `known_hosts` checks on one commit per mode as named in the
  cells.
- Git over ssh: the limit of 256 keys, a configuration reload during a launch,
  an agent that answers slower than 5 seconds, a locked agent, a
  destination-constrained key on Windows.
- The device field in the gateway's log line for a launch from Windows or WSL
  (the test token carried no such claim).
- Claude Code's own save of a read-only configuration file on Windows:
  Claude Code's permission check stopped the write before the file system was
  asked. The Windows rename calls a program can use for such a save were
  tried directly and are refused (see the table).
