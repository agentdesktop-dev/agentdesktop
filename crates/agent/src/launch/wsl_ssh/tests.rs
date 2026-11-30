//! The helper's ssh setup in a distro: the `ssh_config` and `known_hosts` it
//! writes and the checks that decide whether it sets anything up.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use super::*;

const LAUNCH_DIR: &str = "/home/dev/.local/state/agentdesktop/wsl-launches/0123456789abcdef";
const CONNECTOR: &str = "/usr/bin/agentdesktop";

fn hosts(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

fn config(names: &[&str], connector: &str) -> Result<String, String> {
    ssh_config_for_distro(
        Path::new(LAUNCH_DIR),
        &hosts(names),
        Path::new(connector),
        41234,
    )
}

/// The blocks of an ssh_config: the host of each `Host` line and its
/// directives. Directives before the first `Host` land under `""`. Lines
/// that are neither a comment, a `Host` line nor an indented directive are a
/// failure of the test.
fn blocks(text: &str) -> Vec<(String, Vec<(String, String)>)> {
    let mut out: Vec<(String, Vec<(String, String)>)> = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(host) = line.strip_prefix("Host ") {
            out.push((host.to_owned(), Vec::new()));
        } else if line.starts_with('\t') || line.starts_with("  ") {
            let (name, value) = line.trim().split_once(' ').unwrap_or((line.trim(), ""));
            if out.is_empty() {
                out.push((String::new(), Vec::new()));
            }
            out.last_mut()
                .unwrap()
                .1
                .push((name.to_owned(), value.to_owned()));
        } else {
            panic!("a line that is no comment, Host line or directive: {line:?}");
        }
    }
    out
}

fn directive<'b>(block: &'b [(String, String)], name: &str) -> Vec<&'b str> {
    block
        .iter()
        .filter(|(directive, _)| directive.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
        .collect()
}

/// The words a POSIX shell makes of `text` (quotes and backslashes only).
fn shell_words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' => {
                if in_word {
                    words.push(std::mem::take(&mut word));
                    in_word = false;
                }
            }
            '\'' => {
                in_word = true;
                for inner in chars.by_ref() {
                    if inner == '\'' {
                        break;
                    }
                    word.push(inner);
                }
            }
            '"' => {
                in_word = true;
                while let Some(inner) = chars.next() {
                    match inner {
                        '"' => break,
                        '\\' => match chars.peek() {
                            Some('"' | '\\' | '$' | '`') => word.push(chars.next().unwrap()),
                            _ => word.push('\\'),
                        },
                        other => word.push(other),
                    }
                }
            }
            '\\' => {
                in_word = true;
                if let Some(next) = chars.next() {
                    word.push(next);
                }
            }
            other => {
                in_word = true;
                word.push(other);
            }
        }
    }
    if in_word {
        words.push(word);
    }
    words
}

/// What ssh runs for a `ProxyCommand` value when it connects to port 22:
/// its `%%` is a `%`, its `%p` the port, then the shell splits it. Any other
/// `%` would be a token of ssh's.
fn proxy_argv(value: &str) -> Vec<String> {
    proxy_argv_for_port(value, 22)
}

fn proxy_argv_for_port(value: &str, port: u16) -> Vec<String> {
    let mut expanded = String::new();
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c == '%' {
            match chars.next() {
                Some('%') => expanded.push('%'),
                Some('p') => expanded.push_str(&port.to_string()),
                other => panic!("a % token other than %% or %p in {value:?}: {other:?}"),
            }
            continue;
        }
        expanded.push(c);
    }
    shell_words(&expanded)
}

#[test]
fn the_config_has_one_block_per_host_in_order_and_nothing_else() {
    let text = config(&["git.example.com", "code.example.org"], CONNECTOR).unwrap();
    let parsed = blocks(&text);
    let names: Vec<&str> = parsed.iter().map(|(host, _)| host.as_str()).collect();
    assert_eq!(names, ["git.example.com", "code.example.org"], "{text}");
    for (host, block) in &parsed {
        let mut directives: Vec<String> = block
            .iter()
            .map(|(name, _)| name.to_ascii_lowercase())
            .collect();
        directives.sort();
        assert_eq!(
            directives,
            [
                "identitiesonly",
                "proxycommand",
                "stricthostkeychecking",
                "userknownhostsfile"
            ],
            "{host}: {text}"
        );
    }
}

#[test]
fn each_host_goes_through_the_connector_to_the_forwarder_and_the_leg_of_its_position() {
    let text = config(&["git.example.com", "code.example.org"], CONNECTOR).unwrap();
    let parsed = blocks(&text);
    for (index, (host, block)) in parsed.iter().enumerate() {
        let proxy = directive(block, "ProxyCommand");
        assert_eq!(proxy.len(), 1, "{host}");
        assert_eq!(
            proxy_argv(proxy[0]),
            [
                CONNECTOR.to_owned(),
                "--box-ssh-relay".to_owned(),
                "10.0.2.2:41234".to_owned(),
                format!("ssh-leg-{index}.agentdesktop.invalid:22"),
            ],
            "{host}: {text}"
        );
        // The port ssh was asked for reaches the connector, which refuses
        // one other than 22.
        assert_eq!(
            proxy_argv_for_port(proxy[0], 2222)[3],
            format!("ssh-leg-{index}.agentdesktop.invalid:2222"),
            "{host}: {text}"
        );
    }
}

#[test]
fn host_keys_are_kept_in_the_launchs_file_with_accept_new_and_no_other_identity_source() {
    let text = config(&["git.example.com"], CONNECTOR).unwrap();
    let block = &blocks(&text)[0].1;
    let known = directive(block, "UserKnownHostsFile");
    assert_eq!(
        shell_words(known[0]),
        [format!("{LAUNCH_DIR}/known_hosts")],
        "{text}"
    );
    assert_eq!(directive(block, "StrictHostKeyChecking"), ["accept-new"]);
    assert_eq!(directive(block, "IdentitiesOnly"), ["no"]);
    for forbidden in ["IdentityAgent", "HostName", "Port", "IdentityFile", "User"] {
        assert!(
            directive(block, forbidden).is_empty(),
            "{forbidden}: {text}"
        );
    }
}

#[test]
fn a_connector_path_with_a_space_a_quote_or_a_percent_reaches_ssh_as_one_word() {
    for path in [
        "/home/dev user/bin/agentdesktop",
        "/home/o'brien/bin/agentdesktop",
        "/opt/50%/agentdesktop",
        "/opt/a\"b$c`d\\e/agentdesktop",
    ] {
        let text = config(&["git.example.com"], path).unwrap();
        let block = &blocks(&text)[0].1;
        let argv = proxy_argv(directive(block, "ProxyCommand")[0]);
        assert_eq!(argv[0], path, "{text}");
        assert_eq!(argv.len(), 4, "{argv:?}");
    }
}

#[test]
fn a_connector_path_with_a_newline_or_control_character_is_refused() {
    for path in [
        "/opt/a\nb/agentdesktop",
        "/opt/a\rb/agentdesktop",
        "/opt/a\0b/agentdesktop",
        "/opt/a\u{1b}b/agentdesktop",
        "relative/agentdesktop",
        "",
    ] {
        assert!(config(&["git.example.com"], path).is_err(), "{path:?}");
    }
}

#[test]
fn hostile_host_strings_cannot_inject_config_lines_and_newlines_or_whitespace_are_refused() {
    for host in [
        "evil.example.com\nProxyCommand touch /tmp/x",
        "evil.example.com\r\nProxyCommand touch /tmp/x",
        "evil.example.com ProxyCommand=touch",
        "a b",
        "a\tb",
        "a\u{b}b",
        "a\0b",
        " a",
        "a ",
        "",
        "*",
        "a*",
        "a?",
        "!a",
        "%h",
        "a%h",
        "a/b",
        "h:22",
        "https://git.example.com",
        "a,b",
        "#a",
        "-oProxyCommand=touch",
        "a=b",
        "a\"b",
        "a'b",
    ] {
        for others in [vec![], vec!["fine.example.com"]] {
            let mut all = others.clone();
            all.push(host);
            let result = config(&all, CONNECTOR);
            assert!(result.is_err(), "{host:?} among {others:?}: {result:?}");
        }
    }
}

#[test]
fn a_valid_host_list_never_makes_a_line_that_is_not_a_comment_a_host_line_or_a_directive() {
    let names = ["a", "git.example.com", "10.1.2.3", "x-y.z0.example.org"];
    let text = config(&names, CONNECTOR).unwrap();
    // `blocks` panics on any other line.
    let parsed = blocks(&text);
    assert_eq!(parsed.len(), names.len());
}

// --- known_hosts

#[derive(Default)]
struct Lookup {
    by_host: HashMap<String, Vec<String>>,
    asked: Mutex<Vec<String>>,
}

impl Lookup {
    fn with(entries: &[(&str, &[&str])]) -> Self {
        Self {
            by_host: entries
                .iter()
                .map(|(host, lines)| {
                    (
                        (*host).to_owned(),
                        lines.iter().map(|line| (*line).to_owned()).collect(),
                    )
                })
                .collect(),
            asked: Mutex::default(),
        }
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

impl KnownHostsLookup for Lookup {
    fn lookup(&self, host: &str) -> Vec<String> {
        self.asked.lock().unwrap().push(host.to_owned());
        self.by_host.get(host).cloned().unwrap_or_default()
    }
}

const SEED_A: &str = "git.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB";
const USER_A: &str = "git.example.com ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7";
const USER_B: &str =
    "code.example.org ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTY";
const HASHED: &str = "|1|c2FsdHNhbHRzYWx0c2FsdA==|aGFzaGhhc2hoYXNoaGFzaA== ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAICAgIC";

#[test]
fn the_seeds_come_first_then_the_users_entries_of_each_granted_host_in_order() {
    let lookup = Lookup::with(&[
        ("git.example.com", &[USER_A]),
        ("code.example.org", &[USER_B]),
    ]);
    let lines = known_hosts_lines(
        &[SEED_A.to_owned()],
        &hosts(&["git.example.com", "code.example.org"]),
        &lookup,
    );
    assert_eq!(lines, [SEED_A, USER_A, USER_B]);
}

#[test]
fn only_the_granted_hosts_are_looked_up_each_once() {
    let lookup = Lookup::with(&[
        ("git.example.com", &[USER_A]),
        ("other.example.net", &["other.example.net ssh-ed25519 AAAA"]),
    ]);
    let lines = known_hosts_lines(
        &[],
        &hosts(&["git.example.com", "code.example.org"]),
        &lookup,
    );
    assert_eq!(lookup.asked(), ["git.example.com", "code.example.org"]);
    assert_eq!(lines, [USER_A]);
}

#[test]
fn comments_blank_lines_and_duplicates_are_dropped() {
    let lookup = Lookup::with(&[(
        "git.example.com",
        &[
            "# Host git.example.com found: line 3",
            "",
            "   ",
            USER_A,
            // The same entry again, once with whitespace around it.
            "  git.example.com ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7  ",
            // What the grant already seeded.
            SEED_A,
            "#another comment",
        ],
    )]);
    let lines = known_hosts_lines(&[SEED_A.to_owned()], &hosts(&["git.example.com"]), &lookup);
    assert_eq!(lines, [SEED_A, USER_A]);
}

#[test]
fn comments_and_duplicates_among_the_seeds_are_dropped_too() {
    let lookup = Lookup::default();
    let lines = known_hosts_lines(
        &[
            "# a comment".to_owned(),
            SEED_A.to_owned(),
            SEED_A.to_owned(),
            String::new(),
        ],
        &hosts(&["git.example.com"]),
        &lookup,
    );
    assert_eq!(lines, [SEED_A]);
}

#[test]
fn a_hashed_entry_passes_untouched() {
    let lookup = Lookup::with(&[("git.example.com", &[HASHED])]);
    let lines = known_hosts_lines(&[], &hosts(&["git.example.com"]), &lookup);
    assert_eq!(lines, [HASHED]);
}

#[test]
fn without_seeds_or_entries_the_file_is_empty() {
    let lookup = Lookup::default();
    assert!(known_hosts_lines(&[], &hosts(&["git.example.com"]), &lookup).is_empty());
}

// --- The checks before the setup

fn executable_in(dirs: &'static [&'static str]) -> impl Fn(&Path) -> bool {
    move |path: &Path| dirs.iter().any(|dir| path == Path::new(dir).join("ssh"))
}

fn dirs() -> Vec<PathBuf> {
    vec![PathBuf::from("/usr/local/bin"), PathBuf::from("/usr/bin")]
}

fn refusal(
    is_executable: &dyn Fn(&Path) -> bool,
    helper: &str,
    readonly: &[&str],
) -> Option<String> {
    let readonly: Vec<PathBuf> = readonly.iter().map(PathBuf::from).collect();
    ssh_setup_refusal(&dirs(), is_executable, Path::new(helper), &readonly)
}

#[test]
fn with_ssh_in_the_distro_and_the_helper_in_a_read_only_grant_nothing_is_refused() {
    let present = executable_in(&["/usr/bin"]);
    assert_eq!(refusal(&present, CONNECTOR, &["/usr/bin", "/lib"]), None);
    // The grant may be the file itself.
    assert_eq!(refusal(&present, CONNECTOR, &[CONNECTOR]), None);
    // A directory deeper in.
    assert_eq!(
        refusal(&present, "/opt/tools/bin/agentdesktop", &["/opt/tools"]),
        None
    );
}

#[test]
fn without_ssh_in_the_distro_there_is_one_line_naming_ssh() {
    let absent = executable_in(&[]);
    let line = refusal(&absent, CONNECTOR, &["/usr/bin"]).expect("a refusal");
    assert!(!line.contains('\n'), "{line:?}");
    assert!(line.contains("ssh"), "{line}");
    // A file named ssh that cannot be executed is no ssh.
    let not_executable = |_: &Path| false;
    assert!(refusal(&not_executable, CONNECTOR, &["/usr/bin"]).is_some());
}

#[test]
fn a_helper_binary_outside_every_read_only_grant_is_one_line_naming_the_binary() {
    let present = executable_in(&["/usr/bin"]);
    let helper = "/home/dev/bin/agentdesktop";
    let line = refusal(&present, helper, &["/usr/bin", "/lib"]).expect("a refusal");
    assert!(!line.contains('\n'), "{line:?}");
    assert!(line.contains(helper), "{line}");
}

#[test]
fn a_grant_that_only_merely_starts_like_the_helpers_directory_does_not_count() {
    let present = executable_in(&["/usr/bin"]);
    assert!(
        refusal(
            &present,
            CONNECTOR,
            &["/usr/bin2", "/usr/bi", "/usr/bin-old"]
        )
        .is_some()
    );
}

#[test]
fn dot_dot_components_cannot_lead_the_helper_into_a_grant_it_is_not_in() {
    let present = executable_in(&["/usr/bin"]);
    assert!(
        refusal(
            &present,
            "/usr/bin/../../home/dev/agentdesktop",
            &["/usr/bin"]
        )
        .is_some()
    );
}

#[test]
fn both_problems_still_make_one_line() {
    let absent = executable_in(&[]);
    let line = refusal(&absent, "/home/dev/bin/agentdesktop", &["/usr/bin"]).expect("a refusal");
    assert!(!line.contains('\n'), "{line:?}");
}

// --- The user's entries, read with ssh-keygen

#[test]
fn the_output_of_ssh_keygen_gives_its_entries_without_comments_or_blank_lines() {
    let output = format!(
        "# Host git.example.com found: line 3\n{USER_A}\n\n# Host git.example.com found: line 9\n{HASHED}\r\n"
    );
    assert_eq!(keygen_entries(output.as_bytes()), [USER_A, HASHED]);
    assert!(keygen_entries(b"").is_empty());
    assert!(keygen_entries(b"\xff\xfe# not text\n").len() <= 1);
}

/// `ssh-keygen` on this machine, if there is one.
fn installed_ssh_keygen() -> Option<PathBuf> {
    let dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|path| std::env::split_paths(&path).collect())
        .unwrap_or_default();
    find_program(&dirs, "ssh-keygen", &|path: &Path| path.is_file())
}

#[tokio::test]
async fn the_lookup_asks_ssh_keygen_for_the_host_when_it_is_installed() {
    let Some(program) = installed_ssh_keygen() else {
        eprintln!("ssh-keygen is not installed; skipped");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("known_hosts");
    let entry = "git.example.invalid ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB";
    std::fs::write(
        &file,
        format!("other.example.invalid ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIC\n{entry}\n"),
    )
    .unwrap();
    let runner = KeygenRunner {
        file: Some(file.clone()),
        ..KeygenRunner::new(program)
    };
    let found = runner
        .lookup_all(&hosts(&[
            "git.example.invalid",
            "none.example.invalid",
            // A name that is no bare host never reaches ssh-keygen.
            "-f/etc/passwd",
            "*",
        ]))
        .await;
    assert_eq!(found.lookup("git.example.invalid"), [entry]);
    assert!(found.lookup("none.example.invalid").is_empty());
    assert!(found.lookup("-f/etc/passwd").is_empty());
    assert!(found.lookup("*").is_empty());
}

/// A stand-in for `ssh-keygen` running `body`.
fn fake_keygen(dir: &Path, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let source = dir.join("source");
    std::fs::write(&source, format!("#!/bin/sh\n{body}\n")).unwrap();
    let path = dir.join("ssh-keygen");
    // Copied by a child process, so no descriptor open for writing is
    // inherited by a fork elsewhere in the tests (ETXTBSY).
    assert!(
        std::process::Command::new("cp")
            .arg(&source)
            .arg(&path)
            .status()
            .unwrap()
            .success()
    );
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[tokio::test]
async fn a_lookup_that_hangs_gives_nothing_within_its_limit_and_the_total_is_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let runner = KeygenRunner {
        per_host: Duration::from_millis(200),
        total: Duration::from_millis(500),
        ..KeygenRunner::new(fake_keygen(dir.path(), "sleep 30"))
    };
    let started = std::time::Instant::now();
    let names: Vec<String> = (0..10).map(|n| format!("h{n}.example.invalid")).collect();
    let found = runner.lookup_all(&names).await;
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    assert!(names.iter().all(|name| found.lookup(name).is_empty()));
}

#[tokio::test]
async fn the_output_read_from_one_lookup_is_capped_at_whole_lines() {
    let dir = tempfile::tempdir().unwrap();
    let line = "git.example.invalid ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEB";
    let runner = KeygenRunner {
        max_bytes: 4096,
        ..KeygenRunner::new(fake_keygen(
            dir.path(),
            &format!("while :; do echo '{line}'; done"),
        ))
    };
    let found = runner.lookup_all(&hosts(&["git.example.invalid"])).await;
    let lines = found.lookup("git.example.invalid");
    assert!(!lines.is_empty());
    assert!(lines.len() <= 4096 / (line.len() + 1), "{}", lines.len());
    assert!(lines.iter().all(|got| got == line));
}

#[test]
fn ssh_keygen_is_found_like_ssh_in_the_directories_given() {
    let present = |path: &Path| path == Path::new("/usr/bin/ssh-keygen");
    assert_eq!(
        find_program(&dirs(), "ssh-keygen", &present),
        Some(PathBuf::from("/usr/bin/ssh-keygen"))
    );
    let none = |_: &Path| false;
    assert_eq!(find_program(&dirs(), "ssh-keygen", &none), None);
    // A relative directory never counts.
    assert_eq!(
        find_program(&[PathBuf::from("bin")], "ssh-keygen", &|_: &Path| true),
        None
    );
}

#[test]
fn a_launch_directory_with_a_dollar_sign_is_refused() {
    for dir in [
        "/home/dev/${HOME}/state",
        "/home/dev$x/state",
        "/home/dev/$/state",
    ] {
        assert!(
            ssh_config_for_distro(
                Path::new(dir),
                &hosts(&["git.example.com"]),
                Path::new(CONNECTOR),
                41234
            )
            .is_err(),
            "{dir}"
        );
    }
}
