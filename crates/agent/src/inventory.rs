//! The inventory the daemon publishes, assembled program by program.
//!
//! Every report covers every program the daemon scans, each with a state:
//! found, not found, or stale. A program whose discovery does not finish (it
//! failed, timed out, or an earlier scan of it is still running) is stale: it
//! must not be reported as removed, nor hold back what the other programs
//! found. Each program's last finished scan is kept here and stands in for
//! that program until it finishes again; the stale entry says when that scan
//! finished and why the latest did not.

use std::{
    collections::BTreeMap,
    time::{SystemTime, UNIX_EPOCH},
};

use agentdesktop_core::model::{Discovery, ProgramScan, ScanState};

use crate::reconcile::DiscoveryScan;

/// Each program's last finished scan.
#[derive(Default)]
pub struct InventoryHistory {
    last: BTreeMap<&'static str, LastScan>,
}

struct LastScan {
    found: Discovery,
    /// When it finished, in seconds since the Unix epoch.
    unix_seconds: u64,
}

impl InventoryHistory {
    /// The inventory to publish after `scan`, which finished at `now`, with
    /// one `programs` entry per program in the scan, in the scan's order,
    /// holding what it found. The flat `agents` and `model_runtimes` hold the
    /// same entries.
    ///
    /// A program that finished reports what it found now, and is `Found` or
    /// `NotFound`. Any other program is `Stale`, with when it last finished
    /// (0 if never) and why, and reports what its last finished scan found.
    ///
    /// Only a stale program carries a time, and that time does not move
    /// while it stays stale. A program that finished carries none, so the
    /// same state publishes an equal inventory and is not sent again.
    pub fn update(&mut self, scan: DiscoveryScan, now: SystemTime) -> Discovery {
        let now = now
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        let mut inventory = Discovery {
            agents: Vec::new(),
            model_runtimes: Vec::new(),
            programs: Vec::new(),
        };
        for program in scan.programs {
            let mut status = match program.outcome {
                Ok(found) => {
                    let state = if found.agents.is_empty() && found.model_runtimes.is_empty() {
                        ScanState::NotFound
                    } else {
                        ScanState::Found
                    };
                    self.last.insert(
                        program.program,
                        LastScan {
                            found,
                            unix_seconds: now,
                        },
                    );
                    ProgramScan {
                        program: program.program.to_owned(),
                        state,
                        last_scanned_unix_seconds: 0,
                        reason: String::new(),
                        agents: Vec::new(),
                        model_runtimes: Vec::new(),
                    }
                }
                Err(failure) => ProgramScan {
                    program: program.program.to_owned(),
                    state: ScanState::Stale,
                    last_scanned_unix_seconds: self
                        .last
                        .get(program.program)
                        .map_or(0, |last| last.unix_seconds),
                    reason: failure.to_string(),
                    agents: Vec::new(),
                    model_runtimes: Vec::new(),
                },
            };
            if let Some(last) = self.last.get(program.program) {
                status.agents.clone_from(&last.found.agents);
                status.model_runtimes.clone_from(&last.found.model_runtimes);
                inventory.agents.extend(last.found.agents.iter().cloned());
                inventory
                    .model_runtimes
                    .extend(last.found.model_runtimes.iter().cloned());
            }
            inventory.programs.push(status);
        }
        inventory
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::{
        path::Path,
        time::{Duration, SystemTime, UNIX_EPOCH},
    };

    use agentdesktop_core::model::{Agent, Discovery, LocalModel, ModelRuntime, ScanState};

    use super::InventoryHistory;
    use crate::reconcile::{DiscoveryScan, ProgramScan, ScanFailure};

    /// What a program reports: one agent of its own kind, and for `ollama` a
    /// model runtime.
    pub(crate) fn found(program: &str, version: &str) -> Discovery {
        Discovery {
            agents: vec![Agent {
                kind: program.to_owned(),
                executable: Path::new("/usr/bin").join(program),
                version: Some(version.to_owned()),
                mcp_servers: Vec::new(),
                skills: Vec::new(),
            }],
            model_runtimes: if program == "ollama" {
                vec![ModelRuntime {
                    kind: program.to_owned(),
                    models: vec![LocalModel {
                        name: format!("model-{version}"),
                    }],
                }]
            } else {
                Vec::new()
            },
            programs: Vec::new(),
        }
    }

    pub(crate) fn scan(
        programs: impl IntoIterator<Item = (&'static str, Result<Discovery, ScanFailure>)>,
    ) -> DiscoveryScan {
        DiscoveryScan {
            programs: programs
                .into_iter()
                .map(|(program, outcome)| ProgramScan { program, outcome })
                .collect(),
        }
    }

    fn versions(inventory: &Discovery) -> Vec<(String, Option<String>)> {
        inventory
            .agents
            .iter()
            .map(|agent| (agent.kind.clone(), agent.version.clone()))
            .collect()
    }

    fn agent(kind: &str, version: &str) -> (String, Option<String>) {
        (kind.to_owned(), Some(version.to_owned()))
    }

    fn at(unix_seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(unix_seconds)
    }

    type State = (String, ScanState, u64, String);

    /// Each program's state, without what it found.
    fn states(inventory: &Discovery) -> Vec<State> {
        inventory
            .programs
            .iter()
            .map(|program| {
                (
                    program.program.clone(),
                    program.state,
                    program.last_scanned_unix_seconds,
                    program.reason.clone(),
                )
            })
            .collect()
    }

    fn status(program: &str, state: ScanState) -> State {
        (program.to_owned(), state, 0, String::new())
    }

    fn found_status(program: &str) -> State {
        status(program, ScanState::Found)
    }

    fn stale(program: &str, last_scanned_unix_seconds: u64, reason: &str) -> State {
        (
            program.to_owned(),
            ScanState::Stale,
            last_scanned_unix_seconds,
            reason.to_owned(),
        )
    }

    #[test]
    fn a_program_that_did_not_finish_keeps_only_its_own_last_entries() {
        let mut history = InventoryHistory::default();
        let first = history.update(
            scan([
                ("codex", Ok(found("codex", "1"))),
                ("ollama", Ok(found("ollama", "1"))),
                ("cursor", Ok(found("cursor", "1"))),
            ]),
            at(1_000),
        );
        assert_eq!(
            versions(&first),
            [
                agent("codex", "1"),
                agent("ollama", "1"),
                agent("cursor", "1")
            ]
        );
        assert_eq!(
            states(&first),
            [
                found_status("codex"),
                found_status("ollama"),
                found_status("cursor")
            ]
        );

        // Ollama times out: the others report what they found now, and
        // Ollama's agent and model runtime stay as last seen, marked stale.
        let second = history.update(
            scan([
                ("codex", Ok(found("codex", "2"))),
                (
                    "ollama",
                    Err(ScanFailure::TimedOut(Duration::from_secs(60))),
                ),
                (
                    "cursor",
                    Ok(Discovery {
                        agents: Vec::new(),
                        model_runtimes: Vec::new(),
                        programs: Vec::new(),
                    }),
                ),
            ]),
            at(2_000),
        );
        assert_eq!(
            versions(&second),
            [agent("codex", "2"), agent("ollama", "1")]
        );
        assert_eq!(second.model_runtimes, found("ollama", "1").model_runtimes);
        assert_eq!(
            states(&second),
            [
                found_status("codex"),
                stale("ollama", 1_000, "timed out after 60s"),
                status("cursor", ScanState::NotFound),
            ]
        );
        // Each program holds what it found, or last found.
        assert_eq!(second.programs[0].agents, found("codex", "2").agents);
        assert_eq!(second.programs[1].agents, found("ollama", "1").agents);
        assert_eq!(
            second.programs[1].model_runtimes,
            found("ollama", "1").model_runtimes
        );
        assert!(second.programs[2].agents.is_empty());

        // Still running later: the entry keeps when Ollama last finished, so
        // only the reason tells the two apart.
        let waiting = history.update(
            scan([
                ("codex", Ok(found("codex", "2"))),
                ("ollama", Err(ScanFailure::StillRunning)),
                ("cursor", Ok(found("cursor", "1"))),
            ]),
            at(3_000),
        );
        assert_eq!(
            states(&waiting)[1],
            stale("ollama", 1_000, "still running from an earlier scan")
        );
        let again = history.update(
            scan([
                ("codex", Ok(found("codex", "2"))),
                ("ollama", Err(ScanFailure::StillRunning)),
                ("cursor", Ok(found("cursor", "1"))),
            ]),
            at(4_000),
        );
        assert_eq!(again, waiting, "an unchanged state must not be republished");

        // Once Ollama finishes again, its fresh results replace the old ones
        // and it is no longer stale.
        let third = history.update(
            scan([
                ("codex", Ok(found("codex", "2"))),
                ("ollama", Ok(found("ollama", "3"))),
                ("cursor", Ok(found("cursor", "3"))),
            ]),
            at(5_000),
        );
        assert_eq!(
            versions(&third),
            [
                agent("codex", "2"),
                agent("ollama", "3"),
                agent("cursor", "3")
            ]
        );
        assert_eq!(third.model_runtimes, found("ollama", "3").model_runtimes);
        assert_eq!(
            states(&third),
            [
                found_status("codex"),
                found_status("ollama"),
                found_status("cursor")
            ]
        );
    }

    #[test]
    fn a_program_that_never_finished_reports_nothing_and_was_never_scanned() {
        let mut history = InventoryHistory::default();
        let inventory = history.update(
            scan([
                (
                    "codex",
                    Err(ScanFailure::Failed("task panicked".to_owned())),
                ),
                ("cursor", Ok(found("cursor", "1"))),
            ]),
            at(1_000),
        );
        assert_eq!(versions(&inventory), [agent("cursor", "1")]);
        assert_eq!(
            states(&inventory),
            [
                stale("codex", 0, "failed: task panicked"),
                found_status("cursor")
            ]
        );
    }
}
