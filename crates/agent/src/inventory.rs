//! The inventory the daemon publishes, assembled program by program.
//!
//! A program whose discovery does not finish (it failed, timed out, or an
//! earlier scan of it is still running) must not be reported as removed, nor
//! hold back what the other programs found. Each program's last finished scan
//! is kept here, and stands in for that program until it finishes again.

use std::collections::BTreeMap;

use agentdesktop_core::model::Discovery;

use crate::reconcile::DiscoveryScan;

/// Each program's last finished scan.
#[derive(Default)]
pub struct InventoryHistory {
    last: BTreeMap<&'static str, Discovery>,
}

impl InventoryHistory {
    /// The inventory to publish after `scan`: what each program that finished
    /// found, and for every other program what its last finished scan found
    /// (nothing, if it never finished). Programs keep the scan's order.
    pub fn update(&mut self, scan: DiscoveryScan) -> Discovery {
        let mut inventory = Discovery {
            agents: Vec::new(),
            model_runtimes: Vec::new(),
        };
        for program in scan.programs {
            if let Ok(found) = program.outcome {
                self.last.insert(program.program, found);
            }
            if let Some(found) = self.last.get(program.program) {
                inventory.agents.extend(found.agents.iter().cloned());
                inventory
                    .model_runtimes
                    .extend(found.model_runtimes.iter().cloned());
            }
        }
        inventory
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::{path::Path, time::Duration};

    use agentdesktop_core::model::{Agent, Discovery, LocalModel, ModelRuntime};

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

    #[test]
    fn a_program_that_did_not_finish_keeps_only_its_own_last_entries() {
        let mut history = InventoryHistory::default();
        let first = history.update(scan([
            ("codex", Ok(found("codex", "1"))),
            ("ollama", Ok(found("ollama", "1"))),
            ("cursor", Ok(found("cursor", "1"))),
        ]));
        assert_eq!(
            versions(&first),
            [
                agent("codex", "1"),
                agent("ollama", "1"),
                agent("cursor", "1")
            ]
        );

        // Ollama times out: the others report what they found now, and
        // Ollama's agent and model runtime stay as last seen.
        let second = history.update(scan([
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
                }),
            ),
        ]));
        assert_eq!(
            versions(&second),
            [agent("codex", "2"), agent("ollama", "1")]
        );
        assert_eq!(second.model_runtimes, found("ollama", "1").model_runtimes);

        // Once Ollama finishes again, its fresh results replace the old ones.
        let third = history.update(scan([
            ("codex", Ok(found("codex", "2"))),
            ("ollama", Ok(found("ollama", "3"))),
            ("cursor", Ok(found("cursor", "3"))),
        ]));
        assert_eq!(
            versions(&third),
            [
                agent("codex", "2"),
                agent("ollama", "3"),
                agent("cursor", "3")
            ]
        );
        assert_eq!(third.model_runtimes, found("ollama", "3").model_runtimes);
    }

    #[test]
    fn a_program_that_never_finished_reports_nothing() {
        let mut history = InventoryHistory::default();
        let inventory = history.update(scan([
            ("codex", Err(ScanFailure::StillRunning)),
            ("cursor", Ok(found("cursor", "1"))),
        ]));
        assert_eq!(versions(&inventory), [agent("cursor", "1")]);
    }
}
