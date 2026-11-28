//! What the helper in a WSL distro sets up for git over ssh: the box's
//! `ssh_config` and `known_hosts`, and the checks that decide whether the
//! setup is done at all.
//!
//! Stubs: the bodies that do the work are not written yet; the module only
//! gives the tests their types.

// The stubs are not called from production code yet.
#![allow(dead_code)]

use std::path::{Path, PathBuf};

/// The `ssh_config` of a box in a distro: one block per host, in order, the
/// connection through the helper's connector to the forwarder at
/// `10.0.2.2:<forwarder_port>` and the leg of that host. `Err` for a host
/// that is not a bare host name.
pub(crate) fn ssh_config_for_distro(
    _launch_dir: &Path,
    _hosts: &[String],
    _connector: &Path,
    _forwarder_port: u16,
) -> Result<String, String> {
    todo!("render the ssh_config of a box in a distro")
}

/// The user's `known_hosts` entries of one host, as `ssh-keygen -F <host>`
/// prints them (comment lines included).
pub(crate) trait KnownHostsLookup {
    fn lookup(&self, host: &str) -> Vec<String>;
}

/// The lines of the box's `known_hosts`: the grant's seeds, then the user's
/// entries for the granted hosts only, comments and duplicates dropped.
pub(crate) fn known_hosts_lines(
    _seeds: &[String],
    _hosts: &[String],
    _lookup: &dyn KnownHostsLookup,
) -> Vec<String> {
    todo!("merge the known_hosts lines")
}

/// The one line the helper prints when it cannot set up ssh for the box
/// (`ssh` is not in the distro, or the helper's own binary, which the box's
/// ssh runs as its connector, is not inside a read-only grant of the box);
/// `None` when it can. The launch then runs without ssh setup.
pub(crate) fn ssh_setup_refusal(
    _path_dirs: &[PathBuf],
    _is_executable: &dyn Fn(&Path) -> bool,
    _helper: &Path,
    _readonly_grants: &[PathBuf],
) -> Option<String> {
    // Stub: nothing is ever refused.
    None
}

#[cfg(test)]
mod tests;
