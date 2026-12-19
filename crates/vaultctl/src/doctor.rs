//! `doctor`: looks over an install and says what is wrong with it.
//!
//! Every check reads and nothing is changed. The one thing it starts is
//! the core, if the socket is there and nobody is behind it yet, because
//! that is what the first use would do as well.

mod bus;
mod daemon;
mod desktop;
mod kernel;
mod process;
mod report;
mod units;

use crate::session::{Failure, Result};
use bus::bus;
use daemon::core;
use desktop::{pam, portal, prompter};
use kernel::kernel;
use report::{Fix, Level, Report};
use std::path::Path;
use units::units;

const GUIDE: &str =
    "/usr/share/doc/vaultd/switching.md explains how to switch from another keyring.";

/// `doctor`.
pub fn run(socket: &Path, address: Option<&str>, verbose: bool) -> Result<()> {
    let mut report = Report::default();
    report.section("kernel");
    kernel(&mut report);
    report.section("vaultd");
    // Before anything that starts a thread: one check forks.
    let system = core(&mut report, socket);
    report.section("bus");
    bus(&mut report, address);
    report.section("services");
    units(&mut report, system);
    report.section("login");
    pam(&mut report, system);
    report.section("prompt");
    prompter(&mut report);
    report.section("flatpak");
    portal(&mut report);
    report.print(verbose);
    match report.problems() {
        0 => Ok(()),
        // The report has said how many.
        _ => Err(Failure::new("")),
    }
}

#[cfg(test)]
mod fixtures {
    use std::fs;
    use std::path::PathBuf;

    pub(super) struct Dir(pub(super) PathBuf);

    impl Dir {
        pub(super) fn new(name: &str) -> Dir {
            let dir = std::env::temp_dir().join(format!(
                "vaultctl-doctor-{name}-{}",
                vaultd_proto::Id::random()
            ));
            fs::create_dir_all(&dir).unwrap();
            Dir(dir)
        }

        pub(super) fn file(&self, path: &str, text: &str) -> PathBuf {
            let file = self.0.join(path);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(&file, text).unwrap();
            file
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}
