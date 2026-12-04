//! What the vaultd program says about how it was started, before it
//! serves anything.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use vaultd_proto::{Client, Id};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vaultd-cli-{name}-{}", Id::random()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn vaultd(dir: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_vaultd"));
    command
        .arg("--data-dir")
        .arg(dir.join("data"))
        .arg("--socket")
        .arg(dir.join("core.sock"))
        .arg("--no-ssh-agent")
        .arg("--journal-socket")
        .arg(dir.join("no-journal"))
        .stdin(Stdio::null());
    command
}

fn refused(output: &Output, said: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{stderr}");
    assert_eq!(
        stderr,
        format!("vaultd: {said}\nTry 'vaultd --help'.\n"),
        "{stderr}"
    );
}

#[test]
fn contradictory_options_are_refused() {
    let dir = scratch("options");
    let prompter = dir.join("prompt");
    fs::write(&prompter, "#!/bin/sh\n").unwrap();
    fs::set_permissions(&prompter, fs::Permissions::from_mode(0o755)).unwrap();

    let output = vaultd(&dir)
        .arg("--no-prompter")
        .arg("--prompter")
        .arg(&prompter)
        .output()
        .unwrap();
    refused(
        &output,
        "--no-prompter and --prompter cannot be used together",
    );
    let output = vaultd(&dir)
        .arg("--prompter")
        .arg(&prompter)
        .arg("--no-prompter")
        .output()
        .unwrap();
    refused(
        &output,
        "--no-prompter and --prompter cannot be used together",
    );

    let output = vaultd(&dir)
        .args(["--owner-group", "100", "--no-prompter"])
        .output()
        .unwrap();
    refused(&output, "--owner-group requires --owner");

    let missing = dir.join("nonexistent/prompt");
    let output = vaultd(&dir)
        .arg("--prompter")
        .arg(&missing)
        .output()
        .unwrap();
    refused(
        &output,
        &format!("--prompter {} does not exist", missing.display()),
    );

    fs::set_permissions(&prompter, fs::Permissions::from_mode(0o644)).unwrap();
    let output = vaultd(&dir)
        .arg("--prompter")
        .arg(&prompter)
        .output()
        .unwrap();
    refused(
        &output,
        &format!(
            "--prompter {} is not an executable file",
            prompter.display()
        ),
    );
    let output = vaultd(&dir).arg("--prompter").arg(&dir).output().unwrap();
    refused(
        &output,
        &format!("--prompter {} is not an executable file", dir.display()),
    );
    // None of them got as far as the store.
    assert!(!dir.join("data").exists());
    let _ = fs::remove_dir_all(&dir);
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn a_second_core_is_refused_on_a_store_that_is_open() {
    let dir = scratch("second");
    let first = Running(
        vaultd(&dir)
            .arg("--no-prompter")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(20);
    while Client::connect(&dir.join("core.sock"), "test").is_err() {
        assert!(Instant::now() < deadline, "the first core never answered");
        thread::sleep(Duration::from_millis(20));
    }

    // On another socket, so it is the store that stops it.
    let output = vaultd(&dir)
        .arg("--socket")
        .arg(dir.join("other.sock"))
        .arg("--no-prompter")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert_eq!(
        stderr,
        format!(
            "vaultd: the store in {} is already open by another vaultd (pid {}). \
             Stop that vaultd first, or give this one another --data-dir.\n",
            dir.join("data").display(),
            first.0.id()
        )
    );
    assert!(!dir.join("other.sock").exists());

    // Once the first has gone, the store is free again.
    drop(first);
    let mut second = Running(
        vaultd(&dir)
            .arg("--no-prompter")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(20);
    while Client::connect(&dir.join("core.sock"), "test").is_err() {
        assert!(
            second.0.try_wait().unwrap().is_none() && Instant::now() < deadline,
            "the second core did not start after the first had gone"
        );
        thread::sleep(Duration::from_millis(20));
    }
    drop(second);
    let _ = fs::remove_dir_all(&dir);
}
