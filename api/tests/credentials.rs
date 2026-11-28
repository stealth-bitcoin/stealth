//! Where the running binary finds the node's credentials. The environment is cleared and
//! HOME and the working directory point into a temp dir, so the machine's
//! own ~/.bitcoin and env are never read.

mod common;

use std::path::PathBuf;
use std::process::{Command, Output};

struct Sandbox(PathBuf);

impl Sandbox {
    fn new(name: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("stealth-api-it-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for dir in ["home", "cwd"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        Self(root)
    }

    // The bind address is invalid, so a run that gets past the credentials still exits.
    fn api(&self, url: &str) -> Command {
        let mut command = common::command_in(&self.0, env!("CARGO_BIN_EXE_stealth-api"));
        command
            .env("STEALTH_API_BIND", "not-an-address")
            .env("STEALTH_RPC_URL", url)
            .env("RUST_LOG", "info")
            .env("NO_COLOR", "1");
        command
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn text(output: &Output) -> (String, String) {
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

// Credentials were found when startup got as far as the bind address.
fn configured_from(output: &Output) -> String {
    let (stdout, stderr) = text(output);
    assert!(
        stderr.contains("STEALTH_API_BIND"),
        "startup stopped before the bind address: {stderr}"
    );
    stdout
        .lines()
        .find(|line| line.contains("RPC configured"))
        .unwrap_or_else(|| panic!("no RPC configured line: {stdout}"))
        .to_owned()
}

#[test]
fn credentials_in_the_url_are_refused_and_not_logged() {
    let sandbox = Sandbox::new("url-secret");
    let output = sandbox
        .api("http://alice:hunter2@127.0.0.1:18443")
        .env("STEALTH_RPC_USER", "u")
        .env("STEALTH_RPC_PASS", "p")
        .output()
        .unwrap();
    assert!(!output.status.success());
    let (stdout, stderr) = text(&output);
    assert!(
        !stdout.contains("hunter2") && !stderr.contains("hunter2"),
        "{stdout}{stderr}"
    );
    assert!(stderr.contains("STEALTH_RPC_PASS"), "{stderr}");
}

#[test]
fn a_url_read_otherwise_before_is_refused_for_now() {
    let sandbox = Sandbox::new("old-misreads");
    for url in ["HTTP://127.0.0.1:18443", "http://[2001:db8::5]"] {
        let output = sandbox
            .api(url)
            .env("STEALTH_RPC_USER", "u")
            .env("STEALTH_RPC_PASS", "p")
            .output()
            .unwrap();
        assert!(!output.status.success(), "{url}");
        let (_, stderr) = text(&output);
        assert!(stderr.contains("for now"), "{url}: {stderr}");
    }
}

#[test]
fn the_logged_url_is_the_one_connected_to() {
    let sandbox = Sandbox::new("canonical-url");
    let output = sandbox
        .api("http://127.0.0.1:18443/")
        .env("STEALTH_RPC_USER", "u")
        .env("STEALTH_RPC_PASS", "p")
        .output()
        .unwrap();
    let line = configured_from(&output);
    assert!(line.contains("rpc_url=http://127.0.0.1:18443 "), "{line}");
}
