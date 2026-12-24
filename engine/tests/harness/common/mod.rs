//! Starts a binary or shell for a test of this binary with nothing of this machine's setup: an
//! empty environment (PATH aside), and HOME and the working directory inside a scratch dir, as
//! the API and CLI tests do. Every binary or shell a test starts goes through
//! here (api/tests/isolation.rs checks). Only the sweep tests start one, on Linux.
#![cfg(target_os = "linux")]

use std::ffi::OsStr;
use std::path::Path;
use std::process::Command;

/// A command for `program` isolated into `root`: `root/home` and `root/cwd`.
pub fn command_in(root: &Path, program: impl AsRef<OsStr>) -> Command {
    for dir in ["home", "cwd"] {
        std::fs::create_dir_all(root.join(dir)).unwrap();
    }
    let mut command = Command::new(program);
    command
        .env_clear()
        .current_dir(root.join("cwd"))
        .env("HOME", root.join("home"));
    if let Some(path) = std::env::var_os("PATH") {
        command.env("PATH", path);
    }
    command
}
