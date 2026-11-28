//! Starts the binaries under test with nothing of this machine's node setup: an empty
//! environment (PATH aside), and HOME and the working directory inside a temp dir. Every
//! binary or shell a test starts goes through here (api/tests/isolation.rs checks).
#![allow(dead_code)]

use std::ffi::OsStr;
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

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

/// A command isolated into a temp dir of its own, removed when this is dropped.
pub fn isolated(program: impl AsRef<OsStr>) -> Isolated {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let root = std::env::temp_dir().join(format!(
        "stealth-isolated-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&root);
    let command = command_in(&root, program);
    Isolated { command, root }
}

pub struct Isolated {
    command: Command,
    root: PathBuf,
}

impl Isolated {
    pub fn path(&self, relative: &str) -> PathBuf {
        self.root.join(relative)
    }
}

impl Deref for Isolated {
    type Target = Command;
    fn deref(&self) -> &Command {
        &self.command
    }
}

impl DerefMut for Isolated {
    fn deref_mut(&mut self) -> &mut Command {
        &mut self.command
    }
}

impl Drop for Isolated {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}
