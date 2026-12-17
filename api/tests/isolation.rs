//! Every process a test starts goes through `common::isolated` or `common::command_in`, so it
//! never reads this machine's HOME, working directory or environment. The
//! only exception is bitcoind restarted on its own temp datadir: with `-datadir=` it reads
//! that datadir's bitcoin.conf, never ~/.bitcoin, and it is the node, not the code under test.

mod common;

use std::path::{Path, PathBuf};

fn rust_files(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, found);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            found.push(path);
        }
    }
}

// The lines of `text` that start a process other than through the helper or as bitcoind on
// its own datadir.
fn unisolated(text: &str) -> Vec<usize> {
    let starts = concat!("Command", "::new(");
    let lines: Vec<&str> = text.lines().collect();
    (0..lines.len())
        .filter(|index| lines[*index].contains(starts))
        .filter(|index| {
            !lines
                .get(index + 1)
                .is_some_and(|next| next.contains("-datadir="))
        })
        .map(|index| index + 1)
        .collect()
}

#[test]
fn every_test_runs_its_processes_isolated() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for dir in ["api/tests", "cli/tests", "engine/tests"] {
        rust_files(&root.join(dir), &mut files);
    }
    assert!(files.len() > 20, "{files:?}");
    let mut offenders = Vec::new();
    for path in files {
        if path.ends_with("common/mod.rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        for line in unisolated(&text) {
            offenders.push(format!("{}:{line}", path.display()));
        }
    }
    assert!(offenders.is_empty(), "not isolated: {offenders:#?}");
}

#[test]
fn the_guard_catches_any_command_and_spares_only_a_datadir_bitcoind() {
    let starts = concat!("Command", "::new");
    for text in [
        format!("{starts}(\"bash\")\n    .arg(\"-c\")"),
        format!("std::process::{starts}(&exe)\n    .arg(\"x\")"),
        format!("{starts}(env!(\"CARGO_BIN_EXE_stealth-cli\"))"),
    ] {
        assert_eq!(unisolated(&text), vec![1], "{text}");
    }
    let bitcoind = format!("{starts}(&exe)\n    .arg(format!(\"-datadir={{}}\", dir))");
    assert!(unisolated(&bitcoind).is_empty());
}

// cargo starts this test with its own CARGO_* variables, among others: the child sees none
// of them, only HOME and PATH, and starts in the temp working directory.
#[test]
fn a_child_of_the_helper_sees_only_temp_dirs_and_path() {
    let mut env = common::isolated("env");
    let output = env.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let mut seen: Vec<String> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::to_owned)
        .collect();
    seen.sort();
    let mut expected = vec![format!("HOME={}", env.path("home").display())];
    expected.extend(std::env::var_os("PATH").map(|path| format!("PATH={}", path.display())));
    assert_eq!(seen, expected);

    let mut pwd = common::isolated("pwd");
    let output = pwd.arg("-P").output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let cwd = std::fs::canonicalize(pwd.path("cwd")).unwrap();
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim_end(),
        cwd.display().to_string()
    );
}
