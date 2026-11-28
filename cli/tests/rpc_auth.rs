//! How the CLI binary takes the node's URL and credentials.

mod common;

use std::process::Stdio;

#[test]
fn a_url_read_otherwise_before_is_refused_for_now() {
    // Were it sent, it would reach no node: nothing listens on 127.0.0.1:1, and 2001:db8::/32
    // is the documentation prefix.
    for url in ["HTTP://127.0.0.1:1", "http://[2001:db8::5]"] {
        let output = common::isolated(env!("CARGO_BIN_EXE_stealth-cli"))
            .args(["scan", "--descriptor", "addr(bcrt1qnothing)"])
            .args(["--rpc-url", url])
            .env_remove("STEALTH_RPC_COOKIE")
            .env_remove("STEALTH_RPC_URL")
            .env("STEALTH_RPC_USER", "alice")
            .env("STEALTH_RPC_PASS", "hunter2")
            .stdin(Stdio::null())
            .output()
            .expect("run stealth-cli");
        assert_eq!(output.status.code(), Some(2), "{url}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("for now"), "{url}: {stderr}");
    }
}

#[test]
fn credentials_in_the_url_are_refused_saying_where_they_go() {
    let output = common::isolated(env!("CARGO_BIN_EXE_stealth-cli"))
        .args(["scan", "--descriptor", "addr(bcrt1qnothing)"])
        .args(["--rpc-url", "http://alice:hunter2@127.0.0.1:1"])
        .env_remove("STEALTH_RPC_COOKIE")
        .env_remove("STEALTH_RPC_URL")
        .env("STEALTH_RPC_USER", "alice")
        .env("STEALTH_RPC_PASS", "other")
        .stdin(Stdio::null())
        .output()
        .expect("run stealth-cli");
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("STEALTH_RPC_PASS"), "{stderr}");
    assert!(!stderr.contains("hunter2"), "{stderr}");
}
