//! A user and password inside the RPC URL, against a regtest node whose rpcauth user is
//! alice with password rightpass. Older builds logged in with the URL's pair, silently
//! beating the env; the URL is now refused, saying where credentials go.

mod common;

use stealth_api::rpc::{build_gateway, RpcSettings};
use stealth_engine::gateway::BlockchainGateway;

const RPCAUTH: &str =
    "-rpcauth=alice:0123456789abcdef$7db013022a05be747d1208cfe392a3c1a61f0e47be90c93aa5aecf3ebc6d7a8a";

#[test]
fn credentials_in_the_url_are_refused_saying_where_they_go() {
    let exe = corepc_node::exe_path().expect("bitcoind not found");
    let mut conf = corepc_node::Conf::default();
    conf.args.push(RPCAUTH);
    let node = corepc_node::Node::with_conf(exe, &conf).expect("start bitcoind");
    let port = node.params.rpc_socket.port();

    for (case, userinfo, user, pass) in [
        ("only in the URL", "alice:rightpass", None, None),
        (
            "right in the URL, wrong in env",
            "alice:rightpass",
            Some("alice"),
            Some("wrong"),
        ),
        (
            "wrong in the URL, right in env",
            "alice:wrongpass",
            Some("alice"),
            Some("rightpass"),
        ),
    ] {
        let settings = RpcSettings {
            url: format!("http://{userinfo}@127.0.0.1:{port}"),
            user: user.map(Into::into),
            pass: pass.map(Into::into),
            ..RpcSettings::default()
        };
        let error = build_gateway(&settings, || None, || None)
            .map(|_| ())
            .unwrap_err()
            .to_string();
        assert!(error.contains("STEALTH_RPC_USER"), "{case}: {error}");
        assert!(error.contains("STEALTH_RPC_PASS"), "{case}: {error}");
        assert!(
            !error.contains("rightpass") && !error.contains("wrongpass"),
            "{case}: {error}"
        );
    }

    // The same credentials where they belong work.
    let settings = RpcSettings {
        url: format!("http://127.0.0.1:{port}"),
        user: Some("alice".into()),
        pass: Some("rightpass".into()),
        ..RpcSettings::default()
    };
    let gateway = build_gateway(&settings, || None, || None).expect("build gateway");
    gateway
        .normalize_descriptor("raw(51)")
        .expect("call with env credentials");
}

// Every flag the message names is one stealth-api takes, as its --help lists.
#[test]
fn the_message_names_only_flags_the_api_takes() {
    let api = env!("CARGO_BIN_EXE_stealth-api");
    let help = common::isolated(api).arg("--help").output().unwrap();
    let usage = String::from_utf8_lossy(&help.stdout).into_owned();
    let options: Vec<&str> = usage
        .split("Options:")
        .nth(1)
        .and_then(|rest| rest.split("\n\n").next())
        .unwrap_or_default()
        .split([' ', ',', '\n'])
        .filter(|word| word.starts_with("--"))
        .collect();
    assert!(options.contains(&"--allow-origin"), "{usage}");
    let output = common::isolated(api)
        .env("STEALTH_RPC_URL", "http://alice:hunter2@127.0.0.1:1")
        .env("STEALTH_API_BIND", "not-an-address")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("STEALTH_RPC_USER"), "{stderr}");
    for flag in stderr
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .filter(|word| word.starts_with("--"))
    {
        assert!(
            options.contains(&flag),
            "stealth-api takes no {flag}: {stderr}"
        );
    }
}
