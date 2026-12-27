//! The CLI against a regtest node, over a payment whose version is above `i32::MAX`.

mod common;

use std::process::Stdio;

use corepc_node::client::bitcoin::Amount;
use corepc_node::Node;
use serde_json::{json, Value};

#[test]
fn a_payment_with_a_version_above_i32_max_is_scanned() {
    let exe = corepc_node::exe_path().expect("bitcoind not found");
    let mut conf = corepc_node::Conf::default();
    conf.args.push("-txindex");
    let node = Node::with_conf(exe, &conf).expect("failed to start bitcoind");
    let miner = node.client.new_address().expect("miner address");
    node.client.generate_to_address(110, &miner).expect("mine");
    let alice = node.create_wallet("alice").expect("create alice");
    let paid = alice.new_address().expect("alice address");

    let coin = node.client.list_unspent().expect("listunspent").0.remove(0);
    let change = coin.amount - 0.001 - 0.0001;
    let call = |method: &str, params: &[Value]| -> Value {
        node.client
            .call(method, params)
            .unwrap_or_else(|e| panic!("{method}: {e}"))
    };
    let unsigned = call(
        "createrawtransaction",
        &[
            json!([{ "txid": coin.txid, "vout": coin.vout }]),
            json!([
                { paid.to_string(): Amount::from_sat(100_000).to_btc() },
                { miner.to_string(): change },
            ]),
        ],
    );
    // The version is the first four bytes, little-endian: 2^31.
    let unsigned = format!("00000080{}", &unsigned.as_str().expect("hex")[8..]);
    let signed = call("signrawtransactionwithwallet", &[json!(unsigned)]);
    assert_eq!(signed["complete"], json!(true), "{signed}");
    let decoded = call("decoderawtransaction", &[signed["hex"].clone()]);
    assert_eq!(decoded["version"], json!(2_147_483_648_u32));
    // Relay policy refuses the version, consensus does not: mine it directly.
    call(
        "generateblock",
        &[json!(miner.to_string()), json!([signed["hex"]])],
    );

    let scanned = common::isolated(env!("CARGO_BIN_EXE_stealth-cli"))
        .args(["scan", "--descriptor", &format!("addr({paid})")])
        .args(["--rpc-url", &node.rpc_url()])
        .arg("--rpc-cookie")
        .arg(&node.params.cookie_file)
        .stdin(Stdio::null())
        .output()
        .expect("run stealth-cli");
    let stdout = String::from_utf8_lossy(&scanned.stdout);
    let stderr = String::from_utf8_lossy(&scanned.stderr);
    // 0 or 1 by the findings; 2 is a failed scan.
    assert!(
        matches!(scanned.status.code(), Some(0 | 1)),
        "{:?}: {stdout}{stderr}",
        scanned.status
    );
    assert!(stdout.contains("Scanned 1 transaction"), "{stdout}{stderr}");
}
