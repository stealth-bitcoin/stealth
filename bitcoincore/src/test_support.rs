//! Helpers shared by the crate's unit tests.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use std::sync::Arc;

use serde_json::json;
use stealth_model::error::AnalysisError;

use crate::config::{default_rpc_port, BitcoinCoreConfig};
use crate::history::{ListTransactionEntry, ListUnspentEntry};
use crate::rpc::BitcoinCoreRpc;

pub(crate) fn temp_dir(label: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "stealth-bitcoincore-{label}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

pub(crate) fn cookie_config(datadir: PathBuf, network: &str) -> BitcoinCoreConfig {
    BitcoinCoreConfig {
        network: network.into(),
        datadir: Some(datadir),
        rpchost: "127.0.0.1".into(),
        rpcport: default_rpc_port(network),
        rpcuser: None,
        rpcpassword: None,
        cookie_file: None,
    }
}
/// Published private keys, safe to embed: BIP-32 test vector 1's master key as
/// xprv and as tprv, the same key as a testnet WIF, and the Bitcoin wiki's WIF example.
pub(crate) const PUBLISHED_KEYS: [&str; 4] = [
    "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
    "tprv8ZgxMBicQKsPeDgjzdC36fs6bMjGApWDNLR9erAXMs5skhMv36j9MV5ecvfavji5khqjWaWSFhN3YcCUUdiKH6isR4Pwy3U5y5egddBr16m",
    "cVPXTF2TnozE1PenpP3x9huctiATZmp27T9Ue1d8nqLSExoPwfN5",
    "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ",
];

pub(crate) const TXID: &str = "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b";
pub(crate) const ADDR: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";

/// A node that answers `failing` with `error` (a bare 403 when `error` is
/// null, a raw 200 body when it is a string) and every other call with an
/// empty result.
pub(crate) fn fake_node(failing: &'static str, error: serde_json::Value) -> BitcoinCoreRpc {
    serve_node(move |method| {
        if method != failing {
            ("200 OK", json!({ "result": {}, "error": null }).to_string())
        } else if let Some(raw) = error.as_str() {
            // A string stands for a raw, non-JSON 200 reply.
            ("200 OK", raw.to_string())
        } else if error.is_null() {
            // Null stands for Core's empty-bodied 403.
            ("403 Forbidden", String::new())
        } else {
            (
                "500 Internal Server Error",
                json!({ "result": null, "error": error }).to_string(),
            )
        }
    })
}

/// A node answering each method with its result from `results`.
pub(crate) fn answering_node(results: Vec<(&'static str, serde_json::Value)>) -> BitcoinCoreRpc {
    serve_node(move |method| {
        let result = results
            .iter()
            .find(|(name, _)| *name == method)
            .map(|(_, result)| result.clone())
            .unwrap_or_else(|| panic!("unexpected call {method}"));
        (
            "200 OK",
            json!({ "result": result, "error": null }).to_string(),
        )
    })
}

// Serves JSON-RPC over HTTP, replying to each request by its method.
pub(crate) fn serve_node(
    reply: impl Fn(&str) -> (&'static str, String) + Send + Sync + 'static,
) -> BitcoinCoreRpc {
    serve_requests(move |request| {
        // A batch is an array; its first request names the method.
        let method = request
            .get("method")
            .or_else(|| request.get(0).and_then(|r| r.get("method")))
            .and_then(|m| m.as_str())
            .unwrap_or_default();
        reply(method)
    })
}

// Serves JSON-RPC over HTTP, replying to each request, or batch of them, as a whole.
pub(crate) fn serve_requests(
    reply: impl Fn(&serde_json::Value) -> (&'static str, String) + Send + Sync + 'static,
) -> BitcoinCoreRpc {
    use std::io::{BufRead, BufReader, Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let reply = Arc::new(reply);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            let reply = Arc::clone(&reply);
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut stream = stream;
                loop {
                    let mut length = 0;
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 {
                            return;
                        }
                        let lower = line.to_ascii_lowercase();
                        if let Some(value) = lower.strip_prefix("content-length:") {
                            length = value.trim().parse().unwrap();
                        }
                        if line == "\r\n" {
                            break;
                        }
                    }
                    let mut body = vec![0; length];
                    reader.read_exact(&mut body).unwrap();
                    let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    let (status, reply) = reply(&request);
                    let _ = write!(
                        stream,
                        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{reply}",
                        reply.len()
                    );
                }
            });
        }
    });
    BitcoinCoreRpc::from_url(
        &format!("http://127.0.0.1:{port}"),
        Some("user".into()),
        Some("pass".into()),
    )
    .unwrap()
}
pub(crate) fn tx_entry(category: &str, address: &str, amount: f64) -> ListTransactionEntry {
    serde_json::from_value(json!({
        "txid": TXID, "address": address, "category": category, "amount": amount,
    }))
    .unwrap()
}

pub(crate) fn unspent_entry(address: &str, amount: f64) -> ListUnspentEntry {
    serde_json::from_value(json!({
        "txid": TXID, "vout": 0, "address": address, "amount": amount,
    }))
    .unwrap()
}

// A page as Core prints it after a fee bump whose replacement was mined.
pub(crate) const ORIGINAL: &str =
    "515ef5fdbfaebe7e5819b68a302739e92d7485517893b8fd3f7706e5496b2ccb";
pub(crate) const REPLACEMENT: &str =
    "a179853216e3e6c3bee813fb7f16c5cf4b81a85e974ebd8a99f45ebd13add7ab";
pub(crate) const IN_MEMPOOL: &str =
    "f5561a23e573423aeb6d9200aaf74db3ac73c83fae52f5261520d28506dadcd9";

pub(crate) fn assert_names_call_and_txid(
    result: Result<impl std::fmt::Debug, AnalysisError>,
    call: &str,
) {
    let message = result.unwrap_err().to_string();
    let body = message
        .strip_prefix("environment unavailable: ")
        .unwrap_or(&message);
    assert!(body.starts_with(&format!("{call}: ")), "{message}");
    assert!(message.contains(TXID), "{message}");
}
