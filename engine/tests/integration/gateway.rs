use crate::common::*;

use std::collections::BTreeSet;
use stealth_bitcoincore::BitcoinCoreConfig;
use stealth_engine::engine::{HistoryLimit, DEFAULT_MAX_OWN_TRANSFERS};
use stealth_engine::gateway::{ResolvedDescriptor, WalletHistory};

// ─── Non-ranged descriptor derivation ──────────────────────────────────────

#[test]
fn scan_descriptors_derives_addresses_for_unranged_addr_descriptor() {
    let node = node();
    let da = node.client.new_address().expect("default address");
    mine(&node, 110, &da);

    let alice = node.create_wallet("alice").expect("create alice");
    let aa = alice.new_address().expect("alice address");
    node.client
        .send_to_address(&aa, Amount::ONE_BTC)
        .expect("fund alice");
    mine(&node, 1, &da);

    let gateway = gateway_for(&node);
    let desc = gateway
        .normalize_descriptor(&format!("addr({aa})"))
        .expect("normalize addr descriptor")
        .remove(0);
    let resolved = ResolvedDescriptor {
        desc,
        internal: false,
        active: true,
        range_end: 999,
    };

    let history = gateway
        .scan_descriptors(&[resolved], false, &HistoryLimit::default())
        .expect("scan_descriptors");

    assert!(
        !history.wallet_txs.is_empty(),
        "funding tx must be visible to the descriptor scan"
    );
    let expected = aa
        .to_string()
        .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
        .expect("parse alice address");
    assert!(
        history.derived_addresses.contains(&expected),
        "derived_addresses must contain the addr() descriptor address, got: {:?}",
        history.derived_addresses
    );
}

// ─── listtransactions pagination ───────────────────────────────────────────

#[test]
fn list_transactions_paginates_beyond_page_size() {
    let node = node();
    let da = node.client.new_address().expect("default address");
    mine(&node, 110, &da);

    // One block per send: distinct heights make the ordering assertion
    // below sensitive to page reassembly.
    let bob = node.create_wallet("bob").expect("create bob");
    for _ in 0..12 {
        let ba = bob.new_address().expect("bob address");
        node.client
            .send_to_address(&ba, Amount::from_sat(100_000))
            .expect("fund bob");
        mine(&node, 1, &da);
    }

    let gateway = gateway_for(&node).with_tx_page_size(5);
    let history = gateway.scan_wallet("bob").expect("scan_wallet");

    assert_eq!(
        history.wallet_txs.len(),
        12,
        "all wallet transactions must be returned across pages"
    );
    let unique: HashSet<Txid> = history.wallet_txs.iter().map(|entry| entry.txid).collect();
    assert_eq!(unique.len(), 12, "pages must not duplicate transactions");
    let heights: Vec<u32> = history
        .wallet_txs
        .iter()
        .map(|entry| entry.blockheight)
        .collect();
    assert!(
        heights.windows(2).all(|pair| pair[0] <= pair[1]),
        "entries must stay oldest-first across page boundaries, got: {heights:?}"
    );
}

// ─── rpc errors ────────────────────────────────────────────────────────────

#[test]
fn rpc_error_reports_the_node_message_not_the_http_status() {
    let node = node();
    let gateway = gateway_for(&node);
    let unknown: Txid = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        .parse()
        .expect("txid");

    let err = gateway
        .get_transaction(unknown)
        .expect_err("an unknown txid must fail");
    let text = err.to_string();

    assert!(
        text.contains("No such mempool or blockchain transaction"),
        "the node's own message must reach the caller, got: {text}"
    );
    assert!(
        !text.contains("500"),
        "an RPC error is not a transport failure, got: {text}"
    );
}

#[test]
fn a_single_fetch_of_an_unknown_txid_is_not_found_and_names_it() {
    let node = node();
    let gateway = gateway_for(&node);
    let unknown: Txid = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
        .parse()
        .expect("txid");

    let err = gateway
        .get_transaction(unknown)
        .expect_err("an unknown txid must fail");

    assert!(
        matches!(
            err,
            stealth_engine::error::AnalysisError::TransactionNotFound { .. }
        ),
        "a lookup miss must be classified like the batch fetch, got: {err:?}"
    );
    assert!(err.to_string().contains(&unknown.to_string()), "{err}");
}

#[test]
fn txindex_synced_reflects_the_node() {
    let indexed = node();
    let gateway = gateway_for(&indexed);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !gateway.txindex_synced().unwrap() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(
        gateway.txindex_synced().unwrap(),
        "a -txindex node must report a synced index"
    );

    let exe = corepc_node::exe_path().expect("bitcoind not found");
    let plain = Node::with_conf(exe, &corepc_node::Conf::default()).expect("bitcoind");
    assert!(
        !gateway_for(&plain).txindex_synced().unwrap(),
        "a node without -txindex has no index to rely on"
    );
}

// ─── Cookie regenerated by a node restart ──────────────────────────────────

// Kills the restarted bitcoind even when an assertion fails.
struct KillOnDrop(std::process::Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn cookie_gateway_survives_node_restart() {
    let exe = corepc_node::exe_path().expect("bitcoind not found");
    let datadir =
        std::env::temp_dir().join(format!("stealth-cookie-restart-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&datadir);
    let mut conf = corepc_node::Conf::default();
    conf.staticdir = Some(datadir.clone());
    let mut first = Node::with_conf(&exe, &conf).expect("start bitcoind");
    let port = first.params.rpc_socket.port();
    let cookie_file = first.params.cookie_file.clone();
    let old_cookie = std::fs::read_to_string(&cookie_file).expect("read cookie");

    let gateway = BitcoinCoreRpc::new(BitcoinCoreConfig {
        network: "regtest".into(),
        datadir: Some(datadir.clone()),
        rpchost: "127.0.0.1".into(),
        rpcport: port,
        rpcuser: None,
        rpcpassword: None,
        cookie_file: None,
    })
    .expect("build gateway");
    gateway
        .normalize_descriptor("raw(51)")
        .expect("call before restart");

    // Restart on the same port (corepc_node would pick a new one); Core writes a new cookie.
    first.stop().expect("stop bitcoind");
    drop(first);
    let _second = KillOnDrop(
        std::process::Command::new(&exe)
            .arg(format!("-datadir={}", datadir.display()))
            .args(["-regtest", "-listen=0"])
            .arg(format!("-rpcport={port}"))
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("restart bitcoind"),
    );

    // Wait for warmup with an independent client, so the gateway gets a single shot.
    let url = format!("http://127.0.0.1:{port}");
    let ready = (0..150).any(|_| {
        let probe = corepc_node::Client::new_with_auth(
            &url,
            corepc_node::client::client_sync::Auth::CookieFile(cookie_file.clone()),
        );
        let up = probe.is_ok_and(|client| client.get_blockchain_info().is_ok());
        if !up {
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        up
    });
    let after = gateway.normalize_descriptor("raw(51)");
    let new_cookie = std::fs::read_to_string(&cookie_file).unwrap_or_default();
    drop(_second);
    let _ = std::fs::remove_dir_all(&datadir);
    assert!(ready, "restarted bitcoind never answered");
    assert_ne!(old_cookie, new_cookie, "restart must regenerate the cookie");
    after.expect("gateway must re-read the regenerated cookie");
}

// ─── Output spend status ───────────────────────────────────────────────────

#[test]
fn outputs_in_utxo_set_follows_the_chain_and_the_mempool() {
    let node = node();
    let da = node.client.new_address().expect("default address");
    mine(&node, 110, &da);

    let alice = node.create_wallet("alice").expect("create alice");
    let aa = alice.new_address().expect("alice address");
    node.client
        .send_to_address(&aa, Amount::ONE_BTC)
        .expect("fund alice");
    mine(&node, 1, &da);
    let coin = alice.list_unspent().expect("list_unspent").0;
    let coin = coin.first().expect("alice coin");
    let funded = bitcoin::OutPoint::new(coin.txid.parse().expect("txid"), coin.vout as u32);
    let missing = bitcoin::OutPoint::new(funded.txid, 99);

    let gateway = gateway_for(&node);
    let status = |op| {
        let answers = gateway.outputs_in_utxo_set(&[op]).expect("gettxout");
        answers
            .into_iter()
            .next()
            .and_then(|(_, unspent)| unspent.ok())
    };
    assert_eq!(status(funded), Some(true));
    assert_eq!(
        status(missing),
        Some(false),
        "an output that never existed is absent too; the engine decides what absence means"
    );

    alice
        .send_to_address(&da, Amount::from_sat(50_000_000))
        .expect("spend alice coin");
    assert_eq!(
        status(funded),
        Some(true),
        "a spend only in the mempool is not final"
    );
    mine(&node, 1, &da);
    assert_eq!(status(funded), Some(false), "a confirmed spend removes it");
}

// ─── the wallet's own transfers past the ancestor depth ────────────────────

fn scan_account(gateway: &BitcoinCoreRpc, alice: &corepc_node::Client) -> WalletHistory {
    scan_account_capped(gateway, alice, Some(DEFAULT_MAX_OWN_TRANSFERS), false)
}

/// A scan of alice's wpkh account, its walk through own transfers capped at `max_own_transfers`,
/// through a cache wallet when `persist`.
fn scan_account_capped(
    gateway: &BitcoinCoreRpc,
    alice: &corepc_node::Client,
    max_own_transfers: Option<u64>,
    persist: bool,
) -> WalletHistory {
    let resolved: Vec<ResolvedDescriptor> = wpkh_account(alice)
        .into_iter()
        .map(|desc| ResolvedDescriptor {
            internal: desc.contains("/1/*"),
            desc,
            active: true,
            range_end: 99,
        })
        .collect();
    let limit = HistoryLimit {
        max_own_transfers,
        ..HistoryLimit::default()
    };
    gateway
        .scan_descriptors(&resolved, persist, &limit)
        .expect("scan_descriptors")
}

#[test]
fn a_descriptor_scan_follows_the_wallets_own_transfers_past_the_ancestor_depth() {
    let node = node();
    let (alice, first) = own_transfer_chain(&node, 3);
    let history = scan_account(&gateway_for(&node), &alice);
    // Listed: the payment to bob. Depth 2 reaches the second transfer only.
    assert!(history.transactions.contains_key(&first));
}

#[test]
fn the_walk_through_the_wallets_own_transfers_stops_at_its_cap() {
    let node = node();
    let (alice, first) = own_transfer_chain(&node, 4);
    let gateway = gateway_for(&node);
    for persist in [false, true] {
        let history = scan_account_capped(&gateway, &alice, Some(1), persist);
        assert!(
            !history.transactions.contains_key(&first),
            "persist {persist}"
        );
        let history = scan_account_capped(&gateway, &alice, None, persist);
        assert!(
            history.transactions.contains_key(&first),
            "persist {persist}"
        );
    }
}

#[test]
fn a_wallet_scan_does_not_walk_past_the_ancestor_depth() {
    let node = node();
    let (_, first) = own_transfer_chain(&node, 3);
    // A wallet scan follows no transfers.
    let history = gateway_for(&node)
        .scan_wallet("alice")
        .expect("scan_wallet");
    assert!(!history.transactions.contains_key(&first));
}

#[test]
fn a_descriptor_scan_does_not_follow_a_strangers_transfers() {
    let node = node();
    let da = node.client.new_address().unwrap();
    mine(&node, 110, &da);
    let alice = node.create_wallet("alice").unwrap();
    let bob = node.create_wallet("bob").unwrap();
    fund_coins(&node, &bob, 1, 1_000_000);
    let stranger_txids: Vec<Txid> = (0..6)
        .map(|_| {
            let (input, sats) = only_coin(&bob);
            merge_into(&node, &[&bob], &[input], bob.new_address().unwrap(), sats);
            only_coin(&bob).0.txid
        })
        .collect();
    let (input, sats) = only_coin(&bob);
    merge_into(&node, &[&bob], &[input], alice.new_address().unwrap(), sats);
    let payment = only_coin(&alice).0.txid;

    let history = scan_account(&gateway_for(&node), &alice);
    // The payment and its ancestors up to the depth, as before the walk existed.
    let expected: HashSet<Txid> = [payment, stranger_txids[5], stranger_txids[4]].into();
    let got: HashSet<Txid> = history.transactions.keys().copied().collect();
    assert_eq!(got, expected);
}

#[test]
fn a_scan_of_addresses_gets_the_same_history_with_or_without_the_walk() {
    let node = node();
    let (alice, _) = own_transfer_chain(&node, 4);
    // The addresses a UTXO scan would load: every one alice's transactions name.
    let addresses: BTreeSet<String> = scan_account(&gateway_for(&node), &alice)
        .wallet_txs
        .iter()
        .filter_map(|entry| entry.address.as_ref())
        .map(|address| address.assume_checked_ref().to_string())
        .collect();
    let gateway = gateway_for(&node);
    let resolved: Vec<ResolvedDescriptor> = addresses
        .iter()
        .map(|address| ResolvedDescriptor {
            desc: gateway
                .normalize_descriptor(&format!("addr({address})"))
                .unwrap()
                .remove(0),
            internal: false,
            active: false,
            range_end: 0,
        })
        .collect();
    let txids = |max_own_transfers: Option<u64>| -> BTreeSet<Txid> {
        let limit = HistoryLimit {
            max_own_transfers,
            ..HistoryLimit::default()
        };
        let history = gateway
            .scan_descriptors(&resolved, false, &limit)
            .expect("scan_descriptors");
        history.transactions.into_keys().collect()
    };
    // Every transaction paying one of the addresses is listed, so the walk finds nothing more.
    assert_eq!(txids(Some(DEFAULT_MAX_OWN_TRANSFERS)), txids(Some(0)));
}

// ─── A node without -txindex (Core's default) ──────────────────────────────

fn node_without_txindex() -> Node {
    let exe = corepc_node::exe_path().expect("bitcoind not found");
    Node::with_conf(exe, &corepc_node::Conf::default()).expect("failed to start bitcoind")
}

#[test]
fn without_txindex_a_confirmed_history_is_one_the_node_cannot_serve() {
    use stealth_engine::error::{AnalysisError, HistoryUnavailableReason};
    let node = node_without_txindex();
    let da = node.client.new_address().expect("default address");
    mine(&node, 101, &da);
    let alice = node.create_wallet("alice").expect("create alice");
    let aa = alice.new_address().expect("alice address");
    let paid = node
        .client
        .send_to_address(&aa, Amount::ONE_BTC)
        .expect("fund alice")
        .txid()
        .expect("txid");
    mine(&node, 1, &da);
    let gateway = gateway_for(&node);

    // A descriptor scan: the wallet lists the payment, the node cannot look it up.
    let error = AnalysisEngine::new(&gateway, EngineSettings::default())
        .analyze(ScanTarget::Descriptor(format!("addr({aa})")))
        .expect_err("no txindex to look the payment up");
    assert!(
        matches!(
            &error,
            AnalysisError::HistoryUnavailable {
                reason: HistoryUnavailableReason::NoTxindex,
                ..
            }
        ),
        "{error:?}"
    );

    // A UTXO scan: the pasted output's own confirmed transaction is out of reach too.
    let pasted = stealth_engine::engine::UtxoInput {
        txid: paid.to_string().parse().expect("txid"),
        vout: 0,
        value: None,
        address: None,
    };
    let error = AnalysisEngine::new(&gateway, EngineSettings::default())
        .analyze(ScanTarget::Utxos(vec![pasted]))
        .expect_err("no txindex to look the pasted output up");
    assert!(
        matches!(
            &error,
            AnalysisError::HistoryUnavailable {
                reason: HistoryUnavailableReason::NoTxindex,
                ..
            }
        ),
        "{error:?}"
    );
}

// ─── No input text in an error ─────────────────────────────────────────────

/// Published private keys, safe to embed: BIP-32 test vector 1's master key as
/// xprv and as tprv, the same key as a testnet WIF, and the Bitcoin wiki's WIF example.
const PUBLISHED_KEYS: [&str; 4] = [
    "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
    "tprv8ZgxMBicQKsPeDgjzdC36fs6bMjGApWDNLR9erAXMs5skhMv36j9MV5ecvfavji5khqjWaWSFhN3YcCUUdiKH6isR4Pwy3U5y5egddBr16m",
    "cVPXTF2TnozE1PenpP3x9huctiATZmp27T9Ue1d8nqLSExoPwfN5",
    "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ",
];

fn assert_no_trace(text: &str, key: &str, typed: &str) {
    assert!(!text.contains(key), "{text}");
    for source in [key, typed] {
        let chars: Vec<char> = source.chars().collect();
        for window in chars.windows(4) {
            let window: String = window.iter().collect();
            assert!(!text.contains(&window), "{window:?} in {text}");
        }
    }
}

#[test]
fn a_descriptor_core_refuses_leaves_no_key_in_the_error() {
    let node = node();
    let gateway = gateway_for(&node);
    let mut refused = 0;
    for key in PUBLISHED_KEYS {
        let chars: Vec<char> = key.chars().collect();
        let groups: Vec<String> = chars.chunks(3).map(|g| g.iter().collect()).collect();
        for typed in [
            key.to_owned(),
            groups.join(" "),
            groups.join("-"),
            groups.join(""),
        ] {
            for descriptor in [
                format!("wpkh({typed})x"),
                format!("wpkh({typed}x/0/*)"),
                format!("wpkh({typed}/0/*)#zzzzzzzz"),
                format!("sh(wpkh({typed}))x"),
                format!("tr({typed},pk({typed}x))"),
                format!("wsh(sortedmulti(1,{typed},{typed}x))"),
                typed.clone(),
            ] {
                // Core takes some of these; only its refusals are checked.
                if let Err(error) = gateway.normalize_descriptor(&descriptor) {
                    refused += 1;
                    for text in [error.to_string(), format!("{error:?}")] {
                        assert_no_trace(&text, key, &typed);
                    }
                }
            }
        }
    }
    assert!(refused >= 80, "only {refused} refused");
}

#[test]
fn a_hardened_step_after_a_public_key_is_invalid_input() {
    use stealth_engine::error::{AnalysisError, InputRef};
    let node = node();
    let gateway = gateway_for(&node);
    // BIP-32 test vector 1's master public key, as tpub.
    let tpub = "tpubD6NzVbkrYhZ4XgiXtGrdW5XDAPFCL9h7we1vwNCpn8tGbBcgfVYjXyhWo4E1xkh56hjod1RhGjxbaTLV3X4FyWuejifB9jusQ46QzG87VKp";
    let error = AnalysisEngine::new(&gateway, EngineSettings::default())
        .analyze(ScanTarget::Descriptor(format!("wpkh({tpub}/0h/*)")))
        .expect_err("a public key cannot derive a hardened step");
    assert!(
        matches!(
            &error,
            AnalysisError::InvalidInput {
                input: InputRef::Descriptor(1),
                ..
            }
        ),
        "{error:?}"
    );
    assert!(!format!("{error:?}").contains(&tpub[..20]), "{error:?}");
}

#[test]
fn a_node_without_wallet_support_is_unserved_history_with_and_without_a_cache_wallet() {
    use stealth_engine::error::{AnalysisError, HistoryUnavailableReason};
    let exe = corepc_node::exe_path().expect("bitcoind not found");
    let mut conf = corepc_node::Conf::default();
    conf.args.push("-disablewallet");
    conf.wallet = None;
    let node = Node::with_conf(exe, &conf).expect("failed to start bitcoind");
    let gateway = gateway_for(&node);
    let address = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
    for persist in [false, true] {
        let error = gateway
            .scan_descriptors(
                &[ResolvedDescriptor {
                    desc: format!("addr({address})"),
                    internal: false,
                    active: false,
                    range_end: 0,
                }],
                persist,
                &HistoryLimit::default(),
            )
            .expect_err("no wallet to scan with");
        assert!(
            matches!(
                &error,
                AnalysisError::HistoryUnavailable {
                    reason: HistoryUnavailableReason::NoWalletSupport,
                    ..
                }
            ),
            "persist={persist}: {error:?}"
        );
    }
}
