//! Unit tests for the analysis engine, against an in-memory gateway.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

use bitcoin::address::NetworkUnchecked;
use bitcoin::{Address, Amount, OutPoint, Txid};

use crate::engine::{
    merge_chain_history, AnalysisEngine, EngineSettings, HistoryLimit, ScanTarget, UtxoInput,
};
use crate::error::{AnalysisError, HistoryOf, HistoryUnavailableReason, InputRef};
use crate::gateway::{
    BlockchainGateway, DecodedTransaction, DescriptorType, ResolvedDescriptor, TxFetchResults,
    TxInputRef, TxOutput, Utxo, UtxoSetResults, WalletHistory, WalletTxCategory, WalletTxEntry,
};
use crate::types::VulnerabilityType;

const ADDR: &str = "bcrt1q8ns65y2arcy6yh7wgjquhs04h4d0p66laks2hk";

fn addr() -> Address<NetworkUnchecked> {
    ADDR.parse().expect("address")
}

fn txid(n: u32) -> Txid {
    format!("{n:064x}").parse().expect("txid")
}

fn payment(n: u32) -> DecodedTransaction {
    DecodedTransaction {
        txid: txid(n),
        vin: vec![TxInputRef {
            previous_txid: txid(1000 + n),
            previous_vout: 0,
            sequence: 0xffff_ffff,
            coinbase: false,
        }],
        vout: vec![TxOutput {
            n: 0,
            address: Some(addr()),
            value: Amount::from_sat(50_000),
            script_type: DescriptorType::P2wpkh,
        }],
        version: 2,
        locktime: 0,
        vsize: 110,
        confirmations: 10,
    }
}

fn receive(n: u32) -> WalletTxEntry {
    WalletTxEntry {
        txid: txid(n),
        address: Some(addr()),
        category: WalletTxCategory::Receive,
        amount: Amount::from_sat(50_000),
        confirmations: 10,
        blockheight: 100 + n,
    }
}

fn unspent(n: u32) -> Utxo {
    Utxo {
        txid: txid(n),
        vout: 0,
        address: Some(addr()),
        amount: Amount::from_sat(50_000),
        confirmations: 10,
        script_type: DescriptorType::P2wpkh,
    }
}

/// What the node knows about the address: `payments` transactions paid it,
/// `still_unspent` of them are unspent.
fn chain_history(payments: u32, still_unspent: u32) -> WalletHistory {
    WalletHistory {
        wallet_txs: (1..=payments).map(receive).collect(),
        utxos: (1..=still_unspent).map(unspent).collect(),
        transactions: (1..=payments).map(|n| (txid(n), payment(n))).collect(),
        internal_addresses: HashSet::new(),
        derived_addresses: HashSet::from([addr()]),
        ranged_addresses: HashSet::new(),
        left_out: Default::default(),
        used_past_derived_range: false,
    }
}

fn pasted() -> UtxoInput {
    UtxoInput {
        txid: txid(1),
        vout: 0,
        value: None,
        address: None,
    }
}

struct FakeGateway {
    transactions: HashMap<Txid, DecodedTransaction>,
    broken: HashSet<Txid>,
    normalize_error: Option<AnalysisError>,
    txindex: Result<bool, AnalysisError>,
    pruned: Result<bool, AnalysisError>,
    history: Result<WalletHistory, AnalysisError>,
    scanned: RefCell<Vec<String>>,
    persisted: RefCell<Vec<bool>>,
    limits: RefCell<Vec<Option<u64>>>,
    own_transfer_caps: RefCell<Vec<Option<u64>>>,
    counted_of: RefCell<Vec<HistoryOf>>,
    unspent: Result<HashSet<OutPoint>, String>,
    failing: HashSet<OutPoint>,
    asked: RefCell<Vec<OutPoint>>,
    batches: RefCell<Vec<Vec<Txid>>>,
    vanished: HashSet<Txid>,
    fail_batches: bool,
    calls: RefCell<Vec<&'static str>>,
}

impl FakeGateway {
    fn new(history: Result<WalletHistory, AnalysisError>) -> Self {
        Self {
            transactions: HashMap::from([(txid(1), payment(1))]),
            broken: HashSet::new(),
            normalize_error: None,
            txindex: Ok(false),
            pruned: Ok(false),
            history,
            scanned: RefCell::new(Vec::new()),
            persisted: RefCell::new(Vec::new()),
            limits: RefCell::new(Vec::new()),
            own_transfer_caps: RefCell::new(Vec::new()),
            counted_of: RefCell::new(Vec::new()),
            unspent: Ok(HashSet::new()),
            failing: HashSet::new(),
            asked: RefCell::new(Vec::new()),
            batches: RefCell::new(Vec::new()),
            vanished: HashSet::new(),
            fail_batches: false,
            calls: RefCell::new(Vec::new()),
        }
    }
}

impl BlockchainGateway for FakeGateway {
    fn normalize_descriptor(&self, descriptor: &str) -> Result<Vec<String>, AnalysisError> {
        match &self.normalize_error {
            Some(error) => Err(error.clone()),
            // As the node refuses a descriptor it cannot parse, not knowing its place.
            None if descriptor.contains("bogus") => Err(refused(InputRef::Unplaced)),
            None => Ok(vec![descriptor.to_owned()]),
        }
    }

    fn derive_addresses(
        &self,
        descriptor: &ResolvedDescriptor,
    ) -> Result<Vec<Address<NetworkUnchecked>>, AnalysisError> {
        match descriptor.desc.contains("underivable") {
            true => Err(refused(InputRef::Unplaced)),
            false => Ok(vec![addr()]),
        }
    }

    fn scan_descriptors(
        &self,
        descriptors: &[ResolvedDescriptor],
        persist: bool,
        limit: &HistoryLimit,
    ) -> Result<WalletHistory, AnalysisError> {
        self.persisted.borrow_mut().push(persist);
        self.limits.borrow_mut().push(limit.max_txs);
        self.own_transfer_caps
            .borrow_mut()
            .push(limit.max_own_transfers);
        self.counted_of.borrow_mut().push(limit.of);
        // With an asker, a history one above the limit, so it is asked.
        if let (Some(limit_txs), Some(_)) = (limit.max_txs, &limit.ask) {
            limit.check(limit_txs + 1)?;
        }
        self.scanned
            .borrow_mut()
            .extend(descriptors.iter().map(|d| d.desc.clone()));
        self.history.clone()
    }

    fn list_wallet_descriptors(&self, _: &str) -> Result<Vec<ResolvedDescriptor>, AnalysisError> {
        Ok(Vec::new())
    }

    fn scan_wallet(&self, _: &str) -> Result<WalletHistory, AnalysisError> {
        Err(AnalysisError::internal("not used"))
    }

    fn known_wallet_txids(&self, _: &[String]) -> Result<HashSet<Txid>, AnalysisError> {
        Ok(HashSet::new())
    }

    fn txindex_synced(&self) -> Result<bool, AnalysisError> {
        self.txindex.clone()
    }

    fn pruned(&self) -> Result<bool, AnalysisError> {
        self.pruned.clone()
    }

    fn get_transaction(&self, txid: Txid) -> Result<DecodedTransaction, AnalysisError> {
        if self.broken.contains(&txid) {
            return Err(AnalysisError::unexpected_reply(format!("bad {txid}")));
        }
        // Core answers -5 for a tx that left the chain, which the gateway maps to not found.
        if self.vanished.contains(&txid) {
            return Err(not_found(txid, "gone"));
        }
        self.transactions
            .get(&txid)
            .cloned()
            .ok_or_else(|| not_found(txid, "unknown"))
    }

    fn get_transactions(&self, txids: &[Txid]) -> Result<TxFetchResults, AnalysisError> {
        self.batches.borrow_mut().push(txids.to_vec());
        self.calls.borrow_mut().push("getrawtransaction");
        if self.fail_batches {
            return Err(AnalysisError::transport("getrawtransaction: timeout"));
        }
        // As the trait's default: only a tx the node cannot find stays per tx.
        txids
            .iter()
            .map(|&txid| match self.get_transaction(txid) {
                Err(error @ AnalysisError::TransactionNotFound { .. }) => Ok((txid, Err(error))),
                fetched => Ok((txid, Ok(fetched?))),
            })
            .collect()
    }

    fn outputs_in_utxo_set(&self, outpoints: &[OutPoint]) -> Result<UtxoSetResults, AnalysisError> {
        self.asked.borrow_mut().extend_from_slice(outpoints);
        self.calls.borrow_mut().push("gettxout");
        let unspent = self.unspent.clone().map_err(AnalysisError::transport)?;
        Ok(outpoints
            .iter()
            .map(|op| {
                if self.failing.contains(op) {
                    (*op, Err(AnalysisError::node_busy("gettxout: busy", None)))
                } else {
                    (*op, Ok(unspent.contains(op)))
                }
            })
            .collect())
    }
}

fn scan(gateway: &FakeGateway) -> crate::types::Report {
    AnalysisEngine::new(gateway, EngineSettings::default())
        .analyze(ScanTarget::Utxos(vec![pasted()]))
        .expect("utxo scan")
}

fn address_reuse(report: &crate::types::Report) -> Option<&crate::types::Finding> {
    report
        .findings
        .iter()
        .find(|f| f.vulnerability_type == VulnerabilityType::AddressReuse)
}

#[test]
fn an_input_refused_before_the_node_is_named_by_its_position() {
    // BIP-32 test vector 1's master private key, published.
    let xprv = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
    let gateway = FakeGateway::new(Ok(chain_history(1, 1)));
    let scanned = AnalysisEngine::new(&gateway, EngineSettings::default()).analyze(
        ScanTarget::Descriptors(vec![format!("addr({ADDR})"), xprv.to_owned()]),
    );
    assert_eq!(
        scanned.err(),
        Some(AnalysisError::private_key_detected(InputRef::Descriptor(2)))
    );
    let settings = EngineSettings {
        ownership_descriptors: vec![String::new()],
        ..EngineSettings::default()
    };
    let owned = AnalysisEngine::new(&gateway, settings).analyze(ScanTarget::Utxos(vec![pasted()]));
    assert_eq!(
        owned.err(),
        Some(AnalysisError::empty_descriptor(InputRef::OwnDescriptor(1)))
    );
}

fn refused(input: InputRef) -> AnalysisError {
    AnalysisError::descriptor_normalization(input, "Address is not valid")
}

#[test]
fn a_descriptor_the_node_refuses_is_named_by_its_position() {
    let gateway = FakeGateway::new(Ok(chain_history(1, 1)));
    let scanned = AnalysisEngine::new(&gateway, EngineSettings::default()).analyze(
        ScanTarget::Descriptors(vec![format!("addr({ADDR})"), "addr(bogus)".into()]),
    );
    assert_eq!(scanned.err(), Some(refused(InputRef::Descriptor(2))));
    let owned = |descriptors: Vec<String>| {
        let settings = EngineSettings {
            ownership_descriptors: descriptors,
            ..EngineSettings::default()
        };
        AnalysisEngine::new(&gateway, settings)
            .analyze(ScanTarget::Utxos(vec![pasted()]))
            .err()
    };
    assert_eq!(
        owned(vec!["addr(bogus)".into()]),
        Some(refused(InputRef::OwnDescriptor(1)))
    );
    // Derived after normalizing, where the gateway is handed one descriptor at a time.
    assert_eq!(
        owned(vec![format!("addr({ADDR})"), "addr(underivable)".into()]),
        Some(refused(InputRef::OwnDescriptor(2)))
    );
    let mut pasted_refused = FakeGateway::new(Ok(chain_history(1, 1)));
    pasted_refused.normalize_error = Some(refused(InputRef::Unplaced));
    let addresses = AnalysisEngine::new(&pasted_refused, EngineSettings::default())
        .analyze(ScanTarget::Utxos(vec![pasted()]));
    assert_eq!(addresses.err(), Some(refused(InputRef::PastedAddresses)));
}

#[test]
fn a_descriptor_the_import_refuses_is_named_by_its_position() {
    // The gateway names the import's index; the engine maps it to the input given.
    let gateway = FakeGateway::new(Err(refused(InputRef::Resolved(1))));
    let scanned = AnalysisEngine::new(&gateway, EngineSettings::default()).analyze(
        ScanTarget::Descriptors(vec![format!("addr({ADDR})"), "addr(other)".into()]),
    );
    assert_eq!(scanned.err(), Some(refused(InputRef::Descriptor(2))));
}

/// The gateway's answer for a transaction the node does not know.
fn not_found(txid: Txid, message: &str) -> AnalysisError {
    AnalysisError::transaction_not_found(txid, None, message)
}

#[test]
fn a_pasted_output_counts_its_address_reuse_from_the_chain() {
    let gateway = FakeGateway::new(Ok(chain_history(12, 1)));
    let report = scan(&gateway);
    let reuse = address_reuse(&report).expect("address reuse finding");
    assert!(
        reuse.description.contains("reused across 12 transactions"),
        "{}",
        reuse.description
    );
    assert_eq!(report.stats.addresses_without_history, 0);
}

#[test]
fn the_address_history_comes_through_the_single_address_scan_path() {
    let gateway = FakeGateway::new(Ok(chain_history(12, 1)));
    scan(&gateway);
    assert_eq!(
        gateway.scanned.borrow().as_slice(),
        [format!("addr({ADDR})")]
    );
}

#[test]
fn an_address_whose_history_the_node_cannot_serve_is_counted_not_fatal() {
    let gateway = FakeGateway::new(Err(AnalysisError::history_unavailable(
        HistoryUnavailableReason::NoWalletSupport,
        "Method not found",
    )));
    let report = scan(&gateway);
    assert_eq!(report.stats.addresses_without_history, 1);
    assert!(address_reuse(&report).is_none());
    assert_eq!(report.stats.transactions_analyzed, 1);
}

#[test]
fn the_utxo_set_stays_what_was_pasted() {
    let gateway = FakeGateway::new(Ok(chain_history(12, 5)));
    let report = scan(&gateway);
    assert_eq!(report.stats.utxos_current, 1);
}

#[test]
fn the_node_entry_replaces_the_pasted_one_instead_of_doubling_it() {
    let mut history = chain_history(1, 1);
    merge_chain_history(&mut history, chain_history(12, 1));
    assert_eq!(history.wallet_txs.len(), 12);
    assert_eq!(history.transactions.len(), 12);
}

#[test]
fn a_pasted_output_the_node_did_not_return_is_kept() {
    let mut history = chain_history(1, 1);
    merge_chain_history(&mut history, chain_history(0, 0));
    assert_eq!(history.wallet_txs.len(), 1);
}

#[test]
fn an_output_missing_from_the_node_history_is_still_analyzed() {
    let gateway = FakeGateway::new(Ok(chain_history(0, 0)));
    let report = scan(&gateway);
    assert_eq!(report.stats.transactions_analyzed, 1);
    assert!(!report.summary.analyzed_nothing);
}

#[test]
fn utxo_mode_never_keeps_a_cache_wallet_for_its_addresses() {
    let gateway = FakeGateway::new(Ok(chain_history(3, 1)));
    let settings = EngineSettings {
        persist_scan_wallet: true,
        ..EngineSettings::default()
    };
    AnalysisEngine::new(&gateway, settings)
        .analyze(ScanTarget::Utxos(vec![pasted()]))
        .expect("utxo scan");
    assert_eq!(gateway.persisted.borrow().as_slice(), [false]);
}

#[test]
fn the_address_history_load_of_a_utxo_scan_carries_the_history_limit() {
    let gateway = FakeGateway::new(Ok(chain_history(3, 1)));
    scan(&gateway);
    let settings = EngineSettings {
        history_limit: HistoryLimit::at_most(3),
        ..EngineSettings::default()
    };
    AnalysisEngine::new(&gateway, settings)
        .analyze(ScanTarget::Utxos(vec![pasted()]))
        .expect("utxo scan");
    assert_eq!(gateway.limits.borrow().as_slice(), [Some(5_000), Some(3)]);
    assert_eq!(
        gateway.counted_of.borrow().as_slice(),
        [HistoryOf::PastedAddresses, HistoryOf::PastedAddresses]
    );
}

#[test]
fn both_scan_kinds_hand_the_gateway_the_cap_on_own_transfers() {
    let gateway = FakeGateway::new(Ok(chain_history(3, 1)));
    let settings = EngineSettings {
        history_limit: HistoryLimit {
            max_own_transfers: Some(7),
            ..HistoryLimit::default()
        },
        ..EngineSettings::default()
    };
    let engine = AnalysisEngine::new(&gateway, settings);
    engine
        .analyze(ScanTarget::Descriptor("wpkh(x/0/*)".into()))
        .expect("descriptor scan");
    engine
        .analyze(ScanTarget::Utxos(vec![pasted()]))
        .expect("utxo scan");
    assert_eq!(
        gateway.own_transfer_caps.borrow().as_slice(),
        [Some(7), Some(7)]
    );
}

#[test]
fn the_address_history_load_of_a_utxo_scan_asks_the_asker() {
    let gateway = FakeGateway::new(Ok(chain_history(3, 1)));
    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = std::sync::Arc::clone(&asked);
    let settings = EngineSettings {
        history_limit: HistoryLimit {
            ask: Some(std::sync::Arc::new(move |of, _, _| {
                seen.lock().unwrap().push(of);
                true
            })),
            ..HistoryLimit::at_most(3)
        },
        ..EngineSettings::default()
    };
    AnalysisEngine::new(&gateway, settings)
        .analyze(ScanTarget::Utxos(vec![pasted()]))
        .expect("told to go on");
    assert_eq!(*asked.lock().unwrap(), vec![HistoryOf::PastedAddresses]);
}

#[test]
fn a_descriptor_scan_carries_the_history_limit() {
    let gateway = FakeGateway::new(Ok(chain_history(3, 1)));
    let settings = EngineSettings {
        history_limit: HistoryLimit::unlimited(),
        ..EngineSettings::default()
    };
    AnalysisEngine::new(&gateway, settings)
        .analyze(ScanTarget::Descriptor(format!("addr({ADDR})")))
        .expect("descriptor scan");
    assert_eq!(gateway.limits.borrow().as_slice(), [None]);
    assert_eq!(gateway.counted_of.borrow().as_slice(), [HistoryOf::Wallet]);
}

#[test]
fn a_utxo_scan_whose_address_history_is_above_the_limit_stops_instead_of_going_on_without_it() {
    let too_large = AnalysisError::history_too_large(HistoryOf::PastedAddresses, 5_001, 5_000);
    let gateway = FakeGateway::new(Err(too_large.clone()));
    let error = AnalysisEngine::new(&gateway, EngineSettings::default())
        .analyze(ScanTarget::Utxos(vec![pasted()]))
        .expect_err("the history is above the limit");
    assert_eq!(error, too_large);
}

#[test]
fn an_ancestor_the_node_cannot_find_is_skipped() {
    let gateway = FakeGateway::new(Ok(chain_history(1, 1)));
    let fetched = gateway.get_transactions(&[txid(1001)]).expect("lookup");
    assert!(matches!(
        fetched[0].1,
        Err(AnalysisError::TransactionNotFound { .. })
    ));
    scan(&gateway);
}

#[test]
fn an_ancestor_with_invalid_data_fails_the_scan() {
    let mut gateway = FakeGateway::new(Ok(chain_history(1, 1)));
    gateway.broken.insert(txid(1001));
    let result = AnalysisEngine::new(&gateway, EngineSettings::default())
        .analyze(ScanTarget::Utxos(vec![pasted()]));
    assert!(result.is_err());
}

/// Transaction `n` spending output 0 of each of `parents`, in that order.
fn spending(n: u32, parents: &[u32]) -> (Txid, DecodedTransaction) {
    let tx = payment(n);
    let vin = parents
        .iter()
        .map(|p| TxInputRef {
            previous_txid: txid(*p),
            ..tx.vin[0].clone()
        })
        .collect();
    (txid(n), DecodedTransaction { vin, ..tx })
}

/// The txids of each batch `gateway` was asked for.
fn batches(gateway: &FakeGateway) -> Vec<Vec<Txid>> {
    gateway.batches.borrow().clone()
}

fn pasted_outputs(txids: &[u32]) -> Vec<UtxoInput> {
    txids
        .iter()
        .map(|n| UtxoInput {
            txid: txid(*n),
            ..pasted()
        })
        .collect()
}

#[test]
fn each_level_of_ancestors_is_asked_for_in_the_order_it_is_spent() {
    // Pasted 1, 3 and 2 spend 1001, 1003 and 1001; 1001 spends 2003, 1003 spends 2005, 2004
    // and 2003. A shared parent is asked for once, where its first spender put it; the
    // parents of one transaction in the order of its inputs.
    let txs = [
        spending(1, &[1001]),
        spending(3, &[1003]),
        spending(2, &[1001]),
        spending(1001, &[2003]),
        spending(1003, &[2005, 2004, 2003]),
    ];
    // Each scan builds its own sets, which a fetch order taken from them would follow.
    for _ in 0..16 {
        let mut gateway = FakeGateway::new(Ok(chain_history(3, 3)));
        gateway.transactions = txs.clone().into();
        gateway.broken = [2003, 2004, 2005].map(txid).into();
        gateway.txindex = Ok(true);
        let error = AnalysisEngine::new(&gateway, EngineSettings::default())
            .analyze(ScanTarget::Utxos(pasted_outputs(&[1, 3, 2])))
            .expect_err("no ancestor served");
        let message = error.to_string();
        assert!(
            message.ends_with(&format!("bad {}", txid(2003))),
            "{message}"
        );
        assert_eq!(
            batches(&gateway)[..2],
            [
                [1001, 1003].map(txid).to_vec(),
                [2003, 2005, 2004].map(txid).to_vec()
            ]
        );
    }
}

#[test]
fn a_transaction_the_scan_holds_is_not_asked_for_again() {
    // Pasted 2 spends pasted 1, and 1001 spends 1002, which the first level fetched.
    let mut gateway = FakeGateway::new(Ok(chain_history(2, 2)));
    gateway.transactions = [
        spending(1, &[1001]),
        spending(2, &[1, 1002]),
        spending(1001, &[1002, 2001]),
        spending(1002, &[2002]),
    ]
    .into();
    gateway.txindex = Ok(true);
    AnalysisEngine::new(&gateway, EngineSettings::default())
        .analyze(ScanTarget::Utxos(pasted_outputs(&[1, 2])))
        .expect("utxo scan");
    assert_eq!(
        batches(&gateway)[..2],
        [
            [1001, 1002].map(txid).to_vec(),
            [2001, 2002].map(txid).to_vec()
        ]
    );
}

#[test]
fn a_coinbase_input_names_no_parent_to_ask_for() {
    // Pasted 1 is a mining reward; pasted 2 spends 1001, another one.
    let reward = |n: u32| {
        let (id, tx) = spending(n, &[0]);
        let vin = vec![TxInputRef {
            previous_vout: u32::MAX,
            coinbase: true,
            ..tx.vin[0].clone()
        }];
        (id, DecodedTransaction { vin, ..tx })
    };
    let mut gateway = FakeGateway::new(Ok(chain_history(2, 2)));
    gateway.transactions = [reward(1), spending(2, &[1001]), reward(1001)].into();
    gateway.txindex = Ok(true);
    AnalysisEngine::new(&gateway, EngineSettings::default())
        .analyze(ScanTarget::Utxos(pasted_outputs(&[1, 2])))
        .expect("utxo scan");
    let asked = batches(&gateway);
    assert_eq!(asked[0], [txid(1001)]);
    assert!(!asked.iter().flatten().any(|t| *t == txid(0)), "{asked:?}");
}

#[test]
fn invalid_data_in_the_address_history_fails_the_scan() {
    let bad = AnalysisError::unexpected_reply("invalid amount -1 BTC in listunspent");
    let gateway = FakeGateway::new(Err(bad.clone()));
    let result = AnalysisEngine::new(&gateway, EngineSettings::default())
        .analyze(ScanTarget::Utxos(vec![pasted()]));
    assert_eq!(result.err(), Some(bad));
}

#[test]
fn a_pasted_output_the_node_cannot_find_is_named_in_the_error() {
    let mut gateway = FakeGateway::new(Ok(chain_history(1, 1)));
    // With a synced txindex, a miss is a txid the node does not know.
    gateway.txindex = Ok(true);
    let missing = UtxoInput {
        txid: txid(7),
        vout: 3,
        value: None,
        address: None,
    };
    let error = AnalysisEngine::new(&gateway, EngineSettings::default())
        .analyze(ScanTarget::Utxos(vec![missing]))
        .expect_err("an unknown pasted output must fail the scan");
    assert_eq!(
        error,
        AnalysisError::transaction_not_found(txid(7), Some(3), "unknown")
    );
}

// ─── dust outside the pasted outputs ────────────────────────────────────────

const DUST_PARENT: u32 = 77;
const DUST_CHILD: u32 = 78;

/// Two 600-sat outputs (:0, :1) at the address, as in mainnet 69ab…5f6c.
fn dust_parent() -> DecodedTransaction {
    let dust = |n| TxOutput {
        n,
        address: Some(addr()),
        value: Amount::from_sat(600),
        script_type: DescriptorType::P2wpkh,
    };
    DecodedTransaction {
        vout: vec![dust(0), dust(1)],
        ..payment(DUST_PARENT)
    }
}

/// Spends `:0` of the dust parent alongside a larger coin.
fn dust_child() -> DecodedTransaction {
    let mut tx = payment(DUST_CHILD);
    tx.vin.push(TxInputRef {
        previous_txid: txid(DUST_PARENT),
        previous_vout: 0,
        sequence: 0xffff_ffff,
        coinbase: false,
    });
    tx
}

/// Only `:1` is pasted; the address history comes from `history`.
fn dust_scan(gateway: &mut FakeGateway) -> crate::types::Report {
    gateway
        .transactions
        .insert(txid(DUST_PARENT), dust_parent());
    let pasted = UtxoInput {
        txid: txid(DUST_PARENT),
        vout: 1,
        value: None,
        address: None,
    };
    AnalysisEngine::new(&*gateway, EngineSettings::default())
        .analyze(ScanTarget::Utxos(vec![pasted]))
        .expect("utxo scan")
}

fn dust_status(report: &crate::types::Report, vout: u64) -> Option<String> {
    let parent = txid(DUST_PARENT).to_string();
    report
        .findings
        .iter()
        .filter(|f| f.vulnerability_type == VulnerabilityType::Dust)
        .filter_map(|f| f.details.as_ref())
        .find(|d| d["txid"].as_str() == Some(parent.as_str()) && d["vout"].as_u64() == Some(vout))
        .and_then(|d| d["status"].as_str().map(str::to_owned))
}

fn without_history() -> FakeGateway {
    FakeGateway::new(Err(AnalysisError::history_unavailable(
        HistoryUnavailableReason::NoWalletSupport,
        "wallet support is disabled",
    )))
}

#[test]
fn dust_spent_on_chain_outside_the_history_is_reported_spent() {
    let mut gateway = without_history();
    gateway.unspent = Ok(HashSet::from([OutPoint::new(txid(DUST_PARENT), 1)]));
    let report = dust_scan(&mut gateway);
    assert_eq!(dust_status(&report, 0).as_deref(), Some("spent"));
    assert_eq!(dust_status(&report, 1).as_deref(), Some("unspent"));
}

#[test]
fn pasted_dust_spent_on_chain_is_reported_spent() {
    let mut gateway = without_history();
    let report = dust_scan(&mut gateway);
    assert_eq!(dust_status(&report, 1).as_deref(), Some("spent"));
    let pasted = report
        .findings
        .iter()
        .find(|f| {
            f.details
                .as_ref()
                .is_some_and(|d| d["vout"].as_u64() == Some(1))
        })
        .expect("pasted dust finding");
    assert!(
        pasted.description.contains("pasted as unspent"),
        "{}",
        pasted.description
    );
    assert!(gateway
        .asked
        .borrow()
        .contains(&OutPoint::new(txid(DUST_PARENT), 1)));
}

#[test]
fn pasted_dust_the_node_cannot_check_stays_as_pasted() {
    let mut gateway = without_history();
    gateway.unspent = Err("node unreachable".into());
    let report = dust_scan(&mut gateway);
    assert_eq!(dust_status(&report, 1).as_deref(), Some("unspent"));
}

#[test]
fn a_pasted_output_the_node_fails_on_is_named_in_the_error() {
    let mut gateway = FakeGateway::new(Ok(chain_history(1, 1)));
    gateway.broken.insert(txid(1));
    let error = AnalysisEngine::new(&gateway, EngineSettings::default())
        .analyze(ScanTarget::Utxos(vec![pasted()]))
        .expect_err("a node error on a pasted output must fail the scan");
    assert!(
        error.to_string().contains(&format!("{}:0", txid(1))),
        "{error}"
    );
}

fn lost(message: &str) -> AnalysisError {
    AnalysisError::wallet_transaction_missing(txid(9), message)
}

#[test]
fn a_pasted_output_a_node_without_txindex_cannot_find_is_history_it_cannot_serve() {
    // Without a txindex Core finds no confirmed transaction, so the miss says nothing
    // about the txid: it may be right and confirmed.
    let gateway = FakeGateway::new(Ok(chain_history(1, 1)));
    let missing = UtxoInput {
        txid: txid(7),
        vout: 3,
        value: None,
        address: None,
    };
    let error = AnalysisEngine::new(&gateway, EngineSettings::default())
        .analyze(ScanTarget::Utxos(vec![missing]))
        .expect_err("the node cannot look the output up");
    assert!(
        matches!(
            &error,
            AnalysisError::HistoryUnavailable {
                reason: HistoryUnavailableReason::NoTxindex,
                message, .. } if message.contains(&format!("{}:3", txid(7))) && message.contains("-txindex")
        ),
        "{error:?}"
    );
}

#[test]
fn a_pasted_output_a_pruned_node_cannot_find_is_history_a_pruned_node_cannot_serve() {
    let mut gateway = FakeGateway::new(Ok(chain_history(1, 1)));
    gateway.pruned = Ok(true);
    let missing = UtxoInput {
        txid: txid(7),
        vout: 3,
        value: None,
        address: None,
    };
    let error = AnalysisEngine::new(&gateway, EngineSettings::default())
        .analyze(ScanTarget::Utxos(vec![missing]))
        .expect_err("a pruned node cannot look the output up");
    assert!(
        matches!(
            &error,
            AnalysisError::HistoryUnavailable {
                reason: HistoryUnavailableReason::Pruned,
                message, .. } if message.contains(&format!("{}:3", txid(7))) && message.contains("pruned")
        ),
        "{error:?}"
    );
}

#[test]
fn a_failed_txindex_probe_for_a_pasted_output_fails_with_its_error() {
    let mut gateway = FakeGateway::new(Ok(chain_history(1, 1)));
    let busy = AnalysisError::node_busy("getindexinfo: Loading", Some(-28));
    gateway.txindex = Err(busy.clone());
    let missing = UtxoInput {
        txid: txid(7),
        vout: 3,
        value: None,
        address: None,
    };
    let error = AnalysisEngine::new(&gateway, EngineSettings::default())
        .analyze(ScanTarget::Utxos(vec![missing]))
        .expect_err("the probe failed");
    assert_eq!(error, busy);
}

#[test]
fn an_address_history_a_node_without_txindex_cannot_look_up_is_counted_not_fatal() {
    let gateway = FakeGateway::new(Err(AnalysisError::history_unavailable(
        HistoryUnavailableReason::NoTxindex,
        "needs -txindex",
    )));
    let report = scan(&gateway);
    assert_eq!(report.stats.addresses_without_history, 1);
}

#[test]
fn a_descriptor_scan_still_fails_on_a_wallet_tx_the_node_cannot_return() {
    let missing = lost("No such mempool transaction");
    let gateway = FakeGateway::new(Err(missing.clone()));
    let result = AnalysisEngine::new(&gateway, EngineSettings::default())
        .analyze(ScanTarget::Descriptor(format!("addr({ADDR})")));
    assert_eq!(result.err(), Some(missing));
}

#[test]
fn an_unknown_txid_in_the_address_history_fails_the_utxo_scan() {
    // Only history the node cannot serve is counted; a lookup miss fails.
    let unknown = not_found(txid(9), "gone");
    let gateway = FakeGateway::new(Err(unknown.clone()));
    let result = AnalysisEngine::new(&gateway, EngineSettings::default())
        .analyze(ScanTarget::Utxos(vec![pasted()]));
    assert_eq!(result.err(), Some(unknown));
}

#[test]
fn a_node_error_while_normalizing_the_address_history_keeps_its_variant() {
    let mut gateway = FakeGateway::new(Ok(chain_history(1, 1)));
    let busy = AnalysisError::rpc(
        "getdescriptorinfo",
        String::new(),
        -28,
        "Loading block index...",
    );
    gateway.normalize_error = Some(busy.clone());
    let result = AnalysisEngine::new(&gateway, EngineSettings::default())
        .analyze(ScanTarget::Utxos(vec![pasted()]));
    assert_eq!(result.err(), Some(busy));
}

#[test]
fn a_wallet_tx_the_node_lists_and_cannot_return_fails_the_utxo_scan() {
    let missing = lost("evicted");
    let gateway = FakeGateway::new(Err(missing.clone()));
    let result = AnalysisEngine::new(&gateway, EngineSettings::default())
        .analyze(ScanTarget::Utxos(vec![pasted()]));
    assert_eq!(result.err(), Some(missing));
}

#[test]
fn a_call_the_whitelist_forbids_during_the_address_history_is_counted_not_fatal() {
    let gateway = FakeGateway::new(Err(AnalysisError::rpc_forbidden(
        "listunspent",
        String::new(),
    )));
    let report = scan(&gateway);
    assert_eq!(report.stats.addresses_without_history, 1);
}

const XPUB: &str = "tpubD6NzVbkrYhZ4XgiXtGrdW5XDAPFCL9h7we1vwNCpn8tGbBcgfVYjXyhWo4E1xkh56hjod1RhGjxbaTLV3X4FyWuejifB9jusQ46QzG87VKp";
const PUBKEY: &str = "03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd";
const PUBKEY2: &str = "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";

fn ranged(descriptor: &str) -> bool {
    crate::descriptor::is_ranged(descriptor)
}

#[test]
fn a_single_script_descriptor_is_not_ranged() {
    for d in [
        format!("addr({ADDR})"),
        "raw(0014e0a63d7b9c3a6a5b2c1d0e9f8a7b6c5d4e3f2a1b)".to_owned(),
        format!("wpkh({PUBKEY})"),
        format!("pkh({PUBKEY})#8fhd9pwu"),
        format!("tr({PUBKEY})"),
        format!("combo({PUBKEY})"),
        format!("wsh(multi(1,{PUBKEY},{PUBKEY2}))"),
        format!("wpkh({XPUB}/0/5)"),
    ] {
        assert!(!ranged(&d), "{d}");
    }
}

#[test]
fn a_wildcard_descriptor_is_ranged() {
    for d in [
        format!("wpkh({XPUB}/0/*)"),
        format!("wpkh({XPUB}/1/*')#qwer"),
        format!("wsh(multi(1,{XPUB}/0/*,{PUBKEY}))"),
    ] {
        assert!(ranged(&d), "{d}");
    }
}

#[test]
fn dust_unspent_on_chain_but_not_pasted_is_reported_unspent() {
    let mut gateway = without_history();
    gateway.unspent = Ok(HashSet::from([OutPoint::new(txid(DUST_PARENT), 0)]));
    let report = dust_scan(&mut gateway);
    assert_eq!(dust_status(&report, 0).as_deref(), Some("unspent"));
}

#[test]
fn dust_whose_status_the_node_cannot_give_is_reported_unknown() {
    let mut gateway = without_history();
    gateway.unspent = Err("node unreachable".into());
    let report = dust_scan(&mut gateway);
    assert_eq!(dust_status(&report, 0).as_deref(), Some("unknown"));
    let unknown = report
        .findings
        .iter()
        .find(|f| {
            f.details
                .as_ref()
                .is_some_and(|d| d["status"].as_str() == Some("unknown"))
        })
        .expect("unknown dust finding");
    assert_eq!(unknown.severity, crate::types::Severity::Low);
}

#[test]
fn dust_whose_spend_is_in_the_history_needs_no_node_call() {
    let history = WalletHistory {
        wallet_txs: vec![
            WalletTxEntry {
                txid: txid(DUST_PARENT),
                ..receive(DUST_PARENT)
            },
            WalletTxEntry {
                txid: txid(DUST_CHILD),
                address: None,
                category: WalletTxCategory::Send,
                ..receive(DUST_CHILD)
            },
        ],
        utxos: Vec::new(),
        transactions: HashMap::from([
            (txid(DUST_PARENT), dust_parent()),
            (txid(DUST_CHILD), dust_child()),
        ]),
        internal_addresses: HashSet::new(),
        derived_addresses: HashSet::from([addr()]),
        ranged_addresses: HashSet::new(),
        left_out: Default::default(),
        used_past_derived_range: false,
    };
    let mut gateway = FakeGateway::new(Ok(history));
    let report = dust_scan(&mut gateway);
    assert_eq!(dust_status(&report, 0).as_deref(), Some("spent"));
    assert_eq!(
        gateway.asked.borrow().as_slice(),
        [OutPoint::new(txid(DUST_PARENT), 1)],
        "only the pasted coin is asked; the confirmed spend of :0 settles it"
    );
}

/// A descriptor scan whose history holds the dust parent (with
/// `parent_confirmations`), the wallet listing `listed` of its outputs, and,
/// when given, a child spending `:0`.
fn dust_descriptor_scan(
    gateway: &mut FakeGateway,
    listed: &[u32],
    parent_confirmations: u32,
    child_confirmations: Option<u32>,
) -> crate::types::Report {
    let parent = DecodedTransaction {
        confirmations: parent_confirmations,
        ..dust_parent()
    };
    gateway
        .transactions
        .entry(txid(DUST_PARENT))
        .or_insert_with(|| parent.clone());
    let mut transactions = HashMap::from([(txid(DUST_PARENT), parent)]);
    let mut wallet_txs = vec![receive(DUST_PARENT)];
    if let Some(confirmations) = child_confirmations {
        transactions.insert(
            txid(DUST_CHILD),
            DecodedTransaction {
                confirmations,
                ..dust_child()
            },
        );
        wallet_txs.push(WalletTxEntry {
            address: None,
            category: WalletTxCategory::Send,
            ..receive(DUST_CHILD)
        });
    }
    gateway.history = Ok(WalletHistory {
        wallet_txs,
        utxos: listed
            .iter()
            .map(|&vout| Utxo {
                vout,
                amount: Amount::from_sat(600),
                ..unspent(DUST_PARENT)
            })
            .collect(),
        transactions,
        internal_addresses: HashSet::new(),
        derived_addresses: HashSet::from([addr()]),
        ranged_addresses: HashSet::new(),
        left_out: Default::default(),
        used_past_derived_range: false,
    });
    AnalysisEngine::new(&*gateway, EngineSettings::default())
        .analyze(ScanTarget::Descriptor(format!("addr({ADDR})")))
        .expect("descriptor scan")
}

#[test]
fn dust_absent_from_the_utxo_set_with_its_creating_tx_gone_is_unknown() {
    let mut gateway = without_history();
    gateway.vanished.insert(txid(DUST_PARENT));
    let report = dust_descriptor_scan(&mut gateway, &[], 0, None);
    assert_eq!(dust_status(&report, 0).as_deref(), Some("unknown"));
    assert_eq!(dust_status(&report, 1).as_deref(), Some("unknown"));
}

#[test]
fn dust_absent_from_the_utxo_set_with_its_creating_tx_still_in_the_mempool_is_unknown() {
    let mut gateway = without_history();
    gateway.transactions.insert(
        txid(DUST_PARENT),
        DecodedTransaction {
            confirmations: 0,
            ..dust_parent()
        },
    );
    let report = dust_descriptor_scan(&mut gateway, &[], 0, None);
    assert_eq!(dust_status(&report, 0).as_deref(), Some("unknown"));
}

#[test]
fn dust_absent_from_the_utxo_set_with_its_creating_tx_confirmed_since_is_spent() {
    let mut gateway = without_history();
    gateway.transactions.insert(
        txid(DUST_PARENT),
        DecodedTransaction {
            confirmations: 1,
            ..dust_parent()
        },
    );
    let report = dust_descriptor_scan(&mut gateway, &[], 0, None);
    assert_eq!(dust_status(&report, 0).as_deref(), Some("spent"));
    assert_eq!(
        gateway.batches.borrow().as_slice(),
        [vec![txid(DUST_PARENT)]],
        "one batched lookup per unconfirmed creating tx"
    );
}

#[test]
fn dust_whose_own_answer_fails_is_unknown_while_the_rest_are_answered() {
    let mut gateway = without_history();
    gateway.failing = HashSet::from([OutPoint::new(txid(DUST_PARENT), 0)]);
    gateway.unspent = Ok(HashSet::from([OutPoint::new(txid(DUST_PARENT), 1)]));
    let report = dust_descriptor_scan(&mut gateway, &[], 10, None);
    assert_eq!(dust_status(&report, 0).as_deref(), Some("unknown"));
    assert_eq!(dust_status(&report, 1).as_deref(), Some("unspent"));
}

#[test]
fn dust_spent_by_an_unconfirmed_tx_that_was_replaced_is_unspent() {
    let mut gateway = without_history();
    gateway.unspent = Ok(HashSet::from([
        OutPoint::new(txid(DUST_PARENT), 0),
        OutPoint::new(txid(DUST_PARENT), 1),
    ]));
    let report = dust_descriptor_scan(&mut gateway, &[], 10, Some(0));
    assert_eq!(dust_status(&report, 0).as_deref(), Some("unspent"));
    assert!(gateway
        .asked
        .borrow()
        .contains(&OutPoint::new(txid(DUST_PARENT), 0)));
}

#[test]
fn dust_spent_by_a_confirmed_tx_needs_no_node_call() {
    let mut gateway = without_history();
    let report = dust_descriptor_scan(&mut gateway, &[], 10, Some(3));
    assert_eq!(dust_status(&report, 0).as_deref(), Some("spent"));
    assert_eq!(
        gateway.asked.borrow().as_slice(),
        [OutPoint::new(txid(DUST_PARENT), 1)]
    );
}

#[test]
fn dust_spent_by_an_unconfirmed_tx_without_a_node_answer_is_unknown() {
    let mut failing_output = without_history();
    failing_output.failing = HashSet::from([OutPoint::new(txid(DUST_PARENT), 0)]);
    let mut failing_call = without_history();
    failing_call.unspent = Err("node unreachable".into());
    for gateway in [&mut failing_output, &mut failing_call] {
        let report = dust_descriptor_scan(gateway, &[], 10, Some(0));
        assert_eq!(dust_status(&report, 0).as_deref(), Some("unknown"));
    }
}

#[test]
fn pasted_dust_with_a_confirmed_spend_in_the_history_is_spent_without_asking() {
    let child = DecodedTransaction {
        vin: vec![TxInputRef {
            previous_txid: txid(DUST_PARENT),
            previous_vout: 1,
            sequence: 0xffff_ffff,
            coinbase: false,
        }],
        ..payment(DUST_CHILD)
    };
    let history = WalletHistory {
        wallet_txs: vec![
            receive(DUST_PARENT),
            WalletTxEntry {
                address: None,
                category: WalletTxCategory::Send,
                ..receive(DUST_CHILD)
            },
        ],
        utxos: Vec::new(),
        transactions: HashMap::from([
            (txid(DUST_PARENT), dust_parent()),
            (txid(DUST_CHILD), child),
        ]),
        internal_addresses: HashSet::new(),
        derived_addresses: HashSet::from([addr()]),
        ranged_addresses: HashSet::new(),
        left_out: Default::default(),
        used_past_derived_range: false,
    };
    let mut gateway = FakeGateway::new(Ok(history));
    gateway.unspent = Err("node unreachable".into());
    let report = dust_scan(&mut gateway);
    assert_eq!(dust_status(&report, 1).as_deref(), Some("spent"));
    assert!(!gateway
        .asked
        .borrow()
        .contains(&OutPoint::new(txid(DUST_PARENT), 1)));
}

#[test]
fn a_descriptor_scan_does_not_look_up_wallet_listed_dust() {
    let mut gateway = without_history();
    let report = dust_descriptor_scan(&mut gateway, &[1], 10, None);
    assert_eq!(dust_status(&report, 1).as_deref(), Some("unspent"));
    assert_eq!(
        gateway.asked.borrow().as_slice(),
        [OutPoint::new(txid(DUST_PARENT), 0)]
    );
}

#[test]
fn unconfirmed_dust_listed_by_the_address_history_is_unspent_without_asking() {
    let parent = DecodedTransaction {
        confirmations: 0,
        ..dust_parent()
    };
    let listed = |vout| Utxo {
        vout,
        amount: Amount::from_sat(600),
        confirmations: 0,
        ..unspent(DUST_PARENT)
    };
    let history = WalletHistory {
        wallet_txs: vec![receive(DUST_PARENT)],
        utxos: vec![listed(0), listed(1)],
        transactions: HashMap::from([(txid(DUST_PARENT), parent.clone())]),
        internal_addresses: HashSet::new(),
        derived_addresses: HashSet::from([addr()]),
        ranged_addresses: HashSet::new(),
        left_out: Default::default(),
        used_past_derived_range: false,
    };
    let mut gateway = FakeGateway::new(Ok(history));
    gateway.transactions.insert(txid(DUST_PARENT), parent);
    let report = dust_scan(&mut gateway);
    assert_eq!(dust_status(&report, 0).as_deref(), Some("unspent"));
    let freeze = report
        .findings
        .iter()
        .find(|f| {
            f.details
                .as_ref()
                .is_some_and(|d| d["vout"].as_u64() == Some(0))
        })
        .and_then(|f| f.correction.clone())
        .unwrap_or_default();
    assert!(freeze.starts_with("Freeze it"), "{freeze}");
    assert!(gateway.asked.borrow().is_empty());
}

#[test]
fn the_creating_tx_is_checked_before_the_utxo_set() {
    let mut gateway = without_history();
    let report = dust_descriptor_scan(&mut gateway, &[], 10, None);
    assert_eq!(dust_status(&report, 0).as_deref(), Some("spent"));
    assert_eq!(
        gateway.calls.borrow().as_slice(),
        ["getrawtransaction", "gettxout"]
    );
}

#[test]
fn dust_whose_creating_tx_left_the_chain_is_unknown() {
    let mut reorged = without_history();
    reorged.transactions.insert(
        txid(DUST_PARENT),
        DecodedTransaction {
            confirmations: 0,
            ..dust_parent()
        },
    );
    let mut gone = without_history();
    gone.vanished.insert(txid(DUST_PARENT));
    for gateway in [&mut reorged, &mut gone] {
        let report = dust_descriptor_scan(gateway, &[], 10, None);
        assert_eq!(dust_status(&report, 0).as_deref(), Some("unknown"));
    }
}

#[test]
fn pasted_dust_whose_creating_tx_is_unconfirmed_is_not_called_spent() {
    let mut gateway = without_history();
    gateway.transactions.insert(
        txid(DUST_PARENT),
        DecodedTransaction {
            confirmations: 0,
            ..dust_parent()
        },
    );
    let pasted = UtxoInput {
        txid: txid(DUST_PARENT),
        vout: 1,
        value: None,
        address: None,
    };
    let report = AnalysisEngine::new(&gateway, EngineSettings::default())
        .analyze(ScanTarget::Utxos(vec![pasted]))
        .expect("utxo scan");
    assert_eq!(dust_status(&report, 1).as_deref(), Some("unspent"));
}

#[test]
fn a_failed_creating_tx_lookup_still_reports_present_dust_unspent() {
    let mut gateway = without_history();
    gateway.fail_batches = true;
    gateway.unspent = Ok(HashSet::from([OutPoint::new(txid(DUST_PARENT), 1)]));
    let report = dust_descriptor_scan(&mut gateway, &[], 10, None);
    assert_eq!(dust_status(&report, 0).as_deref(), Some("unknown"));
    assert_eq!(dust_status(&report, 1).as_deref(), Some("unspent"));
    let freeze = report
        .findings
        .iter()
        .find(|f| {
            f.details
                .as_ref()
                .is_some_and(|d| d["vout"].as_u64() == Some(1))
        })
        .and_then(|f| f.correction.clone())
        .unwrap_or_default();
    assert!(freeze.starts_with("Freeze it"), "{freeze}");
}

fn with_conflicted(mut history: WalletHistory, conflicted: &[u32]) -> WalletHistory {
    history.left_out.conflicted = conflicted.iter().map(|&n| txid(n)).collect();
    history
}

#[test]
fn a_descriptor_scan_names_the_conflicted_txs_the_gateway_left_out() {
    let gateway = FakeGateway::new(Ok(with_conflicted(chain_history(2, 1), &[9, 7])));
    let report = AnalysisEngine::new(&gateway, EngineSettings::default())
        .analyze(ScanTarget::Descriptor(format!("addr({ADDR})")))
        .expect("descriptor scan");
    assert_eq!(report.stats.conflicted_txids, vec![txid(7), txid(9)]);
    assert_eq!(report.stats.transactions_analyzed, 2);
}

#[test]
fn a_utxo_scan_names_the_conflicted_txs_of_the_address_history() {
    let gateway = FakeGateway::new(Ok(with_conflicted(chain_history(12, 1), &[40])));
    let report = scan(&gateway);
    assert_eq!(report.stats.conflicted_txids, vec![txid(40)]);
}

#[test]
fn a_scan_without_conflicted_txs_names_none() {
    let gateway = FakeGateway::new(Ok(chain_history(12, 1)));
    assert!(scan(&gateway).stats.conflicted_txids.is_empty());
}

#[test]
fn conflicted_txids_come_out_in_the_order_they_are_printed() {
    // Displayed hex reverses the bytes: 0x200 prints after 3 but sorts before it internally.
    let gateway = FakeGateway::new(Ok(with_conflicted(chain_history(2, 1), &[0x200, 3])));
    let report = AnalysisEngine::new(&gateway, EngineSettings::default())
        .analyze(ScanTarget::Descriptor(format!("addr({ADDR})")))
        .expect("descriptor scan");
    let printed: Vec<String> = report
        .stats
        .conflicted_txids
        .iter()
        .map(Txid::to_string)
        .collect();
    assert_eq!(printed, [txid(3).to_string(), txid(0x200).to_string()]);
}

#[test]
fn replaced_and_abandoned_txs_reach_the_report_in_printed_order() {
    let mut history = chain_history(2, 1);
    history.left_out.mempool_conflicted = [(txid(0x200), txid(50)), (txid(3), txid(51))].into();
    history.left_out.abandoned = [txid(0x300), txid(4)].into();
    history.left_out.unavailable = [txid(0x400), txid(5)].into();
    let gateway = FakeGateway::new(Ok(history));
    let report = AnalysisEngine::new(&gateway, EngineSettings::default())
        .analyze(ScanTarget::Descriptor(format!("addr({ADDR})")))
        .expect("descriptor scan");
    let replaced: Vec<(Txid, Txid)> = report
        .stats
        .mempool_conflicted_txids
        .iter()
        .map(|r| (r.txid, r.conflicts_with))
        .collect();
    assert_eq!(replaced, [(txid(3), txid(51)), (txid(0x200), txid(50))]);
    assert_eq!(report.stats.abandoned_txids, [txid(4), txid(0x300)]);
    assert_eq!(report.stats.unavailable_txids, [txid(5), txid(0x400)]);
}

#[test]
fn a_utxo_scan_names_the_replaced_and_abandoned_txs_of_the_address_history() {
    let mut history = chain_history(12, 1);
    history.left_out.mempool_conflicted = [(txid(40), txid(41))].into();
    history.left_out.abandoned = [txid(42)].into();
    history.left_out.unavailable = [txid(43)].into();
    history.left_out.orphaned = [txid(44)].into();
    let report = scan(&FakeGateway::new(Ok(history)));
    assert_eq!(report.stats.orphaned_txids, [txid(44)]);
    assert_eq!(report.stats.unavailable_txids, [txid(43)]);
    assert_eq!(report.stats.mempool_conflicted_txids.len(), 1);
    assert_eq!(report.stats.abandoned_txids, [txid(42)]);
}

/// What the node knows about the address: it received `coins` coinbase outputs and spent
/// each alone, so every parent is in the history.
fn spent_history(coins: u32) -> WalletHistory {
    crate::detect::spent_from(&addr(), coins)
}

#[test]
fn a_descriptor_scan_counts_the_coins_spent_and_a_utxo_scan_gives_a_floor() {
    let mut gateway = FakeGateway::new(Ok(spent_history(3)));
    let descriptor = AnalysisEngine::new(&gateway, EngineSettings::default())
        .analyze(ScanTarget::Descriptor(format!("addr({ADDR})")))
        .expect("descriptor scan");
    let reuse = address_reuse(&descriptor).expect("address reuse finding");
    assert!(
        reuse
            .description
            .ends_with("reused across 3 transactions, 3 coins spent from it, each one signed under the same key"),
        "{}",
        reuse.description
    );
    // The pasted output's address had its history served, but a UTXO scan may still lack
    // spends: the count stays a floor.
    gateway.transactions = spent_history(3).transactions;
    let pasted = scan(&gateway);
    let reuse = address_reuse(&pasted).expect("address reuse finding");
    assert!(
        reuse
            .description
            .ends_with("reused across 3 transactions, at least 3 coins spent from it, each one signed under the same key"),
        "{}",
        reuse.description
    );
}

#[test]
fn a_scan_with_cuts_out_of_order_fails_before_it_starts() {
    let gateway = FakeGateway::new(Ok(spent_history(3)));
    let settings = EngineSettings {
        config: crate::config::AnalysisConfig {
            thresholds: crate::config::DetectorThresholds {
                many_signed_warning_min: 60,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };
    let scanned = AnalysisEngine::new(&gateway, settings)
        .analyze(ScanTarget::Descriptor(format!("addr({ADDR})")));
    assert!(
        matches!(scanned, Err(AnalysisError::InvalidThresholds { .. })),
        "{scanned:?}"
    );
    assert!(gateway.scanned.borrow().is_empty());
}
