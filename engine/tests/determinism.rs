// Determinism tests: two scans of the same wallet history must produce
// byte-identical serialized reports, regardless of HashMap/HashSet seeds.
//
// Runs entirely in memory; no bitcoind node required.

use std::collections::{HashMap, HashSet};

use bitcoin::address::NetworkUnchecked;
use bitcoin::hashes::Hash;
use bitcoin::{
    Address, Amount, Network, PubkeyHash, ScriptBuf, Txid, WPubkeyHash, WitnessProgram,
    WitnessVersion,
};
use stealth_engine::config::DetectorThresholds;
use stealth_engine::gateway::{
    DecodedTransaction, DescriptorType, TxInputRef, TxOutput, Utxo, WalletHistory,
    WalletTxCategory, WalletTxEntry,
};
use stealth_engine::{Finding, TxGraph, VulnerabilityType};

// ─── builders ───────────────────────────────────────────────────────────────

fn txid(n: u64) -> Txid {
    format!("{:0<64x}", n).parse().expect("valid txid hex")
}

fn parse_addr(script: ScriptBuf) -> Address<NetworkUnchecked> {
    let checked =
        Address::from_script(&script, Network::Regtest).expect("script encodes to an address");
    checked
        .to_string()
        .parse::<Address<NetworkUnchecked>>()
        .expect("valid regtest address string")
}

fn wpkh(seed: u8) -> Address<NetworkUnchecked> {
    parse_addr(ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array(
        [seed; 20],
    )))
}

fn pkh(seed: u8) -> Address<NetworkUnchecked> {
    parse_addr(ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array(
        [seed; 20],
    )))
}

fn tr(seed: u8) -> Address<NetworkUnchecked> {
    let program = WitnessProgram::new(WitnessVersion::V1, &[seed; 32]).expect("32-byte v1 program");
    parse_addr(ScriptBuf::new_witness_program(&program))
}

fn vin(prev: Txid, vout: u32) -> TxInputRef {
    TxInputRef {
        previous_txid: prev,
        previous_vout: vout,
        sequence: 0xffff_fffd,
        coinbase: false,
    }
}

fn out(n: u32, addr: &Address<NetworkUnchecked>, sats: u64) -> TxOutput {
    TxOutput {
        n,
        address: Some(addr.clone()),
        value: Amount::from_sat(sats),
        script_type: DescriptorType::P2wpkh,
    }
}

fn tx(id: Txid, vins: Vec<TxInputRef>, vouts: Vec<TxOutput>) -> DecodedTransaction {
    DecodedTransaction {
        txid: id,
        vin: vins,
        vout: vouts,
        version: 2,
        locktime: 0,
        vsize: 200,
        confirmations: 3,
    }
}

fn recv(id: Txid, addr: &Address<NetworkUnchecked>, sats: u64, conf: u32) -> WalletTxEntry {
    WalletTxEntry {
        txid: id,
        address: Some(addr.clone()),
        category: WalletTxCategory::Receive,
        amount: Amount::from_sat(sats),
        confirmations: conf,
        blockheight: 100,
    }
}

fn sent(id: Txid) -> WalletTxEntry {
    WalletTxEntry {
        txid: id,
        address: None,
        category: WalletTxCategory::Send,
        amount: Amount::from_sat(0),
        confirmations: 2,
        blockheight: 110,
    }
}

fn utxo(id: Txid, vout: u32, addr: &Address<NetworkUnchecked>, sats: u64, conf: u32) -> Utxo {
    Utxo {
        txid: id,
        vout,
        address: Some(addr.clone()),
        amount: Amount::from_sat(sats),
        confirmations: conf,
        script_type: DescriptorType::P2wpkh,
    }
}

// ─── synthetic wallet history ───────────────────────────────────────────────
//
// A deliberately messy wallet: reused addresses, dust (received and spent),
// a consolidation, mixed script types, a peel chain, toxic change, an
// exchange-like batch deposit, and a tainted merge. Rich enough that every
// HashSet/HashMap iteration in the detectors has more than one element.

fn build_history() -> WalletHistory {
    // Ours
    let w: Vec<Address<NetworkUnchecked>> = (1u8..=17).map(wpkh).collect();
    let c1 = wpkh(18);
    let c2 = wpkh(19);
    let c3 = wpkh(20);
    let t0 = tr(21);
    let p0 = pkh(22);
    // Externals
    let e: Vec<Address<NetworkUnchecked>> = (160u8..=166).map(wpkh).collect();
    let ep1 = wpkh(170);
    let ep2 = wpkh(171);
    let ep3 = wpkh(172);
    let xpa = wpkh(180);
    let xe: Vec<Address<NetworkUnchecked>> = (181u8..=185).map(wpkh).collect();

    let f1 = txid(0x21);
    let f2 = txid(0x22);
    let f3 = txid(0x23);
    let f4 = txid(0x24);
    let f5 = txid(0x25);
    let f6 = txid(0x26);
    let d1 = txid(0x27);
    let d2 = txid(0x28);
    let f7 = txid(0x29);
    let c1x = txid(0x2A);
    let s3 = txid(0x2B);
    let s1 = txid(0x2C);
    let s5 = txid(0x2D);
    let s6 = txid(0x2E);
    let s4 = txid(0x2F);
    let f8 = txid(0x30);
    let p1x = txid(0x31);
    let p2x = txid(0x32);
    let p3x = txid(0x33);
    let f9 = txid(0x34);
    let x1 = txid(0x35);
    let xp = txid(0x36);
    let f10 = txid(0x37);

    let txs = vec![
        // Funding from external sources (grandparents are phantom txids).
        tx(
            f1,
            vec![vin(txid(0x11), 0), vin(txid(0x12), 0)],
            vec![out(0, &w[0], 50_000_000), out(1, &e[0], 3_000_000)],
        ),
        tx(f2, vec![vin(txid(0x13), 1)], vec![out(0, &w[0], 7_000_000)]),
        tx(
            f3,
            vec![vin(txid(0x13), 0)],
            vec![out(0, &w[1], 20_000_000)],
        ),
        tx(f4, vec![vin(txid(0x14), 0)], vec![out(0, &w[1], 4_000_000)]),
        tx(
            f5,
            vec![vin(txid(0x15), 0)],
            vec![out(0, &w[2], 30_000_000)],
        ),
        tx(f6, vec![vin(txid(0x16), 0)], vec![out(0, &p0, 25_000_000)]),
        tx(
            d1,
            vec![vin(txid(0x17), 0)],
            vec![out(0, &w[3], 800), out(1, &e[1], 5_000_000)],
        ),
        tx(d2, vec![vin(txid(0x18), 0)], vec![out(0, &w[5], 900)]),
        tx(
            f7,
            vec![vin(txid(0x19), 0), vin(txid(0x1A), 0)],
            vec![out(0, &t0, 15_000_000)],
        ),
        tx(
            f8,
            vec![vin(txid(0x1B), 0)],
            vec![out(0, &w[10], 100_000_000)],
        ),
        tx(
            f9,
            vec![vin(txid(0x1C), 0)],
            vec![out(0, &w[11], 12_345_678)],
        ),
        tx(
            f10,
            vec![vin(txid(0x12), 3)],
            vec![out(0, &w[13], 10_000_000), out(1, &w[14], 300_000)],
        ),
        // Consolidation of three of our UTXOs (mixed script types).
        tx(
            c1x,
            vec![vin(f2, 0), vin(f4, 0), vin(f7, 0)],
            vec![out(0, &w[4], 25_900_000)],
        ),
        // Dust spent alongside a normal input.
        tx(
            s3,
            vec![vin(d1, 0), vin(f5, 0)],
            vec![out(0, &e[2], 28_000_000), out(1, &w[6], 1_987_654)],
        ),
        // Two-input send with one unnecessary input.
        tx(
            s1,
            vec![vin(f1, 0), vin(f3, 0)],
            vec![out(0, &e[3], 10_000_000), out(1, &w[7], 59_899_999)],
        ),
        // Payment leaving toxic change...
        tx(
            s5,
            vec![vin(f6, 0)],
            vec![out(0, &e[4], 24_990_000), out(1, &w[8], 5_000)],
        ),
        // ...later merged with a much larger UTXO.
        tx(
            s6,
            vec![vin(s5, 1), vin(s1, 1)],
            vec![out(0, &e[5], 59_000_000), out(1, &w[9], 800_000)],
        ),
        // Fully deterministic input→output links.
        tx(
            s4,
            vec![vin(f10, 0), vin(f10, 1)],
            vec![out(0, &e[6], 9_900_000), out(1, &w[15], 250_000)],
        ),
        // Peel chain: P1 → P2 → P3.
        tx(
            p1x,
            vec![vin(f8, 0)],
            vec![out(0, &ep1, 9_000_000), out(1, &c1, 90_500_000)],
        ),
        tx(
            p2x,
            vec![vin(p1x, 1)],
            vec![out(0, &ep2, 8_000_000), out(1, &c2, 82_000_000)],
        ),
        tx(
            p3x,
            vec![vin(p2x, 1)],
            vec![out(0, &ep3, 7_000_000), out(1, &c3, 74_500_000)],
        ),
        // Exchange-like batch withdrawal paying us.
        tx(xp, vec![vin(txid(0x1D), 0)], vec![out(0, &xpa, 63_000_000)]),
        tx(
            x1,
            vec![vin(xp, 0)],
            vec![
                out(0, &w[12], 10_000_000),
                out(1, &xe[0], 9_500_000),
                out(2, &xe[1], 10_500_000),
                out(3, &xe[2], 11_000_000),
                out(4, &xe[3], 9_000_000),
                out(5, &xe[4], 12_000_000),
            ],
        ),
    ];
    let transactions: HashMap<Txid, DecodedTransaction> =
        txs.into_iter().map(|t| (t.txid, t)).collect();

    let wallet_txs = vec![
        recv(f1, &w[0], 50_000_000, 40),
        recv(f2, &w[0], 7_000_000, 38),
        recv(f3, &w[1], 20_000_000, 36),
        recv(f4, &w[1], 4_000_000, 34),
        recv(f5, &w[2], 30_000_000, 32),
        recv(f6, &p0, 25_000_000, 30),
        recv(d1, &w[3], 800, 28),
        recv(d2, &w[5], 900, 26),
        recv(f7, &t0, 15_000_000, 24),
        recv(f8, &w[10], 100_000_000, 22),
        recv(f9, &w[11], 12_345_678, 150),
        recv(f10, &w[13], 10_000_000, 20),
        recv(x1, &w[12], 10_000_000, 3),
        sent(c1x),
        sent(s3),
        sent(s1),
        sent(s5),
        sent(s6),
        sent(s4),
        sent(p1x),
        sent(p2x),
        sent(p3x),
    ];

    let utxos = vec![
        utxo(c1x, 0, &w[4], 25_900_000, 5),
        utxo(d2, 0, &w[5], 900, 8),
        utxo(s6, 1, &w[9], 800_000, 2),
        utxo(p3x, 1, &c3, 74_500_000, 1),
        utxo(f9, 0, &w[11], 12_345_678, 150),
        utxo(x1, 0, &w[12], 10_000_000, 3),
    ];

    let mut derived_addresses: HashSet<Address<NetworkUnchecked>> = w.iter().cloned().collect();
    derived_addresses.extend([c1, c2, c3, t0, p0]);
    let internal_addresses: HashSet<Address<NetworkUnchecked>> = HashSet::from([w[7].clone()]);

    WalletHistory {
        wallet_txs,
        utxos,
        transactions,
        internal_addresses,
        ranged_addresses: derived_addresses.clone(),
        derived_addresses,
        left_out: Default::default(),
        used_past_derived_range: false,
    }
}

fn scan(history: &WalletHistory) -> stealth_engine::Report {
    let risky: HashSet<Txid> = HashSet::from([txid(0x21)]);
    let exchange: HashSet<Txid> = HashSet::from([txid(0x35)]);
    let graph = TxGraph::from_wallet_history(history.clone());
    graph.detect_all(
        &DetectorThresholds::default(),
        Some(&risky),
        Some(&exchange),
    )
}

// ─── tests ──────────────────────────────────────────────────────────────────

#[test]
fn synthetic_scenario_triggers_detectors() {
    let history = build_history();
    let report = scan(&history);
    let present: HashSet<VulnerabilityType> = report
        .findings
        .iter()
        .map(|f| f.vulnerability_type)
        .collect();
    for expected in [
        VulnerabilityType::AddressReuse,
        VulnerabilityType::Cioh,
        VulnerabilityType::Dust,
        VulnerabilityType::DustSpending,
        VulnerabilityType::ChangeDetection,
        VulnerabilityType::Consolidation,
        VulnerabilityType::ScriptTypeMixing,
        VulnerabilityType::ClusterMerge,
        VulnerabilityType::UtxoAgeSpread,
        VulnerabilityType::ExchangeOrigin,
        VulnerabilityType::TaintedUtxoMerge,
        VulnerabilityType::BehavioralFingerprint,
        VulnerabilityType::PeelChain,
        VulnerabilityType::DeterministicLink,
        VulnerabilityType::UnnecessaryInput,
        VulnerabilityType::ToxicChange,
    ] {
        assert!(present.contains(&expected), "missing finding: {expected}");
    }
    assert!(!report.warnings.is_empty(), "expected at least one warning");
}

#[test]
fn report_serialization_is_deterministic() {
    let history = build_history();
    let serialized: Vec<String> = (0..5)
        .map(|_| serde_json::to_string(&scan(&history)).expect("report serializes to JSON"))
        .collect();
    for (i, s) in serialized.iter().enumerate().skip(1) {
        assert_eq!(
            &serialized[0], s,
            "serialized report {} differs from the first run",
            i
        );
    }
}

#[test]
fn address_reuse_correction_recommends_silent_payments() {
    let history = build_history();
    let report = scan(&history);
    let finding = report
        .findings
        .iter()
        .find(|f| f.vulnerability_type == VulnerabilityType::AddressReuse)
        .expect("expected an AddressReuse finding");
    let correction = finding
        .correction
        .as_deref()
        .expect("AddressReuse finding has no correction");
    assert!(
        correction.contains("Silent Payments"),
        "AddressReuse correction does not mention Silent Payments: {correction}"
    );
    assert!(
        correction.contains("sp1"),
        "AddressReuse correction does not mention an sp1 address: {correction}"
    );
}

#[test]
fn script_type_mixing_correction_notes_silent_payments_prerequisite() {
    let history = build_history();
    let report = scan(&history);
    let finding = report
        .findings
        .iter()
        .find(|f| f.vulnerability_type == VulnerabilityType::ScriptTypeMixing)
        .expect("expected a ScriptTypeMixing finding");
    let correction = finding
        .correction
        .as_deref()
        .expect("ScriptTypeMixing finding has no correction");
    assert!(
        correction.contains("Silent Payments"),
        "ScriptTypeMixing correction does not mention Silent Payments: {correction}"
    );
}

#[test]
fn cioh_and_consolidation_corrections_recommend_payjoin() {
    let history = build_history();
    let report = scan(&history);
    for vtype in [VulnerabilityType::Cioh, VulnerabilityType::Consolidation] {
        let finding = report
            .findings
            .iter()
            .find(|f| f.vulnerability_type == vtype)
            .unwrap_or_else(|| panic!("expected a {vtype} finding"));
        let correction = finding
            .correction
            .as_deref()
            .unwrap_or_else(|| panic!("{vtype} finding has no correction"));
        assert!(
            correction.contains("Payjoin"),
            "{vtype} correction does not mention Payjoin: {correction}"
        );
    }
}

// ─── cluster merge: same chain vs distinct origins ──────────────────────────

fn spend_history(
    ours: &[Address<NetworkUnchecked>],
    receipts: &[Txid],
    spend: DecodedTransaction,
    txs: Vec<DecodedTransaction>,
) -> WalletHistory {
    let mut wallet_txs: Vec<WalletTxEntry> =
        receipts.iter().map(|r| recv(*r, &ours[0], 1, 5)).collect();
    wallet_txs.push(sent(spend.txid));
    let mut transactions: HashMap<Txid, DecodedTransaction> =
        txs.into_iter().map(|t| (t.txid, t)).collect();
    transactions.insert(spend.txid, spend);
    WalletHistory {
        wallet_txs,
        utxos: vec![],
        transactions,
        internal_addresses: HashSet::new(),
        derived_addresses: ours.iter().cloned().collect(),
        ranged_addresses: ours.iter().cloned().collect(),
        left_out: Default::default(),
        used_past_derived_range: false,
    }
}

fn cluster_merge_findings(history: &WalletHistory) -> Vec<Finding> {
    TxGraph::from_wallet_history(history.clone())
        .detect_all(&DetectorThresholds::default(), None, None)
        .findings
        .into_iter()
        .filter(|f| f.vulnerability_type == VulnerabilityType::ClusterMerge)
        .collect()
}

fn cluster_merges(history: &WalletHistory) -> Vec<String> {
    cluster_merge_findings(history)
        .into_iter()
        .map(|f| f.description)
        .collect()
}

/// A tx of ours: `id` spends a coin at our `from` (paid by `prev`) into `outs`.
fn own_tx(
    id: Txid,
    prev: Txid,
    from: &Address<NetworkUnchecked>,
    outs: Vec<TxOutput>,
) -> [DecodedTransaction; 2] {
    let total = outs.iter().map(|o| o.value.to_sat()).sum::<u64>() + 10_000;
    [
        tx(prev, vec![vin(txid(0x5E0), 0)], vec![out(0, from, total)]),
        tx(id, vec![vin(prev, 0)], outs),
    ]
}

#[test]
fn cluster_merge_ignores_the_mainnet_same_chain_spend() {
    // Mainnet shape of dfa822be…: both coins at the scanned address, funded by `source` and by `child`.
    let w = wpkh(201);
    let payer = wpkh(202);
    let source = txid(0x501);
    let child = txid(0x502);
    let spend = txid(0x503);
    let txs = vec![
        tx(
            source,
            vec![vin(txid(0x5F1), 0)],
            vec![out(0, &w, 400_000), out(1, &payer, 600_000)],
        ),
        tx(
            child,
            vec![vin(txid(0x5F2), 0), vin(source, 1)],
            vec![out(0, &w, 500_000)],
        ),
    ];
    let history = spend_history(
        std::slice::from_ref(&w),
        &[source, child],
        tx(
            spend,
            vec![vin(source, 0), vin(child, 0)],
            vec![out(0, &wpkh(203), 890_000)],
        ),
        txs,
    );
    assert_eq!(cluster_merges(&history), Vec::<String>::new());
}

fn two_receipts_paid_by(
    payer_a: &Address<NetworkUnchecked>,
    payer_b: &Address<NetworkUnchecked>,
) -> WalletHistory {
    let (w1, w2) = (wpkh(211), wpkh(212));
    let (pa, pb) = (txid(0x511), txid(0x512));
    let (fa, fb) = (txid(0x513), txid(0x514));
    let spend = txid(0x515);
    let txs = vec![
        tx(
            pa,
            vec![vin(txid(0x5F3), 0)],
            vec![out(0, payer_a, 900_000)],
        ),
        tx(
            pb,
            vec![vin(txid(0x5F4), 0)],
            vec![out(0, payer_b, 900_000)],
        ),
        tx(fa, vec![vin(pa, 0)], vec![out(0, &w1, 400_000)]),
        tx(fb, vec![vin(pb, 0)], vec![out(0, &w2, 400_000)]),
    ];
    spend_history(
        &[w1, w2],
        &[fa, fb],
        tx(
            spend,
            vec![vin(fa, 0), vin(fb, 0)],
            vec![out(0, &wpkh(213), 790_000)],
        ),
        txs,
    )
}

#[test]
fn cluster_merge_flags_coins_paid_by_the_same_address() {
    // Two withdrawals from one exchange hot wallet to two fresh addresses: the spend is what links them.
    let exchange = wpkh(214);
    let history = two_receipts_paid_by(&exchange, &exchange);
    assert_eq!(cluster_merges(&history).len(), 1);
}

#[test]
fn cluster_merge_still_flags_coins_from_distinct_origins() {
    let history = two_receipts_paid_by(&wpkh(214), &wpkh(215));
    assert_eq!(cluster_merges(&history).len(), 1);
}

#[test]
fn cluster_merge_counts_chains_not_inputs() {
    // Two inputs come from one tx of ours, the third is a distinct origin.
    let w: Vec<Address<NetworkUnchecked>> = (224u8..=227).map(wpkh).collect();
    let source = txid(0x521);
    let other = txid(0x523);
    let spend = txid(0x524);
    let mut txs = own_tx(
        source,
        txid(0x520),
        &w[3],
        vec![out(0, &w[0], 400_000), out(1, &w[1], 500_000)],
    )
    .to_vec();
    txs.push(tx(
        other,
        vec![vin(txid(0x5F6), 0)],
        vec![out(0, &w[2], 300_000)],
    ));
    let history = spend_history(
        &w,
        &[source, other],
        tx(
            spend,
            vec![vin(source, 0), vin(source, 1), vin(other, 0)],
            vec![out(0, &wpkh(223), 1_190_000)],
        ),
        txs,
    );
    let merges = cluster_merge_findings(&history);
    assert_eq!(merges.len(), 1);
    assert!(
        merges[0]
            .description
            .ends_with("from 2 different funding chains"),
        "{}",
        merges[0].description
    );
    let details = merges[0].details.as_ref().expect("finding has details");
    assert!(details.get("funding_sources").is_none(), "{details}");
    let chain_inputs: Vec<Vec<String>> = details["chains"]
        .as_array()
        .expect("chains is an array")
        .iter()
        .map(|c| {
            c.as_array()
                .expect("a chain is an array of inputs")
                .iter()
                .map(|i| {
                    format!(
                        "{}:{}",
                        i["funding_txid"].as_str().unwrap_or(""),
                        i["funding_vout"]
                    )
                })
                .collect()
        })
        .collect();
    assert_eq!(
        chain_inputs,
        vec![
            vec![format!("{source}:0"), format!("{source}:1")],
            vec![format!("{other}:0")],
        ]
    );
    assert_eq!(
        details["chains"][1][0]["address"],
        w[2].assume_checked_ref().to_string()
    );
}

fn two_coinbase_coins(
    w1: &Address<NetworkUnchecked>,
    w2: &Address<NetworkUnchecked>,
) -> WalletHistory {
    let (ca, cb) = (txid(0x531), txid(0x532));
    let spend = txid(0x533);
    let coinbase = TxInputRef {
        previous_txid: Txid::all_zeros(),
        previous_vout: u32::MAX,
        sequence: 0xffff_ffff,
        coinbase: true,
    };
    let txs = vec![
        tx(ca, vec![coinbase.clone()], vec![out(0, w1, 400_000)]),
        tx(cb, vec![coinbase], vec![out(0, w2, 400_000)]),
    ];
    spend_history(
        &[w1.clone(), w2.clone()],
        &[ca, cb],
        tx(
            spend,
            vec![vin(ca, 0), vin(cb, 0)],
            vec![out(0, &wpkh(233), 790_000)],
        ),
        txs,
    )
}

#[test]
fn cluster_merge_flags_two_coinbase_payouts_at_two_addresses() {
    // Coinbase payouts from different blocks are unlinked until a spend joins them.
    let history = two_coinbase_coins(&wpkh(231), &wpkh(232));
    assert_eq!(cluster_merges(&history).len(), 1);
}

#[test]
fn cluster_merge_ignores_two_coinbase_payouts_at_one_address() {
    let w = wpkh(231);
    let history = two_coinbase_coins(&w, &w);
    assert_eq!(cluster_merges(&history), Vec::<String>::new());
}

#[test]
fn cluster_merge_ignores_coins_at_one_own_address() {
    // Coins at one address are already linked by it, whatever paid them.
    let w = wpkh(241);
    let funding: Vec<Txid> = (0x541..=0x543).map(txid).collect();
    let spend = txid(0x544);
    let txs = funding
        .iter()
        .zip(0x5F7u64..)
        .zip(242u8..)
        .flat_map(|((f, parent), payer)| {
            let p = tx(
                txid(parent),
                vec![vin(txid(parent + 0x10), 0)],
                vec![out(0, &wpkh(payer), 900_000)],
            );
            vec![
                p,
                tx(*f, vec![vin(txid(parent), 0)], vec![out(0, &w, 400_000)]),
            ]
        })
        .collect();
    let history = spend_history(
        std::slice::from_ref(&w),
        &funding,
        tx(
            spend,
            funding.iter().map(|f| vin(*f, 0)).collect(),
            vec![out(0, &wpkh(249), 1_190_000)],
        ),
        txs,
    );
    assert_eq!(cluster_merges(&history), Vec::<String>::new());
}

#[test]
fn cluster_merge_flags_two_outputs_of_a_foreign_batch() {
    // An exchange batch pays two fresh addresses of ours; spending both joins them.
    let (w1, w2) = (wpkh(101), wpkh(102));
    let funding = txid(0x551);
    let spend = txid(0x552);
    let txs = vec![tx(
        funding,
        vec![vin(txid(0x5FA), 0)],
        vec![out(0, &w1, 400_000), out(1, &w2, 400_000)],
    )];
    let history = spend_history(
        &[w1, w2],
        &[funding],
        tx(
            spend,
            vec![vin(funding, 0), vin(funding, 1)],
            vec![out(0, &wpkh(103), 790_000)],
        ),
        txs,
    );
    assert_eq!(cluster_merges(&history).len(), 1);
}

#[test]
fn cluster_merge_ignores_two_outputs_of_our_own_tx() {
    let (w1, w2, z) = (wpkh(101), wpkh(102), wpkh(104));
    let funding = txid(0x551);
    let spend = txid(0x552);
    let txs = own_tx(
        funding,
        txid(0x550),
        &z,
        vec![out(0, &w1, 400_000), out(1, &w2, 400_000)],
    )
    .to_vec();
    let history = spend_history(
        &[w1, w2, z],
        &[funding],
        tx(
            spend,
            vec![vin(funding, 0), vin(funding, 1)],
            vec![out(0, &wpkh(103), 790_000)],
        ),
        txs,
    );
    assert_eq!(cluster_merges(&history), Vec::<String>::new());
}

#[test]
fn cluster_merge_flags_a_coinbase_coin_spent_with_an_ordinary_one() {
    let (w1, w2) = (wpkh(105), wpkh(106));
    let (cb, paid) = (txid(0x553), txid(0x554));
    let spend = txid(0x555);
    let coinbase = TxInputRef {
        previous_txid: Txid::all_zeros(),
        previous_vout: u32::MAX,
        sequence: 0xffff_ffff,
        coinbase: true,
    };
    let txs = vec![
        tx(cb, vec![coinbase], vec![out(0, &w1, 400_000)]),
        tx(paid, vec![vin(txid(0x5F9), 0)], vec![out(0, &w2, 400_000)]),
    ];
    let history = spend_history(
        &[w1, w2],
        &[cb, paid],
        tx(
            spend,
            vec![vin(cb, 0), vin(paid, 0)],
            vec![out(0, &wpkh(107), 790_000)],
        ),
        txs,
    );
    assert_eq!(cluster_merges(&history).len(), 1);
}

#[test]
fn cluster_merge_flags_a_counterparty_paid_from_the_same_batch() {
    // An exchange batch pays us and Alice; Alice later pays us from her output of that batch.
    let (x, y) = (wpkh(111), wpkh(112));
    let (exchange, alice) = (wpkh(113), wpkh(114));
    let (hot, batch, alice_pays) = (txid(0x561), txid(0x562), txid(0x563));
    let spend = txid(0x564);
    let txs = vec![
        tx(
            hot,
            vec![vin(txid(0x5FB), 0)],
            vec![out(0, &exchange, 2_000_000)],
        ),
        tx(
            batch,
            vec![vin(hot, 0)],
            vec![out(0, &x, 400_000), out(1, &alice, 1_500_000)],
        ),
        tx(alice_pays, vec![vin(batch, 1)], vec![out(0, &y, 400_000)]),
    ];
    let history = spend_history(
        &[x, y],
        &[batch, alice_pays],
        tx(
            spend,
            vec![vin(batch, 0), vin(alice_pays, 0)],
            vec![out(0, &wpkh(115), 790_000)],
        ),
        txs,
    );
    assert_eq!(cluster_merges(&history).len(), 1);
}

#[test]
fn cluster_merge_groups_inputs_linked_only_through_a_third() {
    // `a` and `c` share an own address, `c` and `b` share a funding tx; `a` and `b` share nothing.
    let (x, y, z) = (wpkh(121), wpkh(122), wpkh(123));
    let (fa, fbc) = (txid(0x574), txid(0x575));
    let spend = txid(0x577);
    let mut txs = own_tx(
        fbc,
        txid(0x576),
        &z,
        vec![out(0, &y, 400_000), out(1, &x, 400_000)],
    )
    .to_vec();
    txs.push(tx(fa, vec![vin(txid(0x5FC), 0)], vec![out(0, &x, 400_000)]));
    let history = spend_history(
        &[x, y, z],
        &[fa, fbc],
        tx(
            spend,
            vec![vin(fa, 0), vin(fbc, 0), vin(fbc, 1)],
            vec![out(0, &wpkh(125), 1_190_000)],
        ),
        txs,
    );
    assert_eq!(cluster_merges(&history), Vec::<String>::new());
}

/// Two of our addresses paid by one `funding` tx whose inputs are our coin at `z` plus `extra`.
fn shared_funding_with(extra: Vec<DecodedTransaction>, extra_in: TxInputRef) -> WalletHistory {
    let (w1, w2, z) = (wpkh(131), wpkh(132), wpkh(133));
    let (prev, funding, spend) = (txid(0x581), txid(0x582), txid(0x583));
    let mut txs = extra;
    txs.push(tx(
        prev,
        vec![vin(txid(0x5E1), 0)],
        vec![out(0, &z, 500_000)],
    ));
    txs.push(tx(
        funding,
        vec![vin(prev, 0), extra_in],
        vec![out(0, &w1, 400_000), out(1, &w2, 400_000)],
    ));
    spend_history(
        &[w1, w2, z],
        &[funding],
        tx(
            spend,
            vec![vin(funding, 0), vin(funding, 1)],
            vec![out(0, &wpkh(134), 790_000)],
        ),
        txs,
    )
}

#[test]
fn cluster_merge_flags_two_outputs_of_a_coinjoin_we_joined() {
    // The classic post-mix merge: our coin and a stranger's go in, two of our addresses come out.
    let stranger = txid(0x584);
    let history = shared_funding_with(
        vec![tx(
            stranger,
            vec![vin(txid(0x5E2), 0)],
            vec![out(0, &wpkh(135), 500_000)],
        )],
        vin(stranger, 0),
    );
    assert_eq!(cluster_merges(&history).len(), 1);
}

#[test]
fn cluster_merge_flags_a_shared_funding_tx_with_an_unresolved_input() {
    // An input whose owner we cannot see is not counted as ours.
    let history = shared_funding_with(vec![], vin(txid(0x5E3), 0));
    assert_eq!(cluster_merges(&history).len(), 1);
}

// ─── one output spent by two of the wallet's transactions ───────────────────

/// A dust coin of ours, output 0 of a stranger's payment deep in the chain, spent by each of
/// `spends`, a txid and its confirmations, into a stranger's address.
fn dust_spent_by(spends: &[(Txid, u32)]) -> (Txid, WalletHistory) {
    let ours = wpkh(220);
    let funding = txid(0x700);
    let paid = DecodedTransaction {
        confirmations: 20,
        ..tx(funding, vec![vin(txid(0x7FF), 0)], vec![out(0, &ours, 500)])
    };
    let spent = spends
        .iter()
        .map(|&(id, confirmations)| DecodedTransaction {
            confirmations,
            ..tx(id, vec![vin(funding, 0)], vec![out(0, &wpkh(221), 300)])
        });
    let history = WalletHistory {
        wallet_txs: std::iter::once(recv(funding, &ours, 500, 20))
            .chain(spends.iter().map(|&(id, _)| sent(id)))
            .collect(),
        utxos: vec![],
        transactions: std::iter::once(paid)
            .chain(spent)
            .map(|t| (t.txid, t))
            .collect(),
        internal_addresses: HashSet::new(),
        derived_addresses: HashSet::from([ours.clone()]),
        ranged_addresses: HashSet::from([ours]),
        left_out: Default::default(),
        used_past_derived_range: false,
    };
    (funding, history)
}

#[test]
fn an_output_spent_twice_is_read_as_spent_by_the_deeper_spend_in_every_scan() {
    let (low, high) = (txid(0x701), txid(0x702));
    assert!(low < high);
    // The deeper spend is the chain's; at one depth neither is, and the lower txid is read.
    for (spends, kept, status) in [
        ([(low, 0), (high, 10)], high, "spent"),
        ([(low, 10), (high, 0)], low, "spent"),
        ([(low, 5), (high, 10)], high, "spent"),
        ([(low, 10), (high, 5)], low, "spent"),
        ([(high, 0), (low, 0)], low, "unknown"),
        ([(high, 10), (low, 10)], low, "spent"),
    ] {
        // Each graph walks its history's map in an order of its own.
        for _ in 0..32 {
            let (funding, history) = dust_spent_by(&spends);
            let graph = TxGraph::from_wallet_history(history);
            assert_eq!(
                graph.spending_index.get(&(funding, 0)),
                Some(&kept),
                "{spends:?}"
            );
            let report = graph.detect_all(&DetectorThresholds::default(), None, None);
            let dust: Vec<_> = report
                .findings
                .iter()
                .filter(|f| f.vulnerability_type == VulnerabilityType::Dust)
                .filter_map(|f| f.details.as_ref()?.get("status")?.as_str())
                .collect();
            assert_eq!(dust, vec![status], "{spends:?}");
        }
    }
}

#[test]
fn the_spending_index_holds_only_spends_the_wallet_made() {
    // A coin of ours spent by a tx the history holds but the wallet does not list, and a
    // coinbase of ours, whose input spends no output: neither is indexed.
    let ours = wpkh(223);
    let (funding, stranger, reward) = (txid(0x720), txid(0x721), txid(0x722));
    let coinbase = TxInputRef {
        previous_txid: Txid::all_zeros(),
        previous_vout: u32::MAX,
        coinbase: true,
        ..vin(Txid::all_zeros(), 0)
    };
    let history = WalletHistory {
        wallet_txs: vec![
            recv(funding, &ours, 50_000, 10),
            recv(reward, &ours, 60_000, 10),
        ],
        utxos: vec![],
        transactions: [
            tx(
                funding,
                vec![vin(txid(0x7FE), 0)],
                vec![out(0, &ours, 50_000)],
            ),
            tx(
                stranger,
                vec![vin(funding, 0)],
                vec![out(0, &wpkh(224), 40_000)],
            ),
            tx(reward, vec![coinbase], vec![out(0, &ours, 60_000)]),
        ]
        .into_iter()
        .map(|t| (t.txid, t))
        .collect(),
        internal_addresses: HashSet::new(),
        derived_addresses: HashSet::from([ours.clone()]),
        ranged_addresses: HashSet::from([ours]),
        left_out: Default::default(),
        used_past_derived_range: false,
    };
    // Only the funding tx's own spend of its parent.
    let graph = TxGraph::from_wallet_history(history);
    assert_eq!(
        graph.spending_index,
        HashMap::from([((txid(0x7FE), 0), funding)])
    );
}

#[test]
fn age_spread_names_the_same_coins_whatever_order_the_node_lists_them() {
    // Two coins of one block at each end of the range, the newest of one transaction, one
    // of them pasted twice with another amount.
    let ours = wpkh(222);
    let (old_a, old_b, new) = (txid(0x711), txid(0x712), txid(0x713));
    let coins = vec![
        utxo(old_a, 0, &ours, 20_000, 120),
        utxo(old_b, 0, &ours, 10_000, 120),
        utxo(new, 0, &ours, 50_000, 5),
        utxo(new, 1, &ours, 40_000, 5),
        utxo(new, 1, &ours, 35_000, 5),
    ];
    let reversed: Vec<Utxo> = coins.iter().rev().cloned().collect();
    for utxos in [coins, reversed] {
        let history = WalletHistory {
            wallet_txs: vec![],
            utxos,
            transactions: HashMap::new(),
            internal_addresses: HashSet::new(),
            derived_addresses: HashSet::from([ours.clone()]),
            ranged_addresses: HashSet::from([ours.clone()]),
            left_out: Default::default(),
            used_past_derived_range: false,
        };
        let report = TxGraph::from_wallet_history(history).detect_all(
            &DetectorThresholds::default(),
            None,
            None,
        );
        let spread = report
            .findings
            .iter()
            .find(|f| f.vulnerability_type == VulnerabilityType::UtxoAgeSpread)
            .and_then(|f| f.details.clone())
            .expect("age spread");
        // Ties go by outpoint, then amount: the oldest end names the lowest, the newest the
        // highest.
        assert_eq!(spread["oldest"]["txid"], old_a.to_string());
        assert_eq!(spread["oldest"]["amount_sats"], 20_000);
        assert_eq!(spread["newest"]["txid"], new.to_string());
        assert_eq!(spread["newest"]["amount_sats"], 40_000);
    }
}
