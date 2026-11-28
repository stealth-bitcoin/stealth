//! Builds a wallet story piece by piece into an in-memory `WalletHistory`,
//! with deterministic ids, recording what each piece planted and how every
//! send looks to the wallet-wide detectors.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use bitcoin::address::NetworkUnchecked;
use bitcoin::hashes::Hash;
use bitcoin::{
    Address, Amount, Network, OutPoint, PubkeyHash, ScriptBuf, Txid, WPubkeyHash, WitnessProgram,
    WitnessVersion,
};
use stealth_engine::config::DetectorThresholds;
use stealth_engine::gateway::{
    DecodedTransaction, DescriptorType, LeftOut, TxInputRef, TxOutput, Utxo, WalletHistory,
    WalletTxCategory, WalletTxEntry,
};
use stealth_engine::{Report, TxGraph};

use crate::oracle::{Check, Expectation, Where};
use crate::pieces::Piece;

pub type Addr = Address<NetworkUnchecked>;

/// Confirmations of every coin and transaction unless a piece ages them.
pub const CONFIRMATIONS: u32 = 5;
/// Height of the chain tip the story is scanned at.
const TIP: u32 = 1_000;
/// Fee of a send, so a piece's amounts add up in one place.
pub const FEE: u64 = 10_000;
/// Fee rates (sat/vB) cycled through the sends, so the fee rate alone never aligns them.
const FEE_RATES: [u64; 6] = [1, 20, 80, 3, 50, 7];
pub const RBF: u32 = 0xffff_fffd;
const FINAL: u32 = 0xffff_ffff;

/// An own coin a piece may spend.
#[derive(Debug, Clone)]
pub struct Coin {
    pub outpoint: OutPoint,
    pub address: Addr,
    pub sats: u64,
    pub confirmations: u32,
}

/// The wallet-level habits of one send: what the fingerprint detector reads.
#[derive(Debug, Clone, Copy)]
pub struct Style {
    pub sequence: u32,
    pub locktime: u32,
    /// Fee rate in sat/vB; the vsize is set to realise it.
    pub rate: u64,
}

/// How a planted send looks to the wallet-wide detectors.
#[derive(Debug, Clone)]
pub struct SendRecord {
    pub txid: Txid,
    pub outputs: usize,
    pub locktime: u32,
    pub sequences: Vec<u32>,
    /// Script type of each own input.
    pub own_script_types: Vec<String>,
    /// Values paid to addresses that are not the wallet's.
    pub payments: Vec<u64>,
    pub fee: u64,
    pub vsize: u32,
    /// Distinct own addresses among the inputs.
    pub own_addresses: usize,
}

/// A built story: the history the engine scans and what was planted in it.
#[derive(Debug, Clone)]
pub struct Story {
    pub pieces: Vec<Piece>,
    pub history: WalletHistory,
    pub expectations: Vec<Expectation>,
    pub sends: Vec<SendRecord>,
    pub risky: HashSet<Txid>,
    /// Transactions a piece left out as conflicted; the report must name them.
    pub conflicted: Vec<Txid>,
    piece_txids: Vec<Vec<Txid>>,
    piece_addresses: Vec<Vec<String>>,
}

impl Story {
    pub fn scan(&self) -> Report {
        TxGraph::from_wallet_history(self.history.clone()).detect_all(
            &DetectorThresholds::default(),
            Some(&self.risky),
            None,
        )
    }

    /// Whether piece `index` made the transaction or address `at` concerns.
    pub fn owns(&self, index: usize, at: &Where) -> bool {
        match at {
            Where::Tx(txid) | Where::Output(txid, _) => self.piece_txids[index].contains(txid),
            Where::Address(address) => self.piece_addresses[index].contains(address),
            Where::Wallet => true,
        }
    }

    /// Every transaction id the pieces made, in the order they were made: a transaction
    /// comes after the ones it spends. Conflicted ids are among them.
    pub fn txids_in_order(&self) -> Vec<Txid> {
        self.piece_txids.iter().flatten().copied().collect()
    }

    /// The same story with its ids rewritten through `txids` and `addresses`, as another
    /// tier realises them. The sends keep their planned fee and vsize: the fee rate is a
    /// plan this tier states and the regtest tier leaves out of its judgement (see
    /// `regtest::judged`). The history keeps the in-memory ids: the oracle never reads it.
    pub fn translate(
        &self,
        txids: &HashMap<Txid, Txid>,
        addresses: &HashMap<String, String>,
    ) -> Story {
        let txid = |t: &Txid| {
            *txids
                .get(t)
                .unwrap_or_else(|| panic!("{t} was not realised"))
        };
        let address = |a: &String| {
            addresses
                .get(a)
                .cloned()
                .unwrap_or_else(|| panic!("{a} was not realised"))
        };
        let place = |at: &Where| match at {
            Where::Tx(t) => Where::Tx(txid(t)),
            Where::Output(t, vout) => Where::Output(txid(t), *vout),
            Where::Address(a) => Where::Address(address(a)),
            Where::Wallet => Where::Wallet,
        };
        let check = |c: &Check| match c {
            Check::PeelHops(hops) => Check::PeelHops(hops.iter().map(txid).collect()),
            other => other.clone(),
        };
        Story {
            pieces: self.pieces.clone(),
            history: self.history.clone(),
            expectations: self
                .expectations
                .iter()
                .map(|e| Expectation {
                    vtype: e.vtype,
                    kind: e.kind,
                    at: place(&e.at),
                    checks: e.checks.iter().map(check).collect(),
                    piece: e.piece.clone(),
                })
                .collect(),
            sends: self
                .sends
                .iter()
                .map(|s| SendRecord {
                    txid: txid(&s.txid),
                    ..s.clone()
                })
                .collect(),
            risky: self.risky.iter().map(txid).collect(),
            conflicted: self.conflicted.iter().map(txid).collect(),
            piece_txids: self
                .piece_txids
                .iter()
                .map(|ids| ids.iter().map(txid).collect())
                .collect(),
            piece_addresses: self
                .piece_addresses
                .iter()
                .map(|list| list.iter().map(address).collect())
                .collect(),
        }
    }
}

pub fn build(pieces: &[Piece]) -> Story {
    let mut builder = Builder::new();
    for (index, piece) in pieces.iter().enumerate() {
        builder.begin(index);
        piece.plant(&mut builder);
    }
    builder.finish(pieces)
}

pub fn describe(pieces: &[Piece]) -> String {
    pieces
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

pub struct Builder {
    piece: u8,
    local: u8,
    wallet_txs: Vec<WalletTxEntry>,
    transactions: HashMap<Txid, DecodedTransaction>,
    derived: HashSet<Addr>,
    change: HashSet<Addr>,
    left_out: LeftOut,
    unspent: BTreeMap<OutPoint, Coin>,
    expectations: Vec<Expectation>,
    sends: Vec<SendRecord>,
    risky: HashSet<Txid>,
    conflicted: Vec<Txid>,
    piece_txids: Vec<Vec<Txid>>,
    piece_addresses: Vec<Vec<String>>,
}

impl Builder {
    pub fn new() -> Self {
        Builder {
            piece: 0,
            local: 0,
            wallet_txs: Vec::new(),
            transactions: HashMap::new(),
            derived: HashSet::new(),
            change: HashSet::new(),
            left_out: LeftOut::default(),
            unspent: BTreeMap::new(),
            expectations: Vec::new(),
            sends: Vec::new(),
            risky: HashSet::new(),
            conflicted: Vec::new(),
            piece_txids: Vec::new(),
            piece_addresses: Vec::new(),
        }
    }

    /// Starts piece `index`: its ids are derived from it, so a story replays byte for byte.
    pub fn begin(&mut self, index: usize) {
        self.piece = u8::try_from(index).expect("at most 255 pieces");
        self.local = 0;
        self.piece_txids.push(Vec::new());
        self.piece_addresses.push(Vec::new());
    }

    pub fn finish(self, pieces: &[Piece]) -> Story {
        let utxos = self
            .unspent
            .values()
            .map(|coin| Utxo {
                txid: coin.outpoint.txid,
                vout: coin.outpoint.vout,
                address: Some(coin.address.clone()),
                amount: Amount::from_sat(coin.sats),
                confirmations: coin.confirmations,
                script_type: DescriptorType::infer_from_address(&coin.address),
            })
            .collect();
        let history = WalletHistory {
            wallet_txs: self.wallet_txs,
            utxos,
            transactions: self.transactions,
            internal_addresses: self.change,
            ranged_addresses: self.derived.clone(),
            derived_addresses: self.derived,
            left_out: self.left_out,
            // A story holds every transaction of its wallet.
            used_past_derived_range: false,
        };
        Story {
            pieces: pieces.to_vec(),
            history,
            expectations: self.expectations,
            sends: self.sends,
            risky: self.risky,
            conflicted: self.conflicted,
            piece_txids: self.piece_txids,
            piece_addresses: self.piece_addresses,
        }
    }

    fn next_local(&mut self) -> u8 {
        let local = self.local;
        self.local += 1;
        local
    }

    /// Ids differ in their last bytes, which the displayed hex shows first, so a
    /// detector keyed on a txid prefix tells every story tx apart.
    fn txid(&mut self) -> Txid {
        let mut bytes = [0u8; 32];
        bytes[31] = self.piece;
        bytes[30] = self.next_local();
        bytes[29] = 0xAA;
        let txid = Txid::from_byte_array(bytes);
        self.current_txids().push(txid);
        txid
    }

    /// A transaction id no transaction carries: an input from it stays unresolved.
    fn phantom(&mut self) -> Txid {
        let mut bytes = [0u8; 32];
        bytes[31] = 0xFF;
        bytes[30] = self.piece;
        bytes[29] = self.next_local();
        Txid::from_byte_array(bytes)
    }

    /// An outpoint of a transaction the scan cannot read: the payer's side of a receive.
    pub fn phantom_outpoint(&mut self) -> OutPoint {
        OutPoint::new(self.phantom(), 0)
    }

    fn current_txids(&mut self) -> &mut Vec<Txid> {
        self.piece_txids
            .last_mut()
            .expect("begin() was called before planting")
    }

    fn hash(&mut self, tag: u8) -> [u8; 20] {
        let mut bytes = [0u8; 20];
        bytes[0] = self.piece;
        bytes[1] = self.next_local();
        bytes[2] = tag;
        bytes
    }

    fn register(&mut self, address: Addr, change: bool) -> Addr {
        self.derived.insert(address.clone());
        if change {
            self.change.insert(address.clone());
        }
        self.piece_addresses
            .last_mut()
            .expect("begin() was called before planting")
            .push(address.assume_checked_ref().to_string());
        address
    }

    /// A fresh receive address of the wallet (native segwit).
    pub fn own(&mut self) -> Addr {
        let address = p2wpkh(self.hash(0x01));
        self.register(address, false)
    }

    /// A fresh change address of the wallet.
    pub fn own_change(&mut self) -> Addr {
        let address = p2wpkh(self.hash(0x03));
        self.register(address, true)
    }

    /// A fresh taproot receive address of the wallet.
    pub fn own_taproot(&mut self) -> Addr {
        let hash = self.hash(0x04);
        let mut program = [0u8; 32];
        program[..20].copy_from_slice(&hash);
        let witness = WitnessProgram::new(WitnessVersion::V1, &program).expect("32-byte program");
        let address = parse(ScriptBuf::new_witness_program(&witness));
        self.register(address, false)
    }

    /// Someone else's native segwit address.
    pub fn external(&mut self) -> Addr {
        p2wpkh(self.hash(0x02))
    }

    /// Someone else's legacy address.
    pub fn external_legacy(&mut self) -> Addr {
        parse(ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array(
            self.hash(0x05),
        )))
    }

    fn insert_tx(
        &mut self,
        txid: Txid,
        vin: Vec<TxInputRef>,
        vout: Vec<TxOutput>,
        confirmations: u32,
    ) {
        self.insert_styled(txid, vin, vout, confirmations, 0, 150);
    }

    fn insert_styled(
        &mut self,
        txid: Txid,
        vin: Vec<TxInputRef>,
        vout: Vec<TxOutput>,
        confirmations: u32,
        locktime: u32,
        vsize: u32,
    ) {
        self.transactions.insert(
            txid,
            DecodedTransaction {
                txid,
                vin,
                vout,
                version: 2,
                locktime,
                vsize,
                confirmations,
            },
        );
    }

    /// A wallet entry as Core lists it: the output's value and the block of the tx
    /// (its confirmations counted back from the tip).
    fn entry(
        &mut self,
        txid: Txid,
        address: Option<&Addr>,
        category: WalletTxCategory,
        sats: u64,
        confs: u32,
    ) {
        self.wallet_txs.push(WalletTxEntry {
            txid,
            address: address.cloned(),
            category,
            amount: Amount::from_sat(sats),
            confirmations: confs,
            blockheight: TIP + 1 - confs,
        });
    }

    /// Adds `outputs` of `txid` to the history: own ones become coins and, when paid
    /// to a receive address, a receive entry, as Core lists them.
    fn place_outputs(
        &mut self,
        txid: Txid,
        outputs: &[(Addr, u64)],
        confirmations: u32,
    ) -> Vec<Coin> {
        let mut own = Vec::new();
        for (vout, (address, sats)) in outputs.iter().enumerate() {
            if !self.derived.contains(address) {
                continue;
            }
            let coin = Coin {
                outpoint: OutPoint::new(txid, vout as u32),
                address: address.clone(),
                sats: *sats,
                confirmations,
            };
            self.unspent.insert(coin.outpoint, coin.clone());
            if !self.change.contains(address) {
                self.entry(
                    txid,
                    Some(address),
                    WalletTxCategory::Receive,
                    *sats,
                    confirmations,
                );
            }
            own.push(coin);
        }
        own
    }

    /// A transaction someone else made, paying `outputs`; its inputs are `inputs`.
    /// Own outputs become coins of the wallet.
    pub fn external_tx(
        &mut self,
        inputs: Vec<OutPoint>,
        outputs: &[(Addr, u64)],
    ) -> (Txid, Vec<Coin>) {
        self.external_tx_aged(inputs, outputs, CONFIRMATIONS)
    }

    pub fn external_tx_aged(
        &mut self,
        inputs: Vec<OutPoint>,
        outputs: &[(Addr, u64)],
        confirmations: u32,
    ) -> (Txid, Vec<Coin>) {
        let txid = self.txid();
        let vin = inputs
            .iter()
            .map(|outpoint| TxInputRef {
                previous_txid: outpoint.txid,
                previous_vout: outpoint.vout,
                sequence: FINAL,
                coinbase: false,
            })
            .collect();
        self.insert_tx(txid, vin, vouts(outputs), confirmations);
        let coins = self.place_outputs(txid, outputs, confirmations);
        (txid, coins)
    }

    /// Receives `sats` at `address` from a payer the scan knows nothing about.
    pub fn receive(&mut self, address: &Addr, sats: u64) -> Coin {
        self.receive_aged(address, sats, CONFIRMATIONS)
    }

    pub fn receive_aged(&mut self, address: &Addr, sats: u64, confirmations: u32) -> Coin {
        let from = OutPoint::new(self.phantom(), 0);
        let (_, mut coins) =
            self.external_tx_aged(vec![from], &[(address.clone(), sats)], confirmations);
        coins.remove(0)
    }

    /// A coin of someone else at `address`, paid by a transaction the scan can read.
    pub fn payer_coin(&mut self, address: &Addr, sats: u64) -> OutPoint {
        let from = OutPoint::new(self.phantom(), 0);
        let (txid, _) = self.external_tx(vec![from], &[(address.clone(), sats)]);
        OutPoint::new(txid, 0)
    }

    /// The style of the next send: habits alternate so that only a piece that repeats
    /// them on purpose aligns the wallet's sends.
    fn next_style(&self) -> Style {
        let n = self.sends.len();
        Style {
            sequence: if n.is_multiple_of(2) { RBF } else { FINAL },
            locktime: if n.is_multiple_of(2) {
                0
            } else {
                800_000 + n as u32
            },
            rate: FEE_RATES[n % FEE_RATES.len()],
        }
    }

    /// The wallet spends `inputs` into `outputs`; returns the txid and its own output coins.
    pub fn spend(&mut self, inputs: &[Coin], outputs: &[(Addr, u64)]) -> (Txid, Vec<Coin>) {
        let style = self.next_style();
        self.spend_styled(inputs, outputs, style)
    }

    pub fn spend_styled(
        &mut self,
        inputs: &[Coin],
        outputs: &[(Addr, u64)],
        style: Style,
    ) -> (Txid, Vec<Coin>) {
        let txid = self.txid();
        let paid_in: u64 = inputs.iter().map(|c| c.sats).sum();
        let paid_out: u64 = outputs.iter().map(|(_, sats)| sats).sum();
        assert!(
            paid_in > paid_out,
            "a send pays a fee: {paid_in} in, {paid_out} out"
        );
        let fee = paid_in - paid_out;
        let vsize = u32::try_from((fee / style.rate).max(1)).expect("vsize fits");
        let vin = inputs
            .iter()
            .map(|coin| {
                assert!(
                    self.unspent.remove(&coin.outpoint).is_some(),
                    "{} is not an unspent coin of the wallet",
                    coin.outpoint
                );
                TxInputRef {
                    previous_txid: coin.outpoint.txid,
                    previous_vout: coin.outpoint.vout,
                    sequence: style.sequence,
                    coinbase: false,
                }
            })
            .collect();
        self.insert_styled(
            txid,
            vin,
            vouts(outputs),
            CONFIRMATIONS,
            style.locktime,
            vsize,
        );
        // Core lists one send entry per output that is not change, with its address.
        let paid: Vec<(Addr, u64)> = outputs
            .iter()
            .filter(|(a, _)| !self.change.contains(a))
            .cloned()
            .collect();
        for (address, sats) in &paid {
            self.entry(
                txid,
                Some(address),
                WalletTxCategory::Send,
                *sats,
                CONFIRMATIONS,
            );
        }
        let coins = self.place_outputs(txid, outputs, CONFIRMATIONS);
        let own_addresses: BTreeSet<String> = inputs
            .iter()
            .map(|c| c.address.assume_checked_ref().to_string())
            .collect();
        self.sends.push(SendRecord {
            txid,
            outputs: outputs.len(),
            locktime: style.locktime,
            sequences: vec![style.sequence; inputs.len()],
            own_script_types: inputs
                .iter()
                .map(|c| format!("{:?}", DescriptorType::infer_from_address(&c.address)))
                .collect(),
            payments: outputs
                .iter()
                .filter(|(address, _)| !self.derived.contains(address))
                .map(|(_, sats)| *sats)
                .collect(),
            fee,
            vsize,
            own_addresses: own_addresses.len(),
        });
        (txid, coins)
    }

    /// Receives a fresh coin and pays it all out to one stranger per amount, no change.
    pub fn payout(&mut self, payments: &[u64]) -> Txid {
        let a = self.own();
        let coin = self.receive(&a, payments.iter().sum::<u64>() + FEE);
        let outputs: Vec<(Addr, u64)> = payments.iter().map(|&p| (self.external(), p)).collect();
        self.spend(&[coin], &outputs).0
    }

    /// Marks `txid` as a known risky source.
    pub fn mark_risky(&mut self, txid: Txid) {
        self.risky.insert(txid);
    }

    /// A spend of `coin` that Core reports as conflicted: the gateway leaves it out of
    /// the history and names it, and the coin stays unspent.
    pub fn conflicted_spend(&mut self, coin: &Coin) -> Txid {
        assert!(self.unspent.contains_key(&coin.outpoint));
        let txid = self.txid();
        self.left_out.conflicted.insert(txid);
        self.conflicted.push(txid);
        txid
    }

    pub fn expect(&mut self, expectation: Expectation) {
        self.expectations.push(expectation);
    }
}

fn vouts(outputs: &[(Addr, u64)]) -> Vec<TxOutput> {
    outputs
        .iter()
        .enumerate()
        .map(|(n, (address, sats))| TxOutput {
            n: n as u32,
            address: Some(address.clone()),
            value: Amount::from_sat(*sats),
            script_type: DescriptorType::infer_from_address(address),
        })
        .collect()
}

fn p2wpkh(hash: [u8; 20]) -> Addr {
    parse(ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array(hash)))
}

fn parse(script: ScriptBuf) -> Addr {
    Address::from_script(&script, Network::Regtest)
        .expect("script encodes to an address")
        .to_string()
        .parse()
        .expect("address round-trips")
}
