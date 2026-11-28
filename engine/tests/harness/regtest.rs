//! The regtest tier: a story built in memory is realised as real transactions on a
//! throwaway regtest node and judged by the same oracle on the translated ids.
//!
//! Two Core wallets sign: the harness wallet, whose descriptors the engine scans
//! through the real gateway, and "others", who hold every address that is not the
//! wallet's. A payer the in-memory story knows nothing about (a phantom input) becomes
//! a coin the miner funds for others; a coin's age is honoured by mining between
//! levels of confirmations, oldest first. The fee rate a story plans for each send is
//! the one habit this tier cannot realise, so it is left out of the judgement (see
//! [`judged`]). A piece this tier cannot build says so in [`Piece::regtest_skip`], and a
//! story that carries one is refused.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Instant;

use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::transaction::Version;
use bitcoin::{
    Address, Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
};
use corepc_node::{AddressType, Node};
use serde_json::{json, Value};
use stealth_bitcoincore::BitcoinCoreRpc;
use stealth_engine::engine::{AnalysisEngine, EngineSettings, ScanTarget};
use stealth_engine::gateway::DecodedTransaction;
use stealth_engine::Report;

use crate::implications::MAP;
use crate::oracle::judge;
use crate::pieces::Piece;
use crate::story::{build, Addr, Story};

type Client = corepc_node::Client;
type Outcome<T> = Result<T, String>;

/// Fee of a transaction the tier funds itself: a phantom payer's or the miner's.
const FUND_FEE: u64 = 10_000;
/// A phantom payer's coin is at least this, so a tx whose real inputs already cover its
/// outputs still pays a fee.
const MIN_PHANTOM: u64 = 50_000;
/// Mature coinbases the miner starts with.
const MINER_BLOCKS: usize = 300;

/// A story as the node holds it: the in-memory story with its ids translated, and what
/// the engine reported for it.
#[derive(Debug)]
pub struct Realized {
    pub story: Story,
    pub report: Report,
    pub elapsed_ms: u128,
}

/// A running regtest node with a miner; stories are realised on it one after another,
/// each in wallets of its own.
pub struct Stage {
    node: Node,
    miner_address: Address,
    stories: usize,
}

impl Stage {
    pub fn start() -> Stage {
        let exe = corepc_node::exe_path().expect("bitcoind not found");
        let mut conf = corepc_node::Conf::default();
        conf.args.push("-txindex");
        let node = Node::with_conf(exe, &conf).expect("failed to start bitcoind");
        let miner_address = node.client.new_address().expect("miner address");
        node.client
            .generate_to_address(MINER_BLOCKS, &miner_address)
            .expect("mining the miner's coins");
        Stage {
            node,
            miner_address,
            stories: 0,
        }
    }

    /// Everything wrong with the report of `pieces` realised on the node, as the oracle
    /// sees it; empty when the detectors are right. The fee-rate habit is not judged.
    pub fn problems(&mut self, pieces: &[Piece]) -> Outcome<(Realized, Vec<String>)> {
        let realized = self.realize(&build(pieces))?;
        let problems = judge(&realized.story, &judged(&realized.report), MAP);
        Ok((realized, problems))
    }

    /// Realises `story` on the node and scans the harness wallet's descriptors through the
    /// gateway.
    pub fn realize(&mut self, story: &Story) -> Outcome<Realized> {
        if let Some((piece, why)) = story
            .pieces
            .iter()
            .find_map(|p| p.regtest_skip().map(|w| (p, w)))
        {
            return Err(format!("{piece} cannot be built on regtest: {why}"));
        }
        let started = Instant::now();
        let n = self.stories;
        self.stories += 1;
        let harness = self.wallet(&format!("harness-{n}"))?;
        let others = self.wallet(&format!("others-{n}"))?;
        let mut run = Run {
            stage: self,
            story,
            harness: &harness,
            others: &others,
            addresses: HashMap::new(),
            coins: HashMap::new(),
            txids: HashMap::new(),
        };
        run.plant()?;
        let translated = story.translate(&run.txids, &run.address_strings());
        let report = run.scan(&translated)?;
        for wallet in [&harness, &others] {
            wallet
                .call::<Value>("unloadwallet", &[])
                .map_err(|e| format!("unloadwallet: {e}"))?;
        }
        Ok(Realized {
            story: translated,
            report,
            elapsed_ms: started.elapsed().as_millis(),
        })
    }

    fn wallet(&self, name: &str) -> Outcome<Client> {
        self.node
            .create_wallet(name)
            .map_err(|e| format!("createwallet {name}: {e}"))
    }

    fn mine(&self, blocks: u32) -> Outcome<()> {
        if blocks == 0 {
            return Ok(());
        }
        self.node
            .client
            .generate_to_address(blocks as usize, &self.miner_address)
            .map(|_| ())
            .map_err(|e| format!("mining {blocks} blocks: {e}"))
    }

    fn height(&self) -> Outcome<u32> {
        self.node
            .client
            .call::<u32>("getblockcount", &[])
            .map_err(|e| format!("getblockcount: {e}"))
    }

    fn send(&self, tx: &Transaction) -> Outcome<Txid> {
        // A payer's tx may pay a large fee: the rate guard is off.
        self.node
            .client
            .call::<String>("sendrawtransaction", &[json!(serialize_hex(tx)), json!(0)])
            .map_err(|e| format!("sendrawtransaction: {e}"))?;
        Ok(tx.compute_txid())
    }

    fn gateway(&self) -> Outcome<BitcoinCoreRpc> {
        let cookie = std::fs::read_to_string(&self.node.params.cookie_file)
            .map_err(|e| format!("cookie: {e}"))?;
        let (user, pass) = cookie
            .trim()
            .split_once(':')
            .ok_or("cookie without a colon")?;
        BitcoinCoreRpc::from_url(
            &self.node.rpc_url(),
            Some(user.to_owned()),
            Some(pass.to_owned()),
        )
        .map_err(|e| format!("gateway: {e}"))
    }
}

/// A coin of the miner's, spendable now.
struct MinerCoin {
    outpoint: OutPoint,
    sats: u64,
}

/// One story being realised.
struct Run<'a> {
    stage: &'a Stage,
    story: &'a Story,
    harness: &'a Client,
    others: &'a Client,
    /// In-memory address to the real one.
    addresses: HashMap<Addr, Address>,
    /// In-memory outpoint to the real one and its value; phantom outpoints included.
    coins: HashMap<OutPoint, (OutPoint, u64)>,
    txids: HashMap<Txid, Txid>,
}

impl Run<'_> {
    fn node(&self) -> &Client {
        &self.stage.node.client
    }

    fn address_strings(&self) -> HashMap<String, String> {
        self.addresses
            .iter()
            .map(|(memory, real)| (memory.assume_checked_ref().to_string(), real.to_string()))
            .collect()
    }

    fn is_own(&self, address: &Addr) -> bool {
        self.story.history.derived_addresses.contains(address)
    }

    /// The real address for an in-memory one, made on first use by the wallet that owns
    /// it, of the same script type and, for the wallet's own, of the same chain.
    fn real(&mut self, address: &Addr) -> Outcome<Address> {
        if let Some(real) = self.addresses.get(address) {
            return Ok(real.clone());
        }
        let script = address.assume_checked_ref().script_pubkey();
        let real = if self.is_own(address) {
            if self.story.history.internal_addresses.contains(address) {
                let text: String = self
                    .harness
                    .call("getrawchangeaddress", &[json!("bech32")])
                    .map_err(|e| format!("getrawchangeaddress: {e}"))?;
                text.parse::<Address<_>>()
                    .map_err(|e| format!("change address: {e}"))?
                    .assume_checked()
            } else if script.is_p2tr() {
                self.harness
                    .new_address_with_type(AddressType::Bech32m)
                    .map_err(|e| format!("taproot address: {e}"))?
            } else {
                self.harness
                    .new_address_with_type(AddressType::Bech32)
                    .map_err(|e| format!("receive address: {e}"))?
            }
        } else {
            let kind = if script.is_p2pkh() {
                AddressType::Legacy
            } else {
                AddressType::Bech32
            };
            self.others
                .new_address_with_type(kind)
                .map_err(|e| format!("address of others: {e}"))?
        };
        self.addresses.insert(address.clone(), real.clone());
        Ok(real)
    }

    fn memory_tx(&self, txid: &Txid) -> Option<&DecodedTransaction> {
        self.story.history.transactions.get(txid)
    }

    /// Whether the in-memory input spends a transaction the story never made.
    fn is_phantom(&self, input: &stealth_engine::gateway::TxInputRef) -> bool {
        self.memory_tx(&input.previous_txid).is_none()
    }

    /// Plants the story: its transactions by level of confirmations, oldest first, each
    /// level's phantom payers funded by the miner just before it.
    fn plant(&mut self) -> Outcome<()> {
        let mut levels: BTreeMap<u32, Vec<Txid>> = BTreeMap::new();
        for txid in self.story.txids_in_order() {
            if let Some(tx) = self.memory_tx(&txid) {
                levels.entry(tx.confirmations).or_default().push(txid);
            }
        }
        let levels: Vec<(u32, Vec<Txid>)> = levels.into_iter().rev().collect();
        if levels.is_empty() {
            return Ok(());
        }
        let last = levels.len() - 1;
        for (i, (confirmations, txids)) in levels.iter().enumerate() {
            let phantoms = self.phantoms_of(txids)?;
            self.fund(&phantoms)?;
            // The first level's funding gets a block of its own; a later level's rides
            // in the gap that ages the level before it.
            let gap = if i == 0 {
                1
            } else {
                levels[i - 1].0 - confirmations
            };
            self.stage.mine(gap)?;
            for txid in txids {
                self.realize_tx(txid)?;
            }
        }
        self.stage.mine(levels[last].0)?;
        self.node()
            .call::<Value>("syncwithvalidationinterfacequeue", &[])
            .map_err(|e| format!("sync: {e}"))?;
        Ok(())
    }

    /// The phantom inputs of `txids` and what each must carry: its transaction's outputs
    /// and fee, less what the real inputs bring.
    fn phantoms_of(&self, txids: &[Txid]) -> Outcome<Vec<(OutPoint, u64)>> {
        let mut phantoms = Vec::new();
        for txid in txids {
            let tx = self.memory_tx(txid).ok_or("a level tx is in the story")?;
            let missing: Vec<OutPoint> = tx
                .vin
                .iter()
                .filter(|input| self.is_phantom(input))
                .map(|input| OutPoint::new(input.previous_txid, input.previous_vout))
                .collect();
            if missing.is_empty() {
                continue;
            }
            let real_in: u64 = tx
                .vin
                .iter()
                .filter(|input| !self.is_phantom(input))
                .map(|input| {
                    self.memory_tx(&input.previous_txid)
                        .and_then(|t| t.vout.get(input.previous_vout as usize))
                        .map(|o| o.value.to_sat())
                        .unwrap_or(0)
                })
                .sum();
            let out: u64 = tx.vout.iter().map(|o| o.value.to_sat()).sum();
            let need = (out + FUND_FEE).saturating_sub(real_in).max(MIN_PHANTOM);
            let each = need / missing.len() as u64;
            let first = need - each * (missing.len() as u64 - 1);
            for (n, outpoint) in missing.into_iter().enumerate() {
                phantoms.push((outpoint, if n == 0 { first } else { each }));
            }
        }
        Ok(phantoms)
    }

    /// One transaction of the miner's paying a fresh coin of others' per phantom input,
    /// which is mapped to its coin.
    fn fund(&mut self, phantoms: &[(OutPoint, u64)]) -> Outcome<()> {
        if phantoms.is_empty() {
            return Ok(());
        }
        let total: u64 = phantoms.iter().map(|(_, sats)| sats).sum();
        let fee = FUND_FEE + 1_000 * phantoms.len() as u64;
        let mut inputs = Vec::new();
        let mut gathered = 0;
        for coin in self.miner_coins()? {
            if gathered >= total + fee {
                break;
            }
            gathered += coin.sats;
            inputs.push(coin.outpoint);
        }
        if gathered < total + fee {
            return Err(format!("the miner holds {gathered} sats, {total} needed"));
        }
        let mut output = Vec::new();
        for (_, sats) in phantoms {
            let address = self
                .others
                .new_address_with_type(AddressType::Bech32)
                .map_err(|e| format!("payer address: {e}"))?;
            output.push(TxOut {
                value: Amount::from_sat(*sats),
                script_pubkey: address.script_pubkey(),
            });
        }
        output.push(TxOut {
            value: Amount::from_sat(gathered - total - fee),
            script_pubkey: self.stage.miner_address.script_pubkey(),
        });
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: inputs
                .into_iter()
                .map(|previous_output| TxIn {
                    previous_output,
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                })
                .collect(),
            output,
        };
        let signed = sign(self.node(), &tx)?;
        let txid = self.stage.send(&signed)?;
        for (vout, (phantom, sats)) in phantoms.iter().enumerate() {
            self.coins
                .insert(*phantom, (OutPoint::new(txid, vout as u32), *sats));
        }
        Ok(())
    }

    /// The miner's confirmed coins, largest first.
    fn miner_coins(&self) -> Outcome<Vec<MinerCoin>> {
        let listed: Value = self
            .node()
            .call("listunspent", &[json!(1)])
            .map_err(|e| format!("listunspent: {e}"))?;
        let mut coins: Vec<MinerCoin> = listed
            .as_array()
            .into_iter()
            .flatten()
            .filter(|u| u["spendable"].as_bool().unwrap_or(false))
            .filter_map(|u| {
                let txid = u["txid"].as_str()?.parse().ok()?;
                let vout = u["vout"].as_u64()? as u32;
                let sats = Amount::from_btc(u["amount"].as_f64()?).ok()?.to_sat();
                Some(MinerCoin {
                    outpoint: OutPoint::new(txid, vout),
                    sats,
                })
            })
            .collect();
        coins.sort_by_key(|c| std::cmp::Reverse(c.sats));
        Ok(coins)
    }

    /// Broadcasts the in-memory transaction `txid` for real, signed by the wallets whose
    /// coins it spends.
    fn realize_tx(&mut self, txid: &Txid) -> Outcome<()> {
        let memory = self
            .memory_tx(txid)
            .ok_or("a level tx is in the story")?
            .clone();
        let mut input = Vec::new();
        let mut own_inputs = false;
        let mut foreign_inputs = false;
        for i in &memory.vin {
            let outpoint = OutPoint::new(i.previous_txid, i.previous_vout);
            let (real, _) = self
                .coins
                .get(&outpoint)
                .ok_or_else(|| format!("{outpoint} was spent before it was made"))?;
            let own = self
                .memory_tx(&i.previous_txid)
                .and_then(|t| t.vout.get(i.previous_vout as usize))
                .and_then(|o| o.address.as_ref())
                .is_some_and(|a| self.is_own(a));
            own_inputs |= own;
            foreign_inputs |= !own;
            input.push(TxIn {
                previous_output: *real,
                script_sig: ScriptBuf::new(),
                sequence: Sequence(i.sequence),
                witness: Witness::new(),
            });
        }
        let mut output = Vec::new();
        for o in &memory.vout {
            let address = o
                .address
                .as_ref()
                .ok_or("every story output has an address")?;
            let real = self.real(address)?;
            output.push(TxOut {
                value: o.value,
                script_pubkey: real.script_pubkey(),
            });
        }
        // The in-memory locktime is a far-off height; a set locktime becomes the tip.
        let lock_time = if memory.locktime > 0 {
            LockTime::from_height(self.stage.height()?).map_err(|e| e.to_string())?
        } else {
            LockTime::ZERO
        };
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time,
            input,
            output,
        };
        if own_inputs {
            tx = sign(self.harness, &tx)?;
        }
        if foreign_inputs {
            tx = sign(self.others, &tx)?;
        }
        let real_txid = self.stage.send(&tx)?;
        self.txids.insert(*txid, real_txid);
        for (vout, o) in memory.vout.iter().enumerate() {
            self.coins.insert(
                OutPoint::new(*txid, vout as u32),
                (OutPoint::new(real_txid, vout as u32), o.value.to_sat()),
            );
        }
        Ok(())
    }

    /// Scans the harness wallet's receive descriptors (the engine pairs each with its
    /// change path) through the gateway, with the story's risky transactions known.
    fn scan(&self, translated: &Story) -> Outcome<Report> {
        let listed: Value = self
            .harness
            .call("listdescriptors", &[])
            .map_err(|e| format!("listdescriptors: {e}"))?;
        let descriptors: Vec<String> = listed["descriptors"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|d| d["internal"] == false)
            .filter_map(|d| d["desc"].as_str())
            .filter(|desc| desc.starts_with("wpkh(") || desc.starts_with("tr("))
            .map(str::to_owned)
            .collect();
        if descriptors.len() != 2 {
            return Err(format!(
                "expected a wpkh and a tr descriptor: {descriptors:?}"
            ));
        }
        let gateway = self.stage.gateway()?;
        let risky: HashSet<Txid> = translated.risky.iter().copied().collect();
        let settings = EngineSettings {
            known_risky_txids: Some(risky),
            ..EngineSettings::default()
        };
        AnalysisEngine::new(&gateway, settings)
            .analyze(ScanTarget::Descriptors(descriptors))
            .map_err(|e| format!("scan: {e}"))
    }
}

/// The prefix of the fingerprint detector's fee-rate pattern.
const FEE_RATE_PATTERN: &str = "Very consistent fee rate";

/// The report as this tier judges it: without a BEHAVIORAL_FINGERPRINT whose only
/// pattern is the fee rate. The in-memory story plans a fee rate per send and fakes
/// the vsize that realises it; on regtest the vsize is real and the fee is the
/// difference of amounts the pieces chose (coins, payments, change, some with margins
/// of a hundred sats that the linkage pieces hold), so every send pays about the same
/// 10 000 sats over a similar size and the rates align by accident. Honouring the plan
/// would mean moving an amount a piece chose, or adding an output the detectors count.
/// The habit stays judged in memory; here the sends keep the planned rates, which never
/// align, and a finding made of the fee rate alone is left out. A fingerprint with any
/// other pattern is judged in full.
pub fn judged(report: &Report) -> Report {
    let fee_rate_only = |f: &stealth_engine::Finding| {
        f.vulnerability_type == stealth_engine::VulnerabilityType::BehavioralFingerprint
            && f.details
                .as_ref()
                .and_then(|d| d["patterns"].as_array())
                .is_some_and(|patterns| {
                    !patterns.is_empty()
                        && patterns
                            .iter()
                            .all(|p| p.as_str().is_some_and(|p| p.starts_with(FEE_RATE_PATTERN)))
                })
    };
    let mut judged = report.clone();
    judged.findings.retain(|f| !fee_rate_only(f));
    judged.warnings.retain(|f| !fee_rate_only(f));
    judged
}

/// `tx` signed by `wallet` for the inputs it holds the keys of; the rest stay as they were.
fn sign(wallet: &Client, tx: &Transaction) -> Outcome<Transaction> {
    let signed: Value = wallet
        .call("signrawtransactionwithwallet", &[json!(serialize_hex(tx))])
        .map_err(|e| format!("signrawtransactionwithwallet: {e}"))?;
    let hex = signed["hex"].as_str().ok_or("signing returned no hex")?;
    deserialize_hex(hex).map_err(|e| format!("signed tx: {e}"))
}

// ─── tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::{judged, FEE_RATE_PATTERN};
    use serde_json::json;
    use stealth_engine::{Finding, Report, Severity, Stats, VulnerabilityType};

    fn fingerprint(patterns: &[&str]) -> Finding {
        Finding {
            vulnerability_type: VulnerabilityType::BehavioralFingerprint,
            severity: Severity::Medium,
            description: format!("{} pattern(s)", patterns.len()),
            details: Some(json!({ "send_tx_count": 3, "patterns": patterns })),
            correction: None,
        }
    }

    fn report(findings: Vec<Finding>) -> Report {
        let stats: Stats = serde_json::from_value(json!({
            "transactions_analyzed": 3, "addresses_seen": 3, "utxos_current": 0
        }))
        .expect("a Stats from its three counts");
        Report::new(stats, findings, Vec::new())
    }

    #[test]
    fn a_fingerprint_made_of_the_fee_rate_alone_is_not_judged() {
        let fee_only = fingerprint(&[&format!("{FEE_RATE_PATTERN}: avg 59.4 sat/vB")]);
        assert!(judged(&report(vec![fee_only])).findings.is_empty());
    }

    #[test]
    fn a_fingerprint_with_another_pattern_is_judged_in_full() {
        let two = fingerprint(&[
            &format!("{FEE_RATE_PATTERN}: avg 59.4 sat/vB"),
            "Always 2 outputs",
        ]);
        let other = fingerprint(&["Round amounts in 67% of payments"]);
        let mut cioh = fingerprint(&[]);
        cioh.vulnerability_type = VulnerabilityType::Cioh;
        let out = judged(&report(vec![two.clone(), other.clone(), cioh.clone()]));
        assert_eq!(out.findings, vec![two, other, cioh]);
    }
}
