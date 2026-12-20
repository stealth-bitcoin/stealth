//! # stealth-engine
//!
//! Detects Bitcoin UTXO privacy vulnerabilities by analysing a wallet's
//! transaction history through a [`BlockchainGateway`](gateway::BlockchainGateway).
//!
//! The canonical execution path is:
//!
//! ```text
//! AnalysisEngine  +  BlockchainGateway  →  Report
//! ```
//!
//! Construct an [`AnalysisEngine`] with a concrete gateway implementation,
//! then call [`AnalysisEngine::analyze`] with a [`ScanTarget`].
//!
//! Results are returned as a structured [`Report`] that can be serialised
//! to JSON.
//!
//! ## A minimal scan
//!
//! The gateway is where the engine reads the wallet's history. The
//! `stealth-bitcoincore` crate provides one backed by a Bitcoin Core node;
//! the one below, hidden in this example, answers from memory with an empty
//! wallet.
//!
//! ```
//! # use std::collections::{HashMap, HashSet};
//! # use bitcoin::address::NetworkUnchecked;
//! # use bitcoin::{Address, OutPoint, Txid};
//! # use stealth_engine::error::AnalysisError;
//! # use stealth_engine::gateway::{
//! #     BlockchainGateway, DecodedTransaction, ResolvedDescriptor, UtxoSetResults, WalletHistory,
//! # };
//! # use stealth_engine::engine::HistoryLimit;
//! # struct MemoryGateway(WalletHistory);
//! # impl BlockchainGateway for MemoryGateway {
//! #     fn normalize_descriptor(&self, descriptor: &str) -> Result<Vec<String>, AnalysisError> {
//! #         Ok(vec![descriptor.to_owned()])
//! #     }
//! #     fn derive_addresses(
//! #         &self,
//! #         _: &ResolvedDescriptor,
//! #     ) -> Result<Vec<Address<NetworkUnchecked>>, AnalysisError> {
//! #         Ok(Vec::new())
//! #     }
//! #     fn scan_descriptors(
//! #         &self,
//! #         _: &[ResolvedDescriptor],
//! #         _: bool,
//! #         _: &HistoryLimit,
//! #     ) -> Result<WalletHistory, AnalysisError> {
//! #         Ok(self.0.clone())
//! #     }
//! #     fn list_wallet_descriptors(&self, _: &str) -> Result<Vec<ResolvedDescriptor>, AnalysisError> {
//! #         Ok(Vec::new())
//! #     }
//! #     fn scan_wallet(&self, _: &str) -> Result<WalletHistory, AnalysisError> {
//! #         Ok(self.0.clone())
//! #     }
//! #     fn known_wallet_txids(&self, _: &[String]) -> Result<HashSet<Txid>, AnalysisError> {
//! #         Ok(HashSet::new())
//! #     }
//! #     fn get_transaction(&self, txid: Txid) -> Result<DecodedTransaction, AnalysisError> {
//! #         self.0.transactions.get(&txid).cloned().ok_or_else(|| {
//! #             AnalysisError::transaction_not_found(txid, None, "not in this wallet")
//! #         })
//! #     }
//! #     fn outputs_in_utxo_set(&self, outpoints: &[OutPoint]) -> Result<UtxoSetResults, AnalysisError> {
//! #         Ok(outpoints.iter().map(|outpoint| (*outpoint, Ok(false))).collect())
//! #     }
//! # }
//! # let gateway = MemoryGateway(WalletHistory {
//! #     wallet_txs: Vec::new(),
//! #     utxos: Vec::new(),
//! #     transactions: HashMap::new(),
//! #     internal_addresses: HashSet::new(),
//! #     derived_addresses: HashSet::new(),
//! #     ranged_addresses: HashSet::new(),
//! #     left_out: Default::default(),
//! #     used_past_derived_range: false,
//! # });
//! use stealth_engine::engine::{AnalysisEngine, EngineSettings, ScanTarget};
//! use stealth_engine::types::Report;
//!
//! let engine = AnalysisEngine::new(&gateway, EngineSettings::default());
//! let descriptor = "wpkh([d34db33f/84h/0h/0h]xpub6DJ2dNUysrn5Vt36jH2KLBT2i1auw1tTSSomg8PhqNiUtx8QX2SvC9nrHu81fT41fvDUnhMjEzQgXnQjKEu3oaqMSzhSrHMxyyoEAmUHQbY/0/*)";
//! let report: Report = engine.analyze(ScanTarget::Descriptor(descriptor.to_owned()))?;
//! for finding in &report.findings {
//!     println!("{}: {}", finding.severity, finding.vulnerability_type);
//! }
//! # assert!(report.findings.is_empty());
//! # Ok::<(), AnalysisError>(())
//! ```
//!
//! ## Detected vulnerabilities
//!
//! | # | Vulnerability | Default severity |
//! |---|---------------|------------------|
//! | 1 | Address reuse, with the coins spent from the address | HIGH |
//! | 2 | Common-input-ownership heuristic (CIOH) | HIGH – CRITICAL |
//! | 3 | Dust UTXO reception | LOW – CRITICAL |
//! | 4 | Dust spent alongside normal inputs | MEDIUM – HIGH (MEDIUM only for possible ties in partial scans) |
//! | 5 | Identifiable change outputs | LOW – MEDIUM (LOW only for a possible PayJoin received) |
//! | 6 | UTXOs born from consolidation transactions | MEDIUM |
//! | 7 | Mixed script types in inputs | HIGH |
//! | 8 | Cross-origin cluster merge | HIGH |
//! | 9 | UTXO age / lookback-depth spread | LOW |
//! | 10 | Exchange-origin batch withdrawal | MEDIUM |
//! | 11 | Tainted UTXO merge | HIGH |
//! | 12 | Behavioural fingerprinting | MEDIUM |
//! | 13 | Peel chain detection | HIGH – CRITICAL |
//! | 14 | Deterministic input→output links | HIGH |
//! | 15 | Unnecessary input (excess CIOH exposure) | MEDIUM |
//! | 16 | Toxic change consolidation | LOW – HIGH (LOW only for a possible PayJoin received; MEDIUM only for possible ties in partial scans) |
//! | 17 | Many coins spent from one address: each signature is one more sample for recovering the key from a flawed signer; the count alone does not show a leak | HIGH; a MEDIUM warning below the finding cut |
//!
//! Dust-attack patterns are detected as part of dust analysis (3): when the
//! parent transaction matches the attack signature, the finding is escalated
//! to CRITICAL and `dust_attack` evidence is attached to its details. A small
//! coin whose parent spends a normal (non-dust) coin of the wallet is the
//! user's change, not received dust: its finding is LOW. Dust moved with no
//! normal coin keeps the origin of the dust it came from, and a CoinJoin-shaped
//! parent's small output stays received dust, unless it is the user's odd output
//! of a round they put a normal coin into, which is their change. When a partial scan
//! cannot attribute the parent's inputs, the finding keeps the received-dust
//! severity and only notes that the coin is the user's change if those inputs
//! are theirs.
//!
//! A CoinJoin round (at least three equal outputs, no fewer distinct input
//! addresses than those outputs, at least two of them not the user's, three in
//! a partial scan; when none of the inputs is the user's, or in a partial scan,
//! also at least half
//! the outputs at shared values, and not one shared value plus one other output) spends different people's coins, so the detectors that read a
//! tx's inputs as one owner's skip it. A user output at a value someone else's
//! output pays is a mixed coin; any other output of theirs is change.

pub use stealth_model::config;
pub use stealth_model::descriptor;
mod detect;
pub mod engine;
pub use stealth_model::error;
pub use stealth_model::gateway;
pub use stealth_model::progress;
mod graph;
pub use stealth_model::types;

pub use engine::{AnalysisEngine, EngineSettings, ScanTarget, UtxoInput};
pub use graph::TxGraph;
pub use stealth_model::types::*;
