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
