use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use bitcoin::address::NetworkUnchecked;
use bitcoin::{Address, Amount, OutPoint, Txid};
use serde::{Deserialize, Serialize};

use crate::descriptor::DescriptorNormalizer;
use crate::error::AnalysisError;
use crate::progress::ScanProgress;
use crate::scan::HistoryLimit;
use crate::types::{serde_addr, serde_addr_opt, serde_addr_set};

/// Abstraction over a blockchain data source (e.g. Bitcoin Core RPC).
///
/// Implementations provide descriptor normalization, address derivation,
/// wallet scanning, and transaction history retrieval. This trait decouples
/// domain logic from the concrete RPC transport, making it possible to
/// test with mocks.
pub trait BlockchainGateway {
    /// The canonical form of `descriptor`, or of each single-path
    /// descriptor a multipath one (`/<0;1>/*`) expands to, in order.
    fn normalize_descriptor(&self, descriptor: &str) -> Result<Vec<String>, AnalysisError>;
    fn derive_addresses(
        &self,
        descriptor: &ResolvedDescriptor,
    ) -> Result<Vec<Address<NetworkUnchecked>>, AnalysisError>;
    /// Scan a set of resolved descriptors.
    ///
    /// When `persist` is `true`, the implementation may keep a
    /// deterministic watch-only wallet keyed to these descriptors so a
    /// repeat scan only performs an incremental catch-up. When `false`,
    /// any wallet it creates is discarded before returning.
    ///
    /// Once the descriptors are imported, a history above `limit` stops the
    /// scan before any of it is fetched, and leaves no wallet loaded.
    fn scan_descriptors(
        &self,
        descriptors: &[ResolvedDescriptor],
        persist: bool,
        limit: &HistoryLimit,
    ) -> Result<WalletHistory, AnalysisError>;
    fn list_wallet_descriptors(
        &self,
        wallet_name: &str,
    ) -> Result<Vec<ResolvedDescriptor>, AnalysisError>;
    fn scan_wallet(&self, wallet_name: &str) -> Result<WalletHistory, AnalysisError>;
    fn known_wallet_txids(&self, wallet_names: &[String]) -> Result<HashSet<Txid>, AnalysisError>;
    fn get_transaction(&self, txid: Txid) -> Result<DecodedTransaction, AnalysisError>;

    /// Fetch many transactions. Only [`AnalysisError::TransactionNotFound`]
    /// comes back in the inner per-transaction `Result`s; any other error
    /// fails the whole fetch. Implementations may batch; the default fetches
    /// sequentially.
    fn get_transactions(&self, txids: &[Txid]) -> Result<TxFetchResults, AnalysisError> {
        txids
            .iter()
            .map(|&txid| match self.get_transaction(txid) {
                Err(error @ AnalysisError::TransactionNotFound { .. }) => Ok((txid, Err(error))),
                fetched => Ok((txid, Ok(fetched?))),
            })
            .collect()
    }

    /// Whether the node has a synced transaction index, so any confirmed
    /// transaction can be looked up. Default: false (unknown).
    fn txindex_synced(&self) -> Result<bool, AnalysisError> {
        Ok(false)
    }

    /// Whether the node is pruned. A pruned node cannot run `-txindex`, so a
    /// confirmed transaction it cannot look up is history it cannot serve for
    /// that reason. Asked only after a lookup fails. Default: false (unknown).
    fn pruned(&self) -> Result<bool, AnalysisError> {
        Ok(false)
    }

    /// Whether each output is in the confirmed UTXO set: a spend only in the
    /// mempool leaves it present. Absent covers spent in a block, created by
    /// a tx not yet confirmed, and never created (an evicted or replaced
    /// creating tx, or a vout it does not have). The outer `Result` is
    /// transport-level; per-output failures come back in the inner `Result`s.
    fn outputs_in_utxo_set(&self, outpoints: &[OutPoint]) -> Result<UtxoSetResults, AnalysisError>;

    /// Install a progress sink for scans started on the current thread.
    /// Default: no-op for gateways without progress reporting.
    fn set_progress_sink(&self, _sink: ScanProgress) {}

    /// Abort a rescan running on the given wallet, if any.
    /// Default: no-op for gateways without rescans.
    fn cancel_rescan(&self, _wallet_name: &str) {}
}

/// Blanket implementation: any `BlockchainGateway` is also a
/// `DescriptorNormalizer`.
impl<T> DescriptorNormalizer for T
where
    T: BlockchainGateway + ?Sized,
{
    fn normalize(&self, descriptor: &str) -> Result<Vec<String>, AnalysisError> {
        self.normalize_descriptor(descriptor)
    }
}

// ── Gateway model types ─────────────────────────────────────────────────────

/// Per-output UTXO-set answers paired with their outpoints.
pub type UtxoSetResults = Vec<(OutPoint, Result<bool, AnalysisError>)>;

/// Per-transaction fetch results paired with their txids.
pub type TxFetchResults = Vec<(Txid, Result<DecodedTransaction, AnalysisError>)>;

/// A descriptor that has been normalized and resolved for import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedDescriptor {
    pub desc: String,
    pub internal: bool,
    pub active: bool,
    pub range_end: u32,
}

/// Role of a descriptor chain (external receive vs internal change).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DescriptorChainRole {
    External,
    Internal,
}

/// Script/address type derived from a descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DescriptorType {
    P2wpkh,
    P2tr,
    P2shP2wpkh,
    P2sh,
    P2pkh,
    Unknown,
}

impl DescriptorType {
    pub fn from_descriptor(descriptor: &str) -> Self {
        if descriptor.starts_with("wpkh(") {
            Self::P2wpkh
        } else if descriptor.starts_with("tr(") {
            Self::P2tr
        } else if descriptor.starts_with("sh(wpkh(") {
            Self::P2shP2wpkh
        } else if descriptor.starts_with("pkh(") {
            Self::P2pkh
        } else {
            Self::Unknown
        }
    }

    pub fn infer_from_address(address: &Address<NetworkUnchecked>) -> Self {
        let script = address.clone().assume_checked().script_pubkey();
        if script.is_p2wpkh() {
            Self::P2wpkh
        } else if script.is_p2tr() {
            Self::P2tr
        } else if script.is_p2sh() {
            Self::P2sh
        } else if script.is_p2pkh() {
            Self::P2pkh
        } else {
            Self::Unknown
        }
    }

    pub fn as_script_name(self) -> &'static str {
        match self {
            Self::P2wpkh => "witness_v0_keyhash",
            Self::P2tr => "witness_v1_taproot",
            Self::P2shP2wpkh | Self::P2sh => "scripthash",
            Self::P2pkh => "pubkeyhash",
            Self::Unknown => "unknown",
        }
    }
}

/// A derived address with metadata about its origin descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerivedAddress {
    #[serde(with = "serde_addr")]
    pub address: Address<NetworkUnchecked>,
    pub descriptor_type: DescriptorType,
    pub chain_role: DescriptorChainRole,
    pub derivation_index: u32,
}

/// Wallet transaction category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WalletTxCategory {
    Send,
    Receive,
    Unknown,
}

/// A wallet transaction entry (from `listtransactions`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WalletTxEntry {
    pub txid: Txid,
    #[serde(with = "serde_addr_opt")]
    pub address: Option<Address<NetworkUnchecked>>,
    pub category: WalletTxCategory,
    pub amount: Amount,
    pub confirmations: u32,
    pub blockheight: u32,
}

/// An input reference within a decoded transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxInputRef {
    #[serde(rename = "txid")]
    pub previous_txid: Txid,
    #[serde(rename = "vout")]
    pub previous_vout: u32,
    pub sequence: u32,
    pub coinbase: bool,
}

/// A transaction output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TxOutput {
    pub n: u32,
    #[serde(with = "serde_addr_opt")]
    pub address: Option<Address<NetworkUnchecked>>,
    pub value: Amount,
    pub script_type: DescriptorType,
}

/// A fully decoded transaction with inputs and outputs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecodedTransaction {
    pub txid: Txid,
    pub vin: Vec<TxInputRef>,
    pub vout: Vec<TxOutput>,
    pub version: i32,
    pub locktime: u32,
    pub vsize: u32,
    pub confirmations: u32,
}

/// A current unspent transaction output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Utxo {
    pub txid: Txid,
    pub vout: u32,
    #[serde(with = "serde_addr_opt")]
    pub address: Option<Address<NetworkUnchecked>>,
    pub amount: Amount,
    pub confirmations: u32,
    pub script_type: DescriptorType,
}

/// Complete wallet history with transactions and UTXOs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WalletHistory {
    pub wallet_txs: Vec<WalletTxEntry>,
    pub utxos: Vec<Utxo>,
    pub transactions: HashMap<Txid, DecodedTransaction>,
    /// Addresses known to belong to internal (change) descriptor chains.
    /// Populated by the descriptor scan path; may be empty for wallet scans.
    #[serde(default, with = "serde_addr_set")]
    pub internal_addresses: HashSet<Address<NetworkUnchecked>>,
    /// Every address derived from ALL wallet descriptors (external + internal).
    /// Used by `TxGraph` to seed `our_addrs`
    #[serde(default, with = "serde_addr_set")]
    pub derived_addresses: HashSet<Address<NetworkUnchecked>>,
    /// The subset of `derived_addresses` that came from ranged descriptors.
    #[serde(default, with = "serde_addr_set")]
    pub ranged_addresses: HashSet<Address<NetworkUnchecked>>,
    /// Wallet transactions left out above, by why.
    #[serde(default)]
    pub left_out: LeftOut,
    /// Set by the descriptor scan path when the history may lack transactions of the user's:
    /// the scan wallet has seen a payment past the range the scan derives, lists a ranged
    /// descriptor the scan did not import or no next index, or the node refused to list them.
    #[serde(default)]
    pub used_past_derived_range: bool,
}

/// Wallet transactions kept out of the history, which the report names.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeftOut {
    /// Core reports them as conflicted (negative confirmations): each, or a
    /// tx it depends on, conflicts with another one.
    #[serde(default)]
    pub conflicted: BTreeSet<Txid>,
    /// In conflict with a tx in the mempool, not confirmed yet, keyed to that tx.
    #[serde(default)]
    pub mempool_conflicted: BTreeMap<Txid, Txid>,
    /// Abandoned in the wallet.
    #[serde(default)]
    pub abandoned: BTreeSet<Txid>,
    /// Unconfirmed, unflagged, and no longer (or never) on the node: expired or
    /// evicted from the mempool, abandoned in another wallet, or never broadcast.
    #[serde(default)]
    pub unavailable: BTreeSet<Txid>,
    /// Coinbases from a block no longer in the chain.
    #[serde(default)]
    pub orphaned: BTreeSet<Txid>,
}

impl LeftOut {
    pub fn extend(&mut self, other: LeftOut) {
        self.conflicted.extend(other.conflicted);
        self.mempool_conflicted.extend(other.mempool_conflicted);
        self.abandoned.extend(other.abandoned);
        self.unavailable.extend(other.unavailable);
        self.orphaned.extend(other.orphaned);
    }
}

/// A participant (input or output) in a transaction, enriched with
/// ownership information.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TransactionParticipant {
    #[serde(with = "serde_addr")]
    pub address: Address<NetworkUnchecked>,
    pub value: Amount,
    pub script_type: DescriptorType,
    pub is_ours: bool,
    pub funding_txid: Option<Txid>,
    pub funding_vout: Option<u32>,
}
