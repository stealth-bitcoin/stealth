//! JSON-RPC transport: the gateway, its calls and batches, and how failures map to errors.

use std::collections::HashMap;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, RwLock};
use std::thread::ThreadId;

use bitcoin::{OutPoint, Txid};
use reqwest::blocking::{Client, Response};
use reqwest::StatusCode;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use stealth_model::config::AnalysisConfig;
use stealth_model::error::{AnalysisError, HistoryUnavailableReason, InputRef};
use stealth_model::gateway::UtxoSetResults;
use stealth_model::progress::ScanProgress;

use crate::config::{
    host_without_userinfo, infer_network_from_port, parse_host_port_from_url, BitcoinCoreConfig,
    RpcAuth,
};
use crate::scrub::{masked, refused_by, texts_of, without_inputs, INPUT_METHODS};

pub struct BitcoinCoreRpc {
    config: BitcoinCoreConfig,
    pub(crate) client: Client,
    pub(crate) max_ancestor_depth: u32,
    pub(crate) tx_page_size: usize,
    // Progress sinks keyed by installing thread: a scan runs synchronously
    // on the thread that installed its sink, so concurrent scans through a
    // shared gateway never observe each other's sink.
    pub(crate) progress_sinks: Mutex<HashMap<ThreadId, ScanProgress>>,
    // One lock per cache-wallet name, serialising in-process scans that
    // share a persistent cache so they never race on create/import/read.
    pub(crate) cache_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    // Cookie credentials read once, re-read only when the node answers 401.
    cookie: RwLock<Option<(String, String)>>,
    // Set once the node has refused a history count, so it is said only once.
    pub(crate) count_refused: AtomicBool,
    // Set once the node has refused to list a scan wallet's descriptors, likewise.
    pub(crate) descriptors_refused: AtomicBool,
    pub(crate) warn: Box<dyn Fn(&str) + Send + Sync>,
}

// By hand, as BitcoinCoreConfig's: the user name and the cookie path are
// shown; the password, a `user:password@` in the host and the cookie's
// contents never are.
impl std::fmt::Debug for BitcoinCoreRpc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BitcoinCoreRpc")
            .field("network", &self.config.network)
            .field("rpchost", &host_without_userinfo(&self.config.rpchost))
            .field("rpcport", &self.config.rpcport)
            .field("rpcuser", &self.config.rpcuser)
            .field("cookie_file", &self.config.cookie_file)
            .field("max_ancestor_depth", &self.max_ancestor_depth)
            .field("tx_page_size", &self.tx_page_size)
            .finish_non_exhaustive()
    }
}

impl BitcoinCoreRpc {
    pub fn new(config: BitcoinCoreConfig) -> Result<Self, AnalysisError> {
        // No timeout: descriptor imports block on Core's synchronous rescan.
        let client = Client::builder()
            .timeout(None)
            .build()
            .map_err(|error| AnalysisError::internal(format!("HTTP client: {error}")))?;
        Ok(Self {
            config,
            client,
            max_ancestor_depth: AnalysisConfig::default().max_ancestor_depth,
            tx_page_size: DEFAULT_TX_PAGE_SIZE,
            progress_sinks: Mutex::new(HashMap::new()),
            cache_locks: Mutex::new(HashMap::new()),
            cookie: RwLock::new(None),
            count_refused: AtomicBool::new(false),
            descriptors_refused: AtomicBool::new(false),
            warn: Box::new(|warning| eprintln!("warning: {warning}")),
        })
    }

    pub fn with_max_ancestor_depth(mut self, depth: u32) -> Self {
        self.max_ancestor_depth = depth;
        self
    }

    /// Where warnings go; stderr by default.
    pub fn with_warning_sink(mut self, warn: impl Fn(&str) + Send + Sync + 'static) -> Self {
        self.warn = Box::new(warn);
        self
    }

    pub fn with_tx_page_size(mut self, size: usize) -> Self {
        self.tx_page_size = size;
        self
    }

    /// Construct a gateway from a URL and optional credentials.
    ///
    /// This mirrors the env-var based configuration used by the HTTP
    /// API (`STEALTH_RPC_URL`, `STEALTH_RPC_USER`, `STEALTH_RPC_PASS`).
    pub fn from_url(
        url: &str,
        user: Option<String>,
        password: Option<String>,
    ) -> Result<Self, AnalysisError> {
        let (host, port) = parse_host_port_from_url(url)?;
        let config = BitcoinCoreConfig {
            network: infer_network_from_port(port),
            datadir: None,
            rpchost: host,
            rpcport: port,
            rpcuser: user,
            rpcpassword: password,
            cookie_file: None,
        };
        Self::new(config)
    }

    /// Construct a gateway from a URL and an [`RpcAuth`].
    pub fn from_url_auth(url: &str, auth: RpcAuth) -> Result<Self, AnalysisError> {
        match auth {
            RpcAuth::UserPass(user, password) => Self::from_url(url, Some(user), Some(password)),
            RpcAuth::None => Self::from_url(url, None, None),
            RpcAuth::CookieFile(path) => {
                let (host, port) = parse_host_port_from_url(url)?;
                Self::new(BitcoinCoreConfig {
                    network: infer_network_from_port(port),
                    datadir: None,
                    rpchost: host,
                    rpcport: port,
                    rpcuser: None,
                    rpcpassword: None,
                    cookie_file: Some(path),
                })
            }
        }
    }

    pub(crate) fn rpc_url(&self, wallet: Option<&str>) -> String {
        let base = format!("http://{}:{}", self.config.rpchost, self.config.rpcport);
        wallet
            .map(|wallet_name| format!("{base}/wallet/{}", urlencoding::encode(wallet_name)))
            .unwrap_or(base)
    }

    fn explicit_credentials(&self) -> Option<(String, String)> {
        match (&self.config.rpcuser, &self.config.rpcpassword) {
            (Some(user), Some(password)) => Some((user.clone(), password.clone())),
            _ => None,
        }
    }

    pub(crate) fn credentials(&self) -> Result<(String, String), AnalysisError> {
        if let Some(explicit) = self.explicit_credentials() {
            return Ok(explicit);
        }
        let cached = self
            .cookie
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        match cached {
            Some(cookie) => Ok(cookie),
            None => self.reload_cookie(None),
        }
    }

    // Re-reads the cookie unless another caller already replaced `stale`.
    fn reload_cookie(
        &self,
        stale: Option<&(String, String)>,
    ) -> Result<(String, String), AnalysisError> {
        let mut cached = self
            .cookie
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(current) = cached.as_ref().filter(|current| Some(*current) != stale) {
            return Ok(current.clone());
        }
        let fresh = self.config.cookie_credentials()?;
        *cached = Some(fresh.clone());
        Ok(fresh)
    }

    // Core regenerates the cookie on restart, so a 401 on cookie auth earns one re-read and retry.
    fn post(&self, url: &str, method: &str, body: &Value) -> Result<Response, AnalysisError> {
        let used = match self.credentials() {
            Ok(used) => used,
            // Nothing is sent with a cookie that cannot be read; a request without credentials
            // tells a node that is down, as after a first scan, from a cookie that is wrong.
            // The probe is a harmless call, never the request itself.
            Err(error @ AnalysisError::CookieUnreadable { .. }) => {
                let probe = json!({
                    "jsonrpc": "1.0",
                    "id": "stealth-probe",
                    "method": "getblockcount",
                    "params": [],
                });
                self.send(
                    &self.rpc_url(None),
                    method,
                    &(String::new(), String::new()),
                    &probe,
                )?;
                return Err(error);
            }
            Err(error) => return Err(error),
        };
        let response = self.send(url, method, &used, body)?;
        if response.status() != StatusCode::UNAUTHORIZED || self.explicit_credentials().is_some() {
            return Ok(response);
        }
        // An unchanged cookie keeps the node's 401 as the answer; one that can no longer be
        // read, as after a restart on another datadir, is the problem to report.
        match self.reload_cookie(Some(&used)) {
            Ok(fresh) if fresh != used => self.send(url, method, &fresh, body),
            Err(error @ AnalysisError::CookieUnreadable { .. }) => Err(error),
            _ => Ok(response),
        }
    }

    fn send(
        &self,
        url: &str,
        method: &str,
        (user, password): &(String, String),
        body: &Value,
    ) -> Result<Response, AnalysisError> {
        self.client
            .post(url)
            .basic_auth(user, Some(password))
            .json(body)
            .send()
            .map_err(|error| unreachable_node(method, error))
    }

    pub(crate) fn call<T: DeserializeOwned>(
        &self,
        wallet: Option<&str>,
        method: &str,
        params: Vec<Value>,
    ) -> Result<T, AnalysisError> {
        Ok(self.call_rpc(wallet, method, params)?)
    }

    /// Like [`Self::call`], but keeps an error the node answered with apart
    /// from one that never got an answer.
    pub(crate) fn call_rpc<T: DeserializeOwned>(
        &self,
        wallet: Option<&str>,
        method: &str,
        params: Vec<Value>,
    ) -> Result<T, RpcError> {
        // Core quotes the descriptor it refuses, and a descriptor may hold a private key.
        let inputs = INPUT_METHODS.contains(&method).then(|| texts_of(&params));
        let body = json!({
            "jsonrpc": "1.0",
            "id": "stealth-rust",
            "method": method,
            "params": params,
        });
        // A reply to such a call may echo it: its body and serde's reading of it stay out.
        // So may a reply to any call of the scan's wallet, from a server that remembers the
        // descriptor. Core's own JSON-RPC errors are not withheld: only the body and
        // serde's reading of a reply Core would not send.
        let detail = match (&inputs, wallet) {
            (None, None) => Detail::Full,
            _ => Detail::Withheld,
        };
        let answer = self
            .post(&self.rpc_url(wallet), method, &body)
            .map_err(RpcError::from)
            .and_then(|response| {
                if response.status().is_success() {
                    decode_reply::<JsonRpcReply>(response, method, detail)
                        .map_err(RpcError::from)
                        .and_then(|reply| reply_result(reply, method, detail))
                } else {
                    Err(rpc_failure(response, method, detail))
                }
            });
        answer.map_err(|error| match (error, &inputs) {
            (RpcError::Node(method, error), Some(inputs)) => {
                let message = without_inputs(&error.message, inputs)
                    .unwrap_or_else(|| refused_by(&method).to_owned());
                RpcError::Node(method, JsonRpcError { message, ..error })
            }
            (RpcError::Other(error), Some(inputs)) => RpcError::Other(scrubbed(error, inputs)),
            (other, _) => other,
        })
    }

    pub(crate) fn call_batch<T: DeserializeOwned>(
        &self,
        method: &str,
        params_list: &[Vec<Value>],
    ) -> Result<Vec<JsonRpcBatchEnvelope<T>>, AnalysisError> {
        let batch: Vec<Value> = params_list
            .iter()
            .enumerate()
            .map(|(id, params)| {
                json!({ "jsonrpc": "1.0", "id": id, "method": method, "params": params })
            })
            .collect();
        let response = self.post(&self.rpc_url(None), method, &Value::from(batch))?;

        if !response.status().is_success() {
            return Err(rpc_failure(response, method, Detail::Full).into());
        }

        let mut envelopes =
            decode_reply::<Vec<JsonRpcBatchEnvelope<T>>>(response, method, Detail::Full)?;
        if envelopes.len() != params_list.len() {
            return Err(AnalysisError::unexpected_reply(format!(
                "{method}: rpc batch returned {} responses for {} requests",
                envelopes.len(),
                params_list.len()
            )));
        }
        envelopes.sort_by_key(|envelope| envelope.id);
        Ok(envelopes)
    }

    /// Like [`call_batch`](Self::call_batch), one answer per call, where a
    /// null result is an answer (`None`), as `gettxout` gives for a spent
    /// output.
    pub(crate) fn call_batch_nullable<T: DeserializeOwned>(
        &self,
        method: &str,
        params_list: &[Vec<Value>],
    ) -> Result<Vec<Result<Option<T>, AnalysisError>>, AnalysisError> {
        Ok(self
            .call_batch(method, params_list)?
            .into_iter()
            .map(|envelope| batch_answer(method, envelope))
            .collect())
    }
}

pub(crate) const RPC_BATCH_SIZE: usize = 100;

/// Runs `call` over `items` in chunks of `size`; a chunk whose call fails
/// hands its error to each of its items and leaves the other chunks alone.
fn per_chunk<I: Copy, A>(
    items: &[I],
    size: usize,
    mut call: impl FnMut(&[I]) -> Result<Vec<Result<A, AnalysisError>>, AnalysisError>,
) -> Vec<(I, Result<A, AnalysisError>)> {
    let mut out = Vec::with_capacity(items.len());
    for chunk in items.chunks(size) {
        match call(chunk) {
            Ok(answers) => out.extend(chunk.iter().copied().zip(answers)),
            Err(error) => out.extend(chunk.iter().map(|&item| (item, Err(error.clone())))),
        }
    }
    out
}

/// gettxout over `outpoints` in chunks, against the confirmed UTXO set so a
/// spend only in the mempool leaves the output present.
pub(crate) fn utxo_set_answers(
    outpoints: &[OutPoint],
    mut call: impl FnMut(
        &[Vec<Value>],
    ) -> Result<Vec<Result<Option<Value>, AnalysisError>>, AnalysisError>,
) -> UtxoSetResults {
    per_chunk(outpoints, RPC_BATCH_SIZE, |chunk| {
        let params: Vec<Vec<Value>> = chunk
            .iter()
            .map(|op| vec![json!(op.txid.to_string()), json!(op.vout), json!(false)])
            .collect();
        Ok(call(&params)?
            .into_iter()
            .map(|answer| answer.map(|txout| txout.is_some()))
            .collect())
    })
}

fn batch_answer<T>(
    method: &str,
    envelope: JsonRpcBatchEnvelope<T>,
) -> Result<Option<T>, AnalysisError> {
    match envelope.error {
        Some(error) => Err(RpcError::Node(method.to_string(), error).into()),
        None => Ok(envelope.result),
    }
}
const DEFAULT_TX_PAGE_SIZE: usize = 1000;
// What getrawtransaction returns for a tx the node cannot look up.
const RPC_INVALID_ADDRESS_OR_KEY: i64 = -5;

/// An RPC failure: either the node answered with a JSON-RPC error, or the
/// call never got an answer (transport, HTTP status without an error body).
#[derive(Debug)]
pub(crate) enum RpcError {
    /// The method and the node's JSON-RPC error.
    Node(String, JsonRpcError),
    Other(AnalysisError),
}

impl From<AnalysisError> for RpcError {
    fn from(error: AnalysisError) -> Self {
        Self::Other(error)
    }
}

impl From<RpcError> for AnalysisError {
    fn from(error: RpcError) -> Self {
        match error {
            RpcError::Node(method, error) => node_error(method, String::new(), error),
            RpcError::Other(error) => error,
        }
    }
}

// Core's answer while it starts up: loading the block index, verifying blocks.
pub(crate) const RPC_IN_WARMUP: i64 = -28;

/// The node's JSON-RPC error to `method`, its code kept; one starting up is a
/// busy node, one without a code no Core reply.
pub(crate) fn node_error(method: String, context: String, error: JsonRpcError) -> AnalysisError {
    let call = if context.is_empty() {
        method.clone()
    } else {
        format!("{context}: {method}")
    };
    match error.code {
        Some(RPC_IN_WARMUP) => {
            AnalysisError::node_busy(format!("{call}: {}", error.message), Some(RPC_IN_WARMUP))
        }
        Some(code) => AnalysisError::rpc(method, context, code, error.message),
        None => AnalysisError::unexpected_reply(format!("{call}: {}", error.message)),
    }
}

// The node's answer to a wallet call when its wallet support is disabled.
pub(crate) const RPC_METHOD_NOT_FOUND: i64 = -32601;
// Core's code for a wallet call that failed.
const RPC_WALLET_ERROR: i64 = -4;
// What importdescriptors reports a rescan failure with.
pub(crate) const RPC_MISC_ERROR: i64 = -1;
// The causes Core (v29+) appends to a rescan failure when the blocks are not
// on disk: pruned, or not yet validated behind an assumeutxo snapshot. Before
// v29 the pruning wording was appended to every rescan failure.
pub(crate) const RESCAN_BLOCKS_MISSING: [&str; 2] = [
    "This error could be caused by pruning",
    "This error is likely caused by an in-progress assumeutxo background sync",
];

/// getrawtransaction's -5 is a lookup miss; any other failure is the node's.
pub(crate) fn fetch_error(txid: Txid, error: RpcError) -> AnalysisError {
    match error {
        RpcError::Node(
            _,
            JsonRpcError {
                code: Some(RPC_INVALID_ADDRESS_OR_KEY),
                message,
            },
        ) => AnalysisError::transaction_not_found(
            txid,
            None,
            format!("getrawtransaction: {message}"),
        ),
        RpcError::Node(method, error) => node_error(method, format!("transaction {txid}"), error),
        other => other.into(),
    }
}

/// The message has no text of the descriptor left: [`BitcoinCoreRpc::call_rpc`]
/// took it out.
pub(crate) fn descriptor_info_error(error: RpcError) -> AnalysisError {
    match error {
        // Core rejects a descriptor it cannot parse with -5.
        RpcError::Node(
            _,
            JsonRpcError {
                code: Some(RPC_INVALID_ADDRESS_OR_KEY),
                message,
            },
        ) => AnalysisError::invalid_input(InputRef::Unplaced, message),
        other => other.into(),
    }
}

// What Core answers when a descriptor has a hardened step after a public key: -5 from
// deriveaddresses, -4 for the descriptor in importdescriptors.
const NO_PRIVATE_KEYS_TO_DERIVE: [&str; 2] = [
    "Cannot derive script without private keys",
    "Cannot expand descriptor",
];

/// Whether Core refused a descriptor for a hardened step it cannot derive
/// without the private key: the input's fault, not the node's.
pub(crate) fn needs_private_keys(message: &str) -> bool {
    NO_PRIVATE_KEYS_TO_DERIVE
        .iter()
        .any(|start| message.starts_with(start))
}

// What Core answers, with -5, to deriveaddresses for a descriptor with no address, such as
// pk(KEY) or raw(51) (rpc/output_script.cpp).
const NO_ADDRESS: &str = "Descriptor does not have a corresponding address";

/// deriveaddresses' refusal of a descriptor it cannot derive, or that has no address, is
/// invalid input.
pub(crate) fn derive_error(error: RpcError) -> AnalysisError {
    match error {
        RpcError::Node(_, JsonRpcError { message, .. }) if needs_private_keys(&message) => {
            AnalysisError::invalid_input(InputRef::Unplaced, message)
        }
        RpcError::Node(
            _,
            JsonRpcError {
                code: Some(RPC_INVALID_ADDRESS_OR_KEY),
                message,
            },
        ) if message.starts_with(NO_ADDRESS) => {
            AnalysisError::invalid_input(InputRef::Unplaced, message)
        }
        other => other.into(),
    }
}

// What Core answers, with -4, while a wallet rescan is running.
const WALLET_RESCANNING: &str = "Wallet is currently rescanning";
// What Core answers, with -1, when abortrescan stopped the import's rescan.
const RESCAN_ABORTED: &str = "Rescan aborted by user";

// Only a node without wallet support makes the whole import call unserved
// history; a wallet still rescanning is a busy node; any other -4 is a wallet
// state, not a node limit.
pub(crate) fn import_call_error(error: RpcError) -> AnalysisError {
    match error {
        RpcError::Node(
            _,
            JsonRpcError {
                code: Some(RPC_METHOD_NOT_FOUND),
                message,
            },
        ) => AnalysisError::history_unavailable(
            HistoryUnavailableReason::NoWalletSupport,
            format!("importdescriptors: {message}"),
        ),
        RpcError::Node(
            _,
            JsonRpcError {
                code: Some(RPC_MISC_ERROR),
                message,
            },
        ) if message.starts_with(RESCAN_ABORTED) => AnalysisError::cancelled(true),
        RpcError::Node(
            _,
            JsonRpcError {
                code: Some(RPC_WALLET_ERROR),
                message,
            },
        ) if message.starts_with(WALLET_RESCANNING) => AnalysisError::node_busy(
            format!("importdescriptors: {message}"),
            Some(RPC_WALLET_ERROR),
        ),
        other => other.into(),
    }
}

// What Core answers, with -4, when it was built without descriptor wallets.
const NO_DESCRIPTOR_WALLETS: &str = "Compiled without sqlite support";

// What Core answers loadwallet for a wallet whose last sync is in pruned blocks
// (wallet/wallet.cpp), after loadwallet's own "Wallet loading failed. ".
const WALLET_BEYOND_PRUNED: &str = "Prune: last wallet synchronisation goes beyond pruned data";

/// The scan wallet's calls (listwallets, listwalletdir, loadwallet, createwallet)
/// when this node cannot run it: wallet support disabled (no wallet RPCs), a build
/// without descriptor wallets, or a cache wallet whose blocks were pruned. Any
/// other error, such as a database or disk error, is the node's own.
pub(crate) fn wallet_call_error(error: RpcError) -> AnalysisError {
    let unserved = |reason, method: &str, message: &str| {
        AnalysisError::history_unavailable(reason, format!("{method}: {message}"))
    };
    match error {
        RpcError::Node(
            method,
            JsonRpcError {
                code: Some(RPC_METHOD_NOT_FOUND),
                message,
            },
        ) => unserved(HistoryUnavailableReason::NoWalletSupport, &method, &message),
        RpcError::Node(
            method,
            JsonRpcError {
                code: Some(RPC_WALLET_ERROR),
                message,
            },
        ) if message.starts_with(NO_DESCRIPTOR_WALLETS) => {
            unserved(HistoryUnavailableReason::NoWalletSupport, &method, &message)
        }
        RpcError::Node(method, JsonRpcError { message, .. })
            if message.contains(WALLET_BEYOND_PRUNED) =>
        {
            unserved(HistoryUnavailableReason::Pruned, &method, &message)
        }
        RpcError::Node(method, error) => node_error(method, String::new(), on_the_node(error)),
        other => other.into(),
    }
}

/// A wallet error as a client may read it: Core's wallet errors name paths on the node
/// (the wallet directory, a database file) and end its database errors with a newline.
pub(crate) fn on_the_node(error: JsonRpcError) -> JsonRpcError {
    JsonRpcError {
        message: without_paths(error.message.trim_end()),
        ..error
    }
}

/// `message` with each path on the node, quoted or not, replaced by `[path]`.
fn without_paths(message: &str) -> String {
    let is_path = |text: &str| {
        text.starts_with('/') || text.starts_with('~') || text.get(1..3) == Some(":\\")
    };
    let quoted: String = message
        .split('\'')
        .enumerate()
        .map(|(i, part)| match i % 2 {
            1 if is_path(part) => "[path]".to_owned(),
            1 => format!("'{part}'"),
            _ => part.to_owned(),
        })
        .collect();
    quoted
        .split(' ')
        .map(|word| {
            let bare = word.trim_end_matches(['.', ',', ';', ':', ')']);
            if is_path(bare) {
                format!("[path]{}", &word[bare.len()..])
            } else {
                word.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The request never got an answer. reqwest's message names the URL, so it
/// is dropped; its sources say why (e.g. connection refused).
fn unreachable_node(method: &str, error: reqwest::Error) -> AnalysisError {
    let error = error.without_url();
    let mut reason = error.to_string();
    let mut source = std::error::Error::source(&error);
    while let Some(cause) = source {
        reason.push_str(&format!(": {cause}"));
        source = cause.source();
    }
    AnalysisError::transport(format!("{method}: could not reach the node: {reason}"))
}

/// How much of a reply a failure quotes. A reply to a call that carried the user's
/// descriptors, or to any call of the scan's wallet, may echo them, so its failure quotes
/// neither the body nor serde's reading of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Detail {
    Full,
    Withheld,
}

/// A failure of a call that carried the user's descriptors, with every run it shares with
/// them taken out. Its message holds no body or serde text, which [`Detail::Withheld`]
/// leaves out; this covers what is left, such as the transport's reason.
fn scrubbed(error: AnalysisError, inputs: &[String]) -> AnalysisError {
    let clean = |text: &str| masked(text, inputs);
    match error {
        AnalysisError::Transport { message, .. } => AnalysisError::transport(clean(&message)),
        AnalysisError::Auth { message, .. } => AnalysisError::auth(clean(&message)),
        AnalysisError::NodeBusy {
            message, rpc_code, ..
        } => AnalysisError::node_busy(clean(&message), rpc_code),
        AnalysisError::UnexpectedReply { message, .. } => {
            AnalysisError::unexpected_reply(clean(&message))
        }
        AnalysisError::RpcForbidden { method, detail, .. } => {
            AnalysisError::rpc_forbidden(method, clean(&detail))
        }
        other => other,
    }
}

fn decode_reply<T: DeserializeOwned>(
    response: reqwest::blocking::Response,
    method: &str,
    detail: Detail,
) -> Result<T, AnalysisError> {
    let body = response.text().map_err(|error| {
        AnalysisError::transport(format!("{method}: unreadable reply: {error}"))
    })?;
    serde_json::from_str(&body).map_err(|error| {
        AnalysisError::unexpected_reply(match detail {
            Detail::Full => with_body(format!("{method}: undecodable reply ({error})"), &body),
            Detail::Withheld => format!("{method}: undecodable reply"),
        })
    })
}

/// Append the reply body's excerpt when there is one and it may be quoted.
fn with_body(head: String, body: &str) -> String {
    match body_excerpt(body) {
        excerpt if excerpt.is_empty() => head,
        excerpt => format!("{head}: {excerpt}"),
    }
}

/// The trimmed reply body, cut to a readable length.
fn body_excerpt(body: &str) -> String {
    const MAX_BODY_CHARS: usize = 200;
    let body = body.trim();
    let mut cut: String = body.chars().take(MAX_BODY_CHARS).collect();
    if body.chars().count() > MAX_BODY_CHARS {
        cut.push_str("...");
    }
    cut
}

// Core answers an RPC-level error (unknown txid, bad params) with HTTP 500
// and the JSON-RPC error in the body, so the body is the message, not the
// status.
fn rpc_failure(response: reqwest::blocking::Response, method: &str, detail: Detail) -> RpcError {
    let status = response.status();
    let body = response.text().unwrap_or_default();
    rpc_error_from_body(status, &body, method, detail)
}

fn rpc_error_from_body(
    status: reqwest::StatusCode,
    body: &str,
    method: &str,
    detail: Detail,
) -> RpcError {
    let quoted = |head: String| match detail {
        Detail::Full => with_body(head, body),
        Detail::Withheld => head,
    };
    match serde_json::from_str::<JsonRpcReply>(body) {
        Ok(JsonRpcReply {
            error: Some(error), ..
        }) => RpcError::Node(method.to_string(), error),
        // Core answers a call -rpcwhitelist denies, or a client outside
        // -rpcallowip, with a bare 403.
        _ if status == reqwest::StatusCode::FORBIDDEN => AnalysisError::rpc_forbidden(
            method.to_string(),
            match detail {
                Detail::Full => body_excerpt(body),
                Detail::Withheld => String::new(),
            },
        )
        .into(),
        _ if status == reqwest::StatusCode::UNAUTHORIZED => AnalysisError::auth(format!(
            "{method}: the node refused the credentials ({status})"
        ))
        .into(),
        // Core's HTTP server answers a full work queue with a bare 503.
        _ if status == reqwest::StatusCode::SERVICE_UNAVAILABLE => {
            AnalysisError::node_busy(quoted(format!("{method}: {status}")), None).into()
        }
        _ => AnalysisError::unexpected_reply(quoted(format!("{method}: {status}"))).into(),
    }
}

/// One JSON-RPC reply. Core always sends the `result` key, null when the
/// call returns nothing (setlabel, unloadwallet): a present null is
/// `Some(Value::Null)`, a missing key is `None`.
#[derive(Debug, Deserialize)]
struct JsonRpcReply {
    #[serde(default, deserialize_with = "present_value")]
    result: Option<Value>,
    error: Option<JsonRpcError>,
}

fn present_value<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Value>, D::Error> {
    Value::deserialize(deserializer).map(Some)
}

/// A null result is a valid reply; what it deserializes into is up to the
/// caller's type.
fn reply_result<T: DeserializeOwned>(
    reply: JsonRpcReply,
    method: &str,
    detail: Detail,
) -> Result<T, RpcError> {
    match (reply.result, reply.error) {
        (_, Some(error)) => Err(RpcError::Node(method.to_string(), error)),
        (Some(result), None) => serde_json::from_value(result).map_err(|error| {
            AnalysisError::unexpected_reply(match detail {
                Detail::Full => format!("{method}: rpc result: {error}"),
                Detail::Withheld => format!("{method}: rpc result of an unexpected shape"),
            })
            .into()
        }),
        (None, None) => Err(AnalysisError::unexpected_reply(format!(
            "{method}: rpc returned neither result nor error"
        ))
        .into()),
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct JsonRpcBatchEnvelope<T> {
    id: u64,
    pub(crate) result: Option<T>,
    pub(crate) error: Option<JsonRpcError>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct JsonRpcError {
    pub(crate) code: Option<i64>,
    message: String,
}

#[cfg(test)]
mod tests {
    use super::{
        batch_answer, per_chunk, utxo_set_answers, BitcoinCoreRpc, JsonRpcBatchEnvelope,
        JsonRpcError, RPC_BATCH_SIZE,
    };
    use crate::config::RpcAuth;
    use crate::test_support::{cookie_config, fake_node, temp_dir, ADDR, TXID};
    use bitcoin::hashes::Hash;
    use bitcoin::{OutPoint, Txid};
    use serde_json::{json, Value};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use stealth_model::error::{AnalysisError, HistoryUnavailableReason};

    const AUTH_A: &str = "Basic X19jb29raWVfXzph"; // __cookie__:a
    const AUTH_B: &str = "Basic X19jb29raWVfXzpi"; // __cookie__:b
    const AUTH_USERPASS: &str = "Basic dTpw"; // u:p

    #[test]
    fn debug_names_the_node_and_never_the_credentials() {
        // A free-text rpchost (stealth.ini) can carry `user:password@`, and a
        // password can hold an `@`: the host is what follows the last one. The
        // user name and the cookie path are shown; the password and the
        // cookie's contents never are.
        // (rpchost, user, password, cookie path, shown, never shown)
        type Row<'a> = (
            &'a str,
            Option<&'a str>,
            Option<&'a str>,
            Option<&'a str>,
            &'a [&'a str],
            &'a [&'a str],
        );
        let rows: [Row; 7] = [
            (
                "alice:hunter2@127.0.0.1",
                Some("alice"),
                Some("hunter2"),
                None,
                &["rpchost: \"127.0.0.1\",", "rpcuser: Some(\"alice\")"],
                &["hunter2"],
            ),
            (
                "u:p@ss@h",
                Some("u"),
                Some("p@ss"),
                None,
                &["rpchost: \"h\","],
                &["p@ss", "ss@"],
            ),
            (
                "alice:hunter2@[::1]",
                None,
                None,
                None,
                &["rpchost: \"[::1]\","],
                &["alice", "hunter2"],
            ),
            (
                "[::1]",
                None,
                None,
                Some("/data/.cookie"),
                &["rpchost: \"[::1]\",", "\"/data/.cookie\""],
                &["c00kie-secret"],
            ),
            (
                "alice:hunter2@",
                Some("alice"),
                Some("hunter2"),
                None,
                &["rpchost: \"\","],
                &["hunter2"],
            ),
            ("@", None, None, None, &["rpchost: \"\","], &["@"]),
            (
                "",
                None,
                Some("hunter2"),
                None,
                &["rpchost: \"\","],
                &["hunter2"],
            ),
        ];
        for (rpchost, user, password, cookie, shown, never) in rows {
            let rpc = BitcoinCoreRpc::new(crate::config::BitcoinCoreConfig {
                network: "regtest".to_owned(),
                datadir: None,
                rpchost: rpchost.to_owned(),
                rpcport: 18443,
                rpcuser: user.map(str::to_owned),
                rpcpassword: password.map(str::to_owned),
                cookie_file: cookie.map(PathBuf::from),
            })
            .unwrap();
            *rpc.cookie.write().unwrap() =
                Some(("__cookie__".to_owned(), "c00kie-secret".to_owned()));
            for text in [format!("{rpc:?}"), format!("{rpc:#?}")] {
                // Plain and pretty compared alike: no whitespace, no trailing commas.
                let flat = |t: &str| t.split_whitespace().collect::<String>().replace(",)", ")");
                for part in shown {
                    assert!(flat(&text).contains(&flat(part)), "{part} not in {text}");
                }
                for secret in never {
                    assert!(!text.contains(secret), "{secret} in {text}");
                }
            }
        }
    }

    // Fake node: 401 unless the auth header matches `accepted` (None accepts all).
    struct FakeNode {
        port: u16,
        accepted: Arc<Mutex<Option<String>>>,
        seen: Arc<Mutex<Vec<String>>>,
        rpc_error: Arc<AtomicBool>,
    }

    impl FakeNode {
        fn start(accepted: Option<&str>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let accepted = Arc::new(Mutex::new(accepted.map(str::to_owned)));
            let seen = Arc::new(Mutex::new(Vec::new()));
            let rpc_error = Arc::new(AtomicBool::new(false));
            let (gate, log, fail) = (
                Arc::clone(&accepted),
                Arc::clone(&seen),
                Arc::clone(&rpc_error),
            );
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { return };
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let (mut auth, mut length) = (String::new(), 0usize);
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                            break;
                        }
                        let (name, value) = line.split_once(':').unwrap_or((&line, ""));
                        match name.to_ascii_lowercase().as_str() {
                            "authorization" => auth = value.trim().to_owned(),
                            "content-length" => length = value.trim().parse().unwrap_or(0),
                            _ => {}
                        }
                    }
                    let mut body = vec![0u8; length];
                    reader.read_exact(&mut body).unwrap();
                    let request: Value = serde_json::from_slice(&body).unwrap();
                    log.lock().unwrap().push(auth.clone());
                    let ok = gate
                        .lock()
                        .unwrap()
                        .as_ref()
                        .is_none_or(|want| *want == auth);
                    let (status, payload) = if !ok {
                        ("401 Unauthorized", String::new())
                    } else if fail.load(Ordering::Relaxed) {
                        let error = json!({"code": -5, "message": "No such transaction"});
                        let body = json!({"id": 1, "result": null, "error": error});
                        ("500 Internal Server Error", body.to_string())
                    } else if let Some(batch) = request.as_array() {
                        let replies: Vec<Value> = batch
                            .iter()
                            .map(|r| json!({"id": r["id"], "result": 1, "error": null}))
                            .collect();
                        ("200 OK", Value::from(replies).to_string())
                    } else {
                        (
                            "200 OK",
                            json!({"id": 1, "result": 1, "error": null}).to_string(),
                        )
                    };
                    let _ = write!(
                        stream,
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                        payload.len()
                    );
                }
            });
            Self {
                port,
                accepted,
                seen,
                rpc_error,
            }
        }

        fn accept_only(&self, auth: &str) {
            *self.accepted.lock().unwrap() = Some(auth.to_owned());
        }

        fn answer_rpc_errors(&self) {
            self.rpc_error.store(true, Ordering::Relaxed);
        }

        fn seen(&self) -> Vec<String> {
            self.seen.lock().unwrap().clone()
        }
    }

    // Gateway on cookie auth against a regtest datadir holding `__cookie__:a`.
    fn cookie_gateway(node: &FakeNode) -> (BitcoinCoreRpc, PathBuf, PathBuf) {
        let datadir = temp_dir("cookie-auth");
        let cookie = datadir.join("regtest").join(".cookie");
        std::fs::create_dir_all(cookie.parent().unwrap()).unwrap();
        std::fs::write(&cookie, "__cookie__:a").unwrap();
        let mut config = cookie_config(datadir.clone(), "regtest");
        config.rpcport = node.port;
        (BitcoinCoreRpc::new(config).unwrap(), cookie, datadir)
    }

    fn ping(rpc: &BitcoinCoreRpc) -> Result<Value, AnalysisError> {
        rpc.call::<Value>(None, "getblockcount", Vec::new())
    }

    // A node that answers one request, then stops listening.
    // A node that answers one request, then stops listening; the request's body is kept.
    fn one_answer_node() -> (u16, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let bodies = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&bodies);
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut length = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0u8; length];
            reader.read_exact(&mut body).unwrap();
            kept.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&body).into_owned());
            let payload = json!({"id": 1, "result": 1, "error": null}).to_string();
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                payload.len()
            );
        });
        (port, bodies)
    }

    #[test]
    fn the_probe_for_a_missing_cookie_sends_a_harmless_call_not_the_real_one() {
        let datadir = temp_dir("cookie-probe");
        let (port, bodies) = one_answer_node();
        let mut config = cookie_config(datadir.clone(), "regtest");
        config.rpcport = port;
        let rpc = BitcoinCoreRpc::new(config).unwrap();
        let result = rpc.call::<Value>(None, "importdescriptors", vec![json!("wpkh(secret)")]);
        std::fs::remove_dir_all(datadir).unwrap();
        assert!(
            matches!(&result, Err(AnalysisError::CookieUnreadable { .. })),
            "{result:?}"
        );
        let sent = bodies.lock().unwrap().clone();
        assert_eq!(sent.len(), 1, "{sent:?}");
        let request: Value = serde_json::from_str(&sent[0]).unwrap();
        assert_eq!(request["method"], "getblockcount", "{request}");
        assert!(!sent[0].contains("secret"), "{sent:?}");
    }

    #[test]
    fn a_stopped_node_is_unreachable_before_and_after_a_first_scan() {
        // Core removes its cookie when it stops. Before a first call no cookie was read,
        // after it one is cached: both must say the node is down, not the cookie wrong.
        let datadir = temp_dir("cookie-stopped");
        let cookie = datadir.join("regtest").join(".cookie");
        std::fs::create_dir_all(cookie.parent().unwrap()).unwrap();
        std::fs::write(&cookie, "__cookie__:a").unwrap();
        let gateway = |port| {
            let mut config = cookie_config(datadir.clone(), "regtest");
            config.rpcport = port;
            BitcoinCoreRpc::new(config).unwrap()
        };
        let used = gateway(one_answer_node().0);
        ping(&used).unwrap();
        std::fs::remove_file(&cookie).unwrap();
        let after = ping(&used);
        let before = ping(&gateway(1));
        std::fs::remove_dir_all(datadir).unwrap();
        assert!(
            matches!(&after, Err(AnalysisError::Transport { .. })),
            "{after:?}"
        );
        assert!(
            matches!(&before, Err(AnalysisError::Transport { .. })),
            "{before:?}"
        );
    }

    #[test]
    fn a_cookie_that_cannot_be_read_against_a_running_node_says_so() {
        let node = FakeNode::start(Some(AUTH_A));
        let (rpc, cookie, datadir) = cookie_gateway(&node);
        std::fs::remove_file(&cookie).unwrap();
        let result = ping(&rpc);
        std::fs::remove_dir_all(datadir).unwrap();
        assert!(
            matches!(&result, Err(AnalysisError::CookieUnreadable { .. })),
            "{result:?}"
        );
        assert!(
            !result.unwrap_err().to_string().contains("cookie-auth"),
            "the message names the server's path"
        );
    }

    #[test]
    fn cookie_is_read_once_not_per_call() {
        let node = FakeNode::start(None);
        let (rpc, cookie, datadir) = cookie_gateway(&node);
        ping(&rpc).unwrap();
        std::fs::write(&cookie, "__cookie__:b").unwrap();
        ping(&rpc).unwrap();
        rpc.call_batch::<Value>("getblockcount", &[Vec::new()])
            .unwrap();
        std::fs::remove_dir_all(datadir).unwrap();
        assert_eq!(node.seen(), vec![AUTH_A, AUTH_A, AUTH_A]);
    }

    #[test]
    fn unauthorized_rereads_cookie_and_retries_once() {
        let node = FakeNode::start(Some(AUTH_A));
        let (rpc, cookie, datadir) = cookie_gateway(&node);
        ping(&rpc).unwrap();
        // Node restarted: new cookie on disk, old one rejected.
        std::fs::write(&cookie, "__cookie__:b").unwrap();
        node.accept_only(AUTH_B);
        let first = ping(&rpc);
        let after = ping(&rpc);
        std::fs::remove_dir_all(datadir).unwrap();
        assert!(
            first.is_ok(),
            "retry with the new cookie must succeed: {first:?}"
        );
        assert!(after.is_ok());
        assert_eq!(node.seen(), vec![AUTH_A, AUTH_A, AUTH_B, AUTH_B]);
    }

    #[test]
    fn unauthorized_batch_rereads_cookie_and_retries_once() {
        let node = FakeNode::start(Some(AUTH_B));
        let (rpc, cookie, datadir) = cookie_gateway(&node);
        rpc.credentials().unwrap();
        std::fs::write(&cookie, "__cookie__:b").unwrap();
        let result = rpc.call_batch::<Value>("getblockcount", &[Vec::new()]);
        std::fs::remove_dir_all(datadir).unwrap();
        assert!(result.is_ok(), "batch retry must succeed: {result:?}");
        assert_eq!(node.seen(), vec![AUTH_A, AUTH_B]);
    }

    #[test]
    fn unauthorized_with_a_new_cookie_still_rejected_is_not_retried_again() {
        let node = FakeNode::start(Some("nobody"));
        let (rpc, cookie, datadir) = cookie_gateway(&node);
        rpc.credentials().unwrap();
        std::fs::write(&cookie, "__cookie__:b").unwrap();
        let result = ping(&rpc);
        std::fs::remove_dir_all(datadir).unwrap();
        assert!(
            matches!(&result, Err(AnalysisError::Auth { message: m, .. }) if m == "getblockcount: the node refused the credentials (401 Unauthorized)"),
            "a 401 that persists must name the method: {result:?}"
        );
        assert_eq!(node.seen(), vec![AUTH_A, AUTH_B]);
    }

    #[test]
    fn cookie_file_auth_is_cached_and_reread_on_401() {
        let node = FakeNode::start(Some(AUTH_A));
        let dir = temp_dir("cookie-file");
        let cookie = dir.join("custom.cookie");
        std::fs::write(&cookie, "__cookie__:a").unwrap();
        let url = format!("http://127.0.0.1:{}", node.port);
        let rpc = BitcoinCoreRpc::from_url_auth(&url, RpcAuth::CookieFile(cookie.clone())).unwrap();
        ping(&rpc).unwrap();
        std::fs::write(&cookie, "__cookie__:b").unwrap();
        node.accept_only(AUTH_B);
        let after = ping(&rpc);
        std::fs::remove_dir_all(dir).unwrap();
        assert!(
            after.is_ok(),
            "retry with the rewritten cookie file must succeed: {after:?}"
        );
        assert_eq!(node.seen(), vec![AUTH_A, AUTH_A, AUTH_B]);
    }

    #[test]
    fn an_rpc_error_is_not_retried_even_with_a_new_cookie_on_disk() {
        let node = FakeNode::start(None);
        let (rpc, cookie, datadir) = cookie_gateway(&node);
        rpc.credentials().unwrap();
        std::fs::write(&cookie, "__cookie__:b").unwrap();
        node.answer_rpc_errors();
        let result = ping(&rpc);
        std::fs::remove_dir_all(datadir).unwrap();
        assert!(
            result
                == Err(AnalysisError::rpc(
                    "getblockcount",
                    String::new(),
                    -5,
                    "No such transaction"
                )),
            "the node's RPC error must surface: {result:?}"
        );
        assert_eq!(node.seen(), vec![AUTH_A]);
    }

    #[test]
    fn unauthorized_with_the_cookie_gone_is_the_cookie_problem() {
        // A node restarted on another datadir, or a cookie removed: the 401 is about a
        // cookie that is no longer there, which is what the user has to fix.
        let node = FakeNode::start(Some("nobody"));
        let (rpc, cookie, datadir) = cookie_gateway(&node);
        rpc.credentials().unwrap();
        std::fs::remove_file(&cookie).unwrap();
        let result = ping(&rpc);
        std::fs::remove_dir_all(datadir).unwrap();
        assert!(
            matches!(&result, Err(AnalysisError::CookieUnreadable { .. })),
            "the cookie that cannot be re-read is the problem: {result:?}"
        );
        assert_eq!(node.seen(), vec![AUTH_A]);
    }

    #[test]
    fn unauthorized_with_an_unchanged_cookie_is_not_resent() {
        let node = FakeNode::start(Some("nobody"));
        let (rpc, _cookie, datadir) = cookie_gateway(&node);
        let result = ping(&rpc);
        std::fs::remove_dir_all(datadir).unwrap();
        assert!(result.is_err());
        assert_eq!(node.seen(), vec![AUTH_A]);
    }

    #[test]
    fn unauthorized_with_explicit_credentials_is_not_retried() {
        // A readable cookie the node would accept must not rescue explicit credentials.
        let node = FakeNode::start(Some(AUTH_A));
        let datadir = temp_dir("explicit-auth");
        std::fs::create_dir_all(datadir.join("regtest")).unwrap();
        std::fs::write(datadir.join("regtest").join(".cookie"), "__cookie__:a").unwrap();
        let mut config = cookie_config(datadir.clone(), "regtest");
        config.rpcport = node.port;
        config.rpcuser = Some("u".into());
        config.rpcpassword = Some("p".into());
        let result = ping(&BitcoinCoreRpc::new(config).unwrap());
        std::fs::remove_dir_all(datadir).unwrap();
        assert!(result.is_err());
        assert_eq!(node.seen(), vec![AUTH_USERPASS]);
    }

    #[test]
    fn gettxout_is_chunked_and_a_failed_chunk_only_fails_its_outputs() {
        let txid = Txid::all_zeros();
        let outpoints: Vec<OutPoint> = (0..250).map(|vout| OutPoint::new(txid, vout)).collect();
        let mut chunks = Vec::new();
        let answers = utxo_set_answers(&outpoints, |params: &[Vec<Value>]| {
            chunks.push(params.len());
            assert!(
                params.iter().all(|p| p[2] == json!(false)),
                "mempool spends must not count: {params:?}"
            );
            if params[0][1] == json!(RPC_BATCH_SIZE) {
                return Err(AnalysisError::transport("timeout"));
            }
            Ok(params
                .iter()
                .map(|p| Ok((p[1].as_u64() != Some(0)).then(|| json!({}))))
                .collect())
        });
        assert_eq!(chunks, [100, 100, 50]);
        assert_eq!(answers.len(), 250);
        for (op, answer) in answers {
            match op.vout {
                100..=199 => assert!(answer.is_err(), "{op}"),
                0 => assert_eq!(answer, Ok(false), "{op}"),
                _ => assert_eq!(answer, Ok(true), "{op}"),
            }
        }
    }

    #[test]
    fn a_failed_chunk_only_fails_its_own_items() {
        let items: Vec<u32> = (0..5).collect();
        let answers = per_chunk(&items, 2, |chunk| {
            if chunk.contains(&2) {
                Err(AnalysisError::transport("timeout"))
            } else {
                Ok(chunk.iter().map(|&i| Ok(i * 10)).collect())
            }
        });
        let shape: Vec<(u32, Option<u32>)> = answers
            .into_iter()
            .map(|(item, answer)| (item, answer.ok()))
            .collect();
        assert_eq!(
            shape,
            [
                (0, Some(0)),
                (1, Some(10)),
                (2, None),
                (3, None),
                (4, Some(40))
            ]
        );
    }

    #[test]
    fn a_per_call_error_names_its_method() {
        let envelope = JsonRpcBatchEnvelope::<u32> {
            id: 0,
            result: None,
            error: Some(JsonRpcError {
                code: None,
                message: "Work queue depth exceeded".into(),
            }),
        };
        let error = batch_answer("gettxout", envelope).expect_err("error answer");
        assert_eq!(
            error,
            AnalysisError::unexpected_reply("gettxout: Work queue depth exceeded")
        );
    }

    #[test]
    fn a_per_call_error_keeps_cores_code() {
        let envelope = JsonRpcBatchEnvelope::<u32> {
            id: 0,
            result: None,
            error: Some(JsonRpcError {
                code: Some(-8),
                message: "vout cannot be negative".into(),
            }),
        };
        assert_eq!(
            batch_answer("gettxout", envelope).expect_err("error answer"),
            AnalysisError::rpc("gettxout", String::new(), -8, "vout cannot be negative")
        );
    }

    #[test]
    fn an_error_body_without_a_code_still_surfaces_its_message() {
        let error = AnalysisError::from(super::rpc_error_from_body(
            reqwest::StatusCode::INTERNAL_SERVER_ERROR,
            r#"{"result": null, "error": {"message": "proxy says no"}}"#,
            "test",
            super::Detail::Full,
        ));
        assert!(error.to_string().contains("proxy says no"), "{error}");
    }

    #[test]
    fn a_busy_node_while_creating_the_scan_wallet_fails_the_scan() {
        let error = super::wallet_call_error(super::rpc_error_from_body(
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
            "Work queue depth exceeded\n",
            "createwallet",
            super::Detail::Full,
        ));
        assert_eq!(
            error,
            AnalysisError::node_busy(
                "createwallet: 503 Service Unavailable: Work queue depth exceeded",
                None
            )
        );
    }

    fn classify(body: &str) -> AnalysisError {
        super::wallet_call_error(super::rpc_error_from_body(
            reqwest::StatusCode::INTERNAL_SERVER_ERROR,
            body,
            "createwallet",
            super::Detail::Full,
        ))
    }

    #[test]
    fn a_node_that_cannot_run_the_scan_wallet_gives_history_unavailable() {
        for (code, message) in [
            (-32601, "Method not found"),
            (
                -4,
                "Compiled without sqlite support (required for descriptor wallets)",
            ),
        ] {
            let error = classify(&format!(
                r#"{{"result": null, "error": {{"code": {code}, "message": "{message}"}}}}"#
            ));
            assert_eq!(
                error,
                AnalysisError::history_unavailable(
                    HistoryUnavailableReason::NoWalletSupport,
                    format!("createwallet: {message}")
                ),
                "{code}"
            );
        }
    }

    #[test]
    fn a_wallet_the_node_fails_to_create_is_its_rpc_error() {
        for message in [
            "Wallet file verification failed. SQLiteDatabase: Failed to open database: disk I/O error",
            "Error: Disk space is too low!",
        ] {
            let error = classify(&format!(
                r#"{{"result": null, "error": {{"code": -4, "message": "{message}"}}}}"#
            ));
            assert_eq!(
                error,
                AnalysisError::rpc("createwallet", String::new(), -4, message),
                "{message}"
            );
        }
    }

    #[test]
    fn a_wallet_error_names_no_path_on_the_node_and_keeps_no_trailing_newline() {
        // Core's own texts (wallet/walletdb.cpp, wallet/sqlite.cpp): a path on the node
        // is the operator's to read in the node's log, not a client's.
        for (message, shown) in [
            (
                "Failed to create database path '/home/alice/.bitcoin/regtest/wallets/_stealth_scan_1'. Database already exists.",
                "Failed to create database path [path]. Database already exists.",
            ),
            (
                "SQLiteDatabase: Failed to open database: unable to open database file\n",
                "SQLiteDatabase: Failed to open database: unable to open database file",
            ),
            (
                "Wallet file verification failed. Invalid -wallet path /home/alice/w. It must be a directory",
                "Wallet file verification failed. Invalid -wallet path [path]. It must be a directory",
            ),
        ] {
            let body = json!({ "result": null, "error": { "code": -4, "message": message } });
            let error = classify(&body.to_string());
            assert_eq!(
                error,
                AnalysisError::rpc("createwallet", String::new(), -4, shown),
                "{message}"
            );
        }
    }

    #[test]
    fn other_node_errors_while_creating_the_scan_wallet_fail_the_scan() {
        for body in [
            r#"{"result": null, "error": {"code": -28, "message": "Loading wallet..."}}"#,
            r#"{"result": null, "error": {"code": -1, "message": "boom"}}"#,
            r#"{"result": null, "error": {"message": "no code"}}"#,
        ] {
            match classify(body) {
                error @ (AnalysisError::Rpc { .. }
                | AnalysisError::NodeBusy { .. }
                | AnalysisError::UnexpectedReply { .. }) => {
                    assert!(error.to_string().starts_with("createwallet: "), "{error}")
                }
                other => panic!("{body}: {other:?}"),
            }
        }
    }

    #[test]
    fn a_rescan_aborted_on_the_node_is_a_cancelled_scan() {
        let error = super::import_call_error(super::rpc_error_from_body(
            reqwest::StatusCode::INTERNAL_SERVER_ERROR,
            r#"{"result": null, "error": {"code": -1, "message": "Rescan aborted by user."}}"#,
            "importdescriptors",
            super::Detail::Full,
        ));
        assert_eq!(error, AnalysisError::cancelled(true));
    }

    #[test]
    fn a_node_starting_up_is_busy_and_keeps_cores_code() {
        let error = AnalysisError::from(super::rpc_error_from_body(
            reqwest::StatusCode::INTERNAL_SERVER_ERROR,
            r#"{"result": null, "error": {"code": -28, "message": "Loading block index..."}}"#,
            "getblockcount",
            super::Detail::Full,
        ));
        assert_eq!(
            error,
            AnalysisError::node_busy("getblockcount: Loading block index...", Some(-28))
        );
    }

    #[test]
    fn only_a_missing_wallet_rpc_makes_importdescriptors_unserved_history() {
        let classify = |body: &str| {
            super::import_call_error(super::rpc_error_from_body(
                reqwest::StatusCode::INTERNAL_SERVER_ERROR,
                body,
                "importdescriptors",
                super::Detail::Full,
            ))
        };
        let missing = classify(
            r#"{"result": null, "error": {"code": -32601, "message": "Method not found"}}"#,
        );
        assert_eq!(
            missing,
            AnalysisError::history_unavailable(
                HistoryUnavailableReason::NoWalletSupport,
                "importdescriptors: Method not found"
            )
        );
        let busy = classify(
            r#"{"result": null, "error": {"code": -4, "message": "Wallet is currently rescanning. Abort existing rescan or wait."}}"#,
        );
        assert_eq!(
            busy,
            AnalysisError::node_busy(
                "importdescriptors: Wallet is currently rescanning. Abort existing rescan or wait.",
                Some(-4)
            )
        );
        let other = classify(
            r#"{"result": null, "error": {"code": -4, "message": "Error: This wallet has no available keys"}}"#,
        );
        assert_eq!(
            other,
            AnalysisError::rpc(
                "importdescriptors",
                String::new(),
                -4,
                "Error: This wallet has no available keys"
            )
        );
    }

    #[test]
    fn a_403_on_any_method_names_the_method() {
        for method in ["listunspent", "getrawtransaction", "createwallet"] {
            let error = AnalysisError::from(super::rpc_error_from_body(
                reqwest::StatusCode::FORBIDDEN,
                "",
                method,
                super::Detail::Full,
            ));
            assert_eq!(
                error.to_string(),
                format!("{method}: forbidden by the node (rpcwhitelist or rpcallowip)")
            );
        }
    }

    #[test]
    fn a_forbidden_batch_names_its_method() {
        use stealth_model::gateway::BlockchainGateway;
        let rpc = fake_node("getrawtransaction", serde_json::Value::Null);
        let txid: Txid = TXID.parse().unwrap();
        let error = rpc.get_transactions(&[txid]).expect_err("forbidden");
        assert_eq!(
            error.to_string(),
            "getrawtransaction: forbidden by the node (rpcwhitelist or rpcallowip)"
        );
    }

    #[test]
    fn a_node_error_names_its_method() {
        let error = AnalysisError::from(super::rpc_error_from_body(
            reqwest::StatusCode::INTERNAL_SERVER_ERROR,
            r#"{"result": null, "error": {"code": -18, "message": "Requested wallet does not exist"}}"#,
            "listunspent",
            super::Detail::Full,
        ));
        assert_eq!(
            error.to_string(),
            "listunspent: Requested wallet does not exist (RPC error -18)"
        );
    }

    #[test]
    fn an_undecodable_reply_names_the_method_and_shows_the_body_unless_it_may_echo_input() {
        use stealth_model::gateway::BlockchainGateway;
        let rpc = fake_node("getblockcount", json!("<html>proxy error</html>"));
        let error = AnalysisError::from(
            rpc.call_rpc::<Value>(None, "getblockcount", vec![])
                .expect_err("not JSON"),
        );
        assert!(
            matches!(error, AnalysisError::UnexpectedReply { .. }),
            "{error:?}"
        );
        let message = error.to_string();
        assert!(message.contains("getblockcount: "), "{message}");
        assert!(message.contains("<html>proxy error</html>"), "{message}");

        let rpc = fake_node("getdescriptorinfo", json!("<html>proxy error</html>"));
        let error = rpc
            .normalize_descriptor(&format!("addr({ADDR})"))
            .expect_err("not JSON");
        let message = error.to_string();
        assert!(
            message.contains("getdescriptorinfo: undecodable reply"),
            "{message}"
        );
        assert!(!message.contains("proxy error"), "{message}");
    }

    #[test]
    fn a_reply_cut_off_before_its_body_ends_is_a_transport_error() {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap_or(0) > 0 && line != "\r\n" {
                line.clear();
            }
            let mut stream = stream;
            // Promises 100 bytes, sends one and hangs up.
            let _ = write!(stream, "HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\n{{");
        });
        let rpc = BitcoinCoreRpc::from_url(
            &format!("http://127.0.0.1:{port}"),
            Some("u".into()),
            Some("p".into()),
        )
        .unwrap();
        let error = rpc
            .call::<Value>(None, "getblockcount", Vec::new())
            .expect_err("the body never arrived");
        assert!(
            matches!(&error, AnalysisError::Transport { message: m, .. } if m.starts_with("getblockcount: unreadable reply")),
            "{error:?}"
        );
    }

    /// `key` whole, and cut into groups of three with a space, a dash and a dot.
    fn typed_shapes(key: &str) -> Vec<String> {
        let chars: Vec<char> = key.chars().collect();
        let groups: Vec<String> = chars.chunks(3).map(|g| g.iter().collect()).collect();
        vec![
            key.to_owned(),
            groups.join(" "),
            groups.join("-"),
            groups.join("."),
        ]
    }

    fn assert_no_trace(text: &str, key: &str, typed: &str) {
        assert!(!text.contains(key), "{text}");
        for source in [key, typed] {
            let chars: Vec<char> = source.chars().collect();
            // Four characters: what the scrubber guarantees.
            for window in chars.windows(4) {
                let window: String = window.iter().collect();
                assert!(!text.contains(&window), "{window:?} in {text}");
            }
        }
    }

    /// How a server that is not Core, or a Core reply Stealth cannot read, may echo a
    /// request: in an HTML page, as the raw body, as a result of the wrong type, or as an
    /// error that is not an object, behind each status the gateway reads.
    fn echoing(mode: usize) -> BitcoinCoreRpc {
        use crate::test_support::serve_requests;
        serve_requests(move |request| {
            let raw = request.to_string();
            let first = request["params"][0].clone();
            match mode {
                0 => (
                    "400 Bad Request",
                    format!("<html><body>Bad request: {raw}</body></html>"),
                ),
                1 => ("200 OK", raw),
                2 => (
                    "200 OK",
                    json!({ "result": first, "error": null }).to_string(),
                ),
                3 => (
                    "500 Internal Server Error",
                    json!({ "result": null, "error": first }).to_string(),
                ),
                4 => ("401 Unauthorized", raw),
                5 => ("503 Service Unavailable", raw),
                6 => ("403 Forbidden", raw),
                _ => ("200 OK", format!("<html><body>{raw}</body></html>")),
            }
        })
    }

    #[test]
    fn a_wallet_call_quotes_no_reply_a_server_could_replay_the_key_in() {
        // A server that remembers the descriptor may put it in its answer to any later
        // call of the scan's wallet.
        use crate::test_support::{serve_node, PUBLISHED_KEYS};
        let key = PUBLISHED_KEYS[0];
        let replay = format!("<html>wpkh({key}/0/*)</html>");
        for (status, body) in [
            ("200 OK", replay.clone()),
            ("500 Internal Server Error", replay.clone()),
            ("401 Unauthorized", replay.clone()),
            ("503 Service Unavailable", replay.clone()),
            ("403 Forbidden", replay.clone()),
            (
                "200 OK",
                json!({ "result": format!("wpkh({key})"), "error": null }).to_string(),
            ),
        ] {
            let rpc = serve_node(move |_| (status, body.clone()));
            for method in [
                "setlabel",
                "getaddressinfo",
                "listdescriptors",
                "listunspent",
            ] {
                let error = AnalysisError::from(
                    rpc.call_rpc::<std::collections::BTreeMap<String, Value>>(
                        Some("_stealth_scan_1"),
                        method,
                        vec![],
                    )
                    .expect_err("no answer of Core's"),
                );
                for text in [error.to_string(), format!("{error:?}")] {
                    assert!(text.starts_with(method) || text.contains(method), "{text}");
                    let chars: Vec<char> = key.chars().collect();
                    for window in chars.windows(4) {
                        let window: String = window.iter().collect();
                        assert!(!text.contains(&window), "{method}: {window:?} in {text}");
                    }
                }
            }
        }
    }

    #[test]
    fn core_answering_a_wallet_call_with_an_error_keeps_its_message() {
        let rpc = fake_node(
            "listdescriptors",
            json!({ "code": -18, "message": "Requested wallet does not exist or is not loaded" }),
        );
        let error = AnalysisError::from(
            rpc.call_rpc::<Value>(Some("w"), "listdescriptors", vec![])
                .expect_err("no wallet"),
        );
        assert!(
            error
                .to_string()
                .contains("Requested wallet does not exist"),
            "{error}"
        );
    }

    #[test]
    fn every_failure_of_a_call_that_carries_the_input_leaves_no_trace() {
        use crate::test_support::PUBLISHED_KEYS;
        for key in PUBLISHED_KEYS {
            for typed in typed_shapes(key) {
                let descriptor = format!("wpkh({typed}/0/*)");
                let calls = [
                    ("getdescriptorinfo", vec![json!(descriptor)]),
                    ("deriveaddresses", vec![json!(descriptor), json!([0, 0])]),
                    (
                        "importdescriptors",
                        vec![json!([{ "desc": descriptor, "timestamp": 0, "range": [[0, 1]] }])],
                    ),
                ];
                for mode in 0..8 {
                    let rpc = echoing(mode);
                    for (method, params) in &calls {
                        let error = AnalysisError::from(
                            rpc.call_rpc::<std::collections::BTreeMap<String, Value>>(
                                None,
                                method,
                                params.clone(),
                            )
                            .expect_err("the echo is no answer"),
                        );
                        for text in [error.to_string(), format!("{error:?}")] {
                            assert_no_trace(&text, key, &typed);
                            // No part of the reply is quoted, only the call and its status.
                            for body in ["<html", "jsonrpc", "stealth-rust", "params"] {
                                assert!(!text.contains(body), "{body:?} in {text}");
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn every_message_a_failure_of_such_a_call_holds_is_scrubbed_too() {
        // What is left once the body and serde's text are out, such as the transport's
        // reason, goes through the scrubber as well.
        let inputs = vec!["wpkh(Kx9qWz3pLm7v/0/*)".to_owned()];
        let echoed = "the call Kx9qWz3pLm7v failed";
        for error in [
            AnalysisError::transport(echoed),
            AnalysisError::auth(echoed),
            AnalysisError::node_busy(echoed, None),
            AnalysisError::unexpected_reply(echoed),
            AnalysisError::rpc_forbidden("getdescriptorinfo", echoed),
        ] {
            let shown = format!("{:?}", super::scrubbed(error, &inputs));
            assert!(!shown.contains("Kx9q"), "{shown}");
            assert!(!shown.contains("Wz3p"), "{shown}");
        }
    }

    #[test]
    fn a_descriptor_the_node_quotes_back_leaves_no_trace_at_any_stage() {
        use crate::test_support::{serve_node, PUBLISHED_KEYS};
        use stealth_model::gateway::{BlockchainGateway, ResolvedDescriptor};
        for (code, key) in [-5, -1]
            .into_iter()
            .flat_map(|c| PUBLISHED_KEYS.map(|k| (c, k)))
        {
            for typed in typed_shapes(key) {
                let descriptor = format!("wpkh({typed}/0/*)");
                let echo = descriptor.clone();
                let key_echo = typed.clone();
                let rpc = serve_node(move |method| {
                    let message = match method {
                        "getdescriptorinfo" => {
                            format!("'{echo}' is not a valid descriptor function")
                        }
                        _ => format!("wpkh(): key {key_echo} is not valid in {echo}"),
                    };
                    let error = json!({ "code": code, "message": message });
                    (
                        "500 Internal Server Error",
                        json!({ "result": null, "error": error }).to_string(),
                    )
                });
                let resolved = ResolvedDescriptor {
                    desc: descriptor.clone(),
                    internal: false,
                    active: false,
                    range_end: 0,
                };
                let errors = [
                    rpc.normalize_descriptor(&descriptor).expect_err("refused"),
                    rpc.derive_addresses(&resolved).expect_err("refused"),
                ];
                for error in errors {
                    for text in [error.to_string(), format!("{error:?}")] {
                        assert_no_trace(&text, key, &typed);
                    }
                }
            }
        }
    }

    #[test]
    fn a_long_reply_body_is_cut() {
        let body = "x".repeat(10_000);
        let error = AnalysisError::from(super::rpc_error_from_body(
            reqwest::StatusCode::BAD_GATEWAY,
            &body,
            "listunspent",
            super::Detail::Full,
        ));
        // A status Core never answers with on its own is a reply that cannot be read.
        assert!(
            matches!(error, AnalysisError::UnexpectedReply { .. }),
            "{error:?}"
        );
        let message = error.to_string();
        assert!(message.len() < 400, "{}", message.len());
    }

    #[test]
    fn a_reply_with_neither_result_nor_error_names_the_method() {
        use stealth_model::gateway::BlockchainGateway;
        let rpc = fake_node(
            "getdescriptorinfo",
            json!(r#"{"error": null, "id": "stealth-rust"}"#),
        );
        let error = rpc
            .normalize_descriptor(&format!("addr({ADDR})"))
            .expect_err("empty reply");
        assert!(
            matches!(error, AnalysisError::UnexpectedReply { .. }),
            "{error:?}"
        );
        assert_eq!(
            error.to_string(),
            "getdescriptorinfo: rpc returned neither result nor error"
        );
    }

    #[test]
    fn a_null_result_is_a_reply_the_callers_type_decides() {
        let rpc = fake_node(
            "setlabel",
            json!(r#"{"result": null, "error": null, "id": "stealth-rust"}"#),
        );
        rpc.call::<()>(None, "setlabel", Vec::new())
            .expect("a null result decodes into ()");
        let value = rpc
            .call::<Option<serde_json::Value>>(None, "setlabel", Vec::new())
            .expect("a null result decodes into Option");
        assert_eq!(value, None);
        let error = rpc
            .call::<Vec<String>>(None, "setlabel", Vec::new())
            .expect_err("a null result is not a list");
        assert!(
            matches!(error, AnalysisError::UnexpectedReply { .. }),
            "{error:?}"
        );
        assert!(
            error.to_string().starts_with("setlabel: rpc result: "),
            "{error}"
        );
    }

    #[test]
    fn a_short_batch_reply_names_the_method() {
        use stealth_model::gateway::BlockchainGateway;
        let rpc = fake_node("getrawtransaction", json!("[]"));
        let txid: Txid = TXID.parse().unwrap();
        let error = rpc.get_transactions(&[txid]).expect_err("short batch");
        assert!(
            matches!(error, AnalysisError::UnexpectedReply { .. }),
            "{error:?}"
        );
        assert_eq!(
            error.to_string(),
            "getrawtransaction: rpc batch returned 0 responses for 1 requests"
        );
    }

    #[test]
    fn an_unreachable_node_names_the_method_and_never_the_password() {
        use stealth_model::gateway::BlockchainGateway;
        let rpc = BitcoinCoreRpc::from_url(
            "http://127.0.0.1:1",
            Some("alice".into()),
            Some("s3cret".into()),
        )
        .unwrap();
        let single = rpc
            .normalize_descriptor(&format!("addr({ADDR})"))
            .expect_err("nothing listens on port 1");
        assert!(
            matches!(single, AnalysisError::Transport { .. }),
            "connection refused is a transport error: {single:?}"
        );
        let single = single.to_string();
        let txid: Txid = TXID.parse().unwrap();
        let batch = rpc
            .get_transactions(&[txid])
            .expect_err("nothing listens on port 1")
            .to_string();
        for (message, method) in [(single, "getdescriptorinfo"), (batch, "getrawtransaction")] {
            assert!(
                message.contains(&format!("{method}: could not reach the node: ")),
                "{message}"
            );
            assert!(!message.contains("s3cret"), "{message}");
        }
    }

    #[test]
    fn a_403_with_a_body_keeps_it() {
        let forbidden = |body: &str| {
            AnalysisError::from(super::rpc_error_from_body(
                reqwest::StatusCode::FORBIDDEN,
                body,
                "listunspent",
                super::Detail::Full,
            ))
            .to_string()
        };
        assert_eq!(
            forbidden("  denied by proxy\n"),
            "listunspent: forbidden by the node (rpcwhitelist or rpcallowip): denied by proxy"
        );
        assert_eq!(
            forbidden(""),
            "listunspent: forbidden by the node (rpcwhitelist or rpcallowip)"
        );
    }
}
