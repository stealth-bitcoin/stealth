use std::path::PathBuf;

use bitcoin::Txid;
use thiserror::Error;

/// Errors from the analysis pipeline.
///
/// Each variant is one thing the caller can act on: fix the input, start or
/// reach the node, fix the credentials or the configuration, wait for a busy
/// node, or report a bug. Messages never carry RPC credentials.
///
/// Every variant is a struct variant marked `#[non_exhaustive]`, so a field
/// can be added without a breaking release: outside this crate, build one
/// with its constructor, such as [`AnalysisError::rpc`], and match it with
/// `..`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AnalysisError {
    /// A descriptor, or the text that should hold one, is empty.
    #[error("descriptor input cannot be empty")]
    #[non_exhaustive]
    EmptyDescriptor {
        /// Which input is empty.
        input: InputRef,
    },
    /// An input the scan cannot use: a descriptor the node cannot parse, a
    /// multipath one it cannot expand, one with no address (`pk(KEY)`,
    /// `raw(...)`), or a hardened step after a public key. The input is named
    /// by kind and position, never by its text.
    #[error("invalid input: {input}: {}", redact_private_keys(reason))]
    #[non_exhaustive]
    InvalidInput {
        /// Which input the node refused.
        input: InputRef,
        /// The node's reason, as the gateway passes it on.
        ///
        /// This crate only replaces a run that starts like an extended private
        /// key (`xprv`, `tprv`, ...) when the error is displayed. The guarantee
        /// that no part of the input is left is the gateway's:
        /// `stealth-bitcoincore` takes out, before the reason gets here, every
        /// span the node quotes, every run of 16 or more letters and digits that
        /// holds a digit or mixes cases, and every run of four or more characters
        /// the reason shares with the call's input (in any case where the run
        /// holds a digit or a lower case letter before an upper case one),
        /// descriptor function names such as `wpkh` aside. Its marker is the only one such
        /// a reason shows. Another gateway gives the guarantee only if it does
        /// the same.
        reason: String,
    },
    /// An input holds an extended private key.
    #[error("private key detected; provide the public extended key (xpub) instead")]
    #[non_exhaustive]
    PrivateKeyDetected {
        /// Which input holds it.
        input: InputRef,
    },
    /// An input is a SLIP-132 multisig key, which Stealth cannot expand.
    #[error("multisig SLIP-132 keys are not supported yet; provide the wallet descriptor instead")]
    #[non_exhaustive]
    MultisigKeyUnsupported {
        /// Which input it is.
        input: InputRef,
    },
    /// The node does not know a transaction the user named.
    #[error("transaction not found: {}: {message}", outpoint(txid, *vout))]
    #[non_exhaustive]
    TransactionNotFound {
        /// The transaction looked up.
        txid: Txid,
        /// The output, when it was looked up for a pasted output.
        vout: Option<u32>,
        /// The call and the node's answer.
        message: String,
    },
    /// The node lists confirmed transaction `txid` in a wallet's history, and
    /// has a synced txindex, yet cannot return it: its wallet and its indexes
    /// disagree, which no input can fix. Without a txindex the node cannot
    /// look the transaction up at all, which is [`Self::HistoryUnavailable`].
    #[error("the node lists a transaction it cannot return: {txid}: {message}")]
    #[non_exhaustive]
    WalletTransactionMissing {
        /// The transaction the wallet lists.
        txid: Txid,
        /// The call and the node's answer.
        message: String,
    },
    /// Bitcoin Core answered a call with a JSON-RPC error. Core's -28 (still
    /// starting up) is [`Self::NodeBusy`] instead.
    #[error(
        "{}: {} (RPC error {code})",
        call(context, method),
        redact_private_keys(message)
    )]
    #[non_exhaustive]
    Rpc {
        /// The RPC method.
        method: String,
        /// What the call was for, such as the transaction it looked up;
        /// empty when the method says it all.
        context: String,
        /// Core's JSON-RPC code (-5 invalid address or key, -8 invalid
        /// parameter, ...).
        code: i64,
        /// Core's message.
        message: String,
    },
    /// The request never got an answer: connection refused, reset, DNS.
    #[error("{message}")]
    #[non_exhaustive]
    Transport {
        /// The call and why it got no answer.
        message: String,
    },
    /// The node answered 401: it refused the credentials.
    #[error("{message}")]
    #[non_exhaustive]
    Auth {
        /// The call and the node's status.
        message: String,
    },
    /// The RPC cookie file cannot be used, so no request was sent with it.
    /// The message leaves the path out, so a server can show it without its
    /// file layout.
    #[error("cannot read the RPC cookie file: {problem}")]
    #[non_exhaustive]
    CookieUnreadable {
        /// The file, when one was named.
        path: Option<PathBuf>,
        /// Why it cannot be used.
        problem: CookieProblem,
    },
    /// No RPC credentials were given at all: no user and password, no cookie
    /// file, and no datadir to find one in. Stealth's own settings are
    /// missing, so no request was sent.
    #[error("no RPC credentials given: no user and password, and no cookie file or datadir to find one in")]
    #[non_exhaustive]
    NoCredentials {},
    /// The node answered 403: `rpcwhitelist` leaves the call out, or
    /// `rpcallowip` this host.
    #[error(
        "{method}: forbidden by the node (rpcwhitelist or rpcallowip){}",
        if detail.is_empty() { String::new() } else { format!(": {detail}") }
    )]
    #[non_exhaustive]
    RpcForbidden {
        /// The RPC method refused.
        method: String,
        /// The reply body, empty for Core's bare 403.
        detail: String,
    },
    /// Stealth's own node settings are unusable: a config file it cannot
    /// read, an RPC URL that is not a plain `http://host:port`.
    #[error("{message}")]
    #[non_exhaustive]
    Config {
        /// Which setting and why.
        message: String,
    },
    /// The node is up but cannot take the request yet: it is starting up,
    /// its work queue is full, it is still loading its mempool, or the
    /// wallet is still rescanning. Trying again later helps.
    #[error("{message}")]
    #[non_exhaustive]
    NodeBusy {
        /// The call and the node's answer.
        message: String,
        /// Core's JSON-RPC code when it answered with one (-28 starting up,
        /// -4 a wallet still rescanning).
        rpc_code: Option<i64>,
    },
    /// The node answered something Stealth cannot read: not JSON, a field
    /// missing or out of range, fewer batch replies than requests.
    #[error("{message}")]
    #[non_exhaustive]
    UnexpectedReply {
        /// The call and what could not be read.
        message: String,
    },
    /// The node cannot serve the history.
    #[error("the node cannot serve this history: {message}")]
    #[non_exhaustive]
    HistoryUnavailable {
        /// Why.
        reason: HistoryUnavailableReason,
        /// The call and the node's answer, or what the node lacks.
        message: String,
    },
    /// The scan stopped before loading a history above its limit.
    #[error(
        "{of} holds {tx_count} transactions, more than the limit of {limit}; \
         loading it can take long and put a heavy load on the node"
    )]
    #[non_exhaustive]
    HistoryTooLarge {
        /// Whose history was counted.
        of: HistoryOf,
        /// How many transactions it holds.
        tx_count: u64,
        /// The limit it is above.
        limit: u64,
    },
    /// The detector thresholds the caller configured cannot go together.
    #[error("invalid detector thresholds: {message}")]
    #[non_exhaustive]
    InvalidThresholds {
        /// Which thresholds and why.
        message: String,
    },
    /// The scan was cancelled before it finished.
    #[error("the scan was cancelled")]
    #[non_exhaustive]
    Cancelled {
        /// Whether the node aborted the scan's rescan (`abortrescan`),
        /// rather than the caller cancelling the scan.
        on_node: bool,
    },
    /// A failure on this machine that is no input's or node's fault.
    #[error("internal error: {message}")]
    #[non_exhaustive]
    Internal {
        /// What failed.
        message: String,
    },
}

/// One constructor per variant, with the variant's fields in order
/// (field documentation on the variant): the way to build an error outside
/// this crate, where every variant is `#[non_exhaustive]`.
impl AnalysisError {
    /// Builds [`Self::EmptyDescriptor`].
    pub fn empty_descriptor(input: InputRef) -> Self {
        Self::EmptyDescriptor { input }
    }

    /// Builds [`Self::InvalidInput`].
    pub fn invalid_input(input: InputRef, reason: impl Into<String>) -> Self {
        Self::InvalidInput {
            input,
            reason: reason.into(),
        }
    }

    /// Builds [`Self::PrivateKeyDetected`].
    pub fn private_key_detected(input: InputRef) -> Self {
        Self::PrivateKeyDetected { input }
    }

    /// Builds [`Self::MultisigKeyUnsupported`].
    pub fn multisig_key_unsupported(input: InputRef) -> Self {
        Self::MultisigKeyUnsupported { input }
    }

    /// Builds [`Self::TransactionNotFound`].
    pub fn transaction_not_found(
        txid: Txid,
        vout: Option<u32>,
        message: impl Into<String>,
    ) -> Self {
        Self::TransactionNotFound {
            txid,
            vout,
            message: message.into(),
        }
    }

    /// Builds [`Self::WalletTransactionMissing`].
    pub fn wallet_transaction_missing(txid: Txid, message: impl Into<String>) -> Self {
        Self::WalletTransactionMissing {
            txid,
            message: message.into(),
        }
    }

    /// Builds [`Self::Rpc`].
    pub fn rpc(
        method: impl Into<String>,
        context: impl Into<String>,
        code: i64,
        message: impl Into<String>,
    ) -> Self {
        Self::Rpc {
            method: method.into(),
            context: context.into(),
            code,
            message: message.into(),
        }
    }

    /// Builds [`Self::Transport`].
    pub fn transport(message: impl Into<String>) -> Self {
        Self::Transport {
            message: message.into(),
        }
    }

    /// Builds [`Self::Auth`].
    pub fn auth(message: impl Into<String>) -> Self {
        Self::Auth {
            message: message.into(),
        }
    }

    /// Builds [`Self::CookieUnreadable`].
    pub fn cookie_unreadable(path: Option<PathBuf>, problem: CookieProblem) -> Self {
        Self::CookieUnreadable { path, problem }
    }

    /// Builds [`Self::NoCredentials`].
    pub fn no_credentials() -> Self {
        Self::NoCredentials {}
    }

    /// Builds [`Self::RpcForbidden`].
    pub fn rpc_forbidden(method: impl Into<String>, detail: impl Into<String>) -> Self {
        Self::RpcForbidden {
            method: method.into(),
            detail: detail.into(),
        }
    }

    /// Builds [`Self::Config`].
    pub fn config(message: impl Into<String>) -> Self {
        Self::Config {
            message: message.into(),
        }
    }

    /// Builds [`Self::NodeBusy`].
    pub fn node_busy(message: impl Into<String>, rpc_code: Option<i64>) -> Self {
        Self::NodeBusy {
            message: message.into(),
            rpc_code,
        }
    }

    /// Builds [`Self::UnexpectedReply`].
    pub fn unexpected_reply(message: impl Into<String>) -> Self {
        Self::UnexpectedReply {
            message: message.into(),
        }
    }

    /// Builds [`Self::HistoryUnavailable`].
    pub fn history_unavailable(
        reason: HistoryUnavailableReason,
        message: impl Into<String>,
    ) -> Self {
        Self::HistoryUnavailable {
            reason,
            message: message.into(),
        }
    }

    /// Builds [`Self::HistoryTooLarge`].
    pub fn history_too_large(of: HistoryOf, tx_count: u64, limit: u64) -> Self {
        Self::HistoryTooLarge {
            of,
            tx_count,
            limit,
        }
    }

    /// Builds [`Self::InvalidThresholds`].
    pub fn invalid_thresholds(message: impl Into<String>) -> Self {
        Self::InvalidThresholds {
            message: message.into(),
        }
    }

    /// Builds [`Self::Cancelled`].
    pub fn cancelled(on_node: bool) -> Self {
        Self::Cancelled { on_node }
    }

    /// Builds [`Self::Internal`].
    pub fn internal(message: impl Into<String>) -> Self {
        Self::Internal {
            message: message.into(),
        }
    }
}

impl AnalysisError {
    /// Prefix the message of a node-side error with where it came from, so
    /// the user knows which input to check or remove. Other errors pass.
    ///
    /// The engine calls this, naming a pasted output or a transaction: a
    /// gateway returns its errors without it.
    pub fn in_context(self, place: &str) -> Self {
        match self {
            Self::Rpc {
                method,
                context,
                code,
                message,
            } => Self::Rpc {
                method,
                context: if context.is_empty() {
                    place.to_owned()
                } else {
                    format!("{place}: {context}")
                },
                code,
                message,
            },
            Self::Transport { message } => Self::Transport {
                message: format!("{place}: {message}"),
            },
            Self::NodeBusy { message, rpc_code } => Self::NodeBusy {
                message: format!("{place}: {message}"),
                rpc_code,
            },
            Self::UnexpectedReply { message } => Self::UnexpectedReply {
                message: format!("{place}: {message}"),
            },
            other => other,
        }
    }

    /// Name the input an input error is about, where the code that refused
    /// it could not. Other errors, and an input already named, pass.
    ///
    /// The engine calls this: a gateway that refuses an input it was handed
    /// on its own returns the error with [`InputRef::Unplaced`], and the
    /// engine puts the user's input in its place.
    pub fn at_input(self, input: InputRef) -> Self {
        match self {
            Self::EmptyDescriptor {
                input: InputRef::Unplaced,
            } => Self::EmptyDescriptor { input },
            Self::PrivateKeyDetected {
                input: InputRef::Unplaced,
            } => Self::PrivateKeyDetected { input },
            Self::MultisigKeyUnsupported {
                input: InputRef::Unplaced,
            } => Self::MultisigKeyUnsupported { input },
            Self::InvalidInput {
                input: InputRef::Unplaced,
                reason,
            } => Self::InvalidInput { input, reason },
            other => other,
        }
    }

    /// Name the input of an error a gateway placed by its index among the
    /// descriptors it was handed ([`InputRef::Resolved`]), with `place`. Other
    /// errors pass.
    ///
    /// The engine calls this with the user's input for each index: a gateway
    /// only returns the index.
    pub fn at_resolved(self, place: impl Fn(usize) -> InputRef) -> Self {
        match self {
            Self::InvalidInput {
                input: InputRef::Resolved(index),
                reason,
            } => Self::InvalidInput {
                input: place(index),
                reason,
            },
            other => other,
        }
    }
}

/// Which of the scan's inputs an error is about, by kind and position: never
/// its text, which may hold a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InputRef {
    /// Of the descriptors or addresses to scan, the one numbered from 1 in
    /// the order given.
    Descriptor(usize),
    /// Of the descriptors given to tell the user's own inputs, the one
    /// numbered from 1.
    OwnDescriptor(usize),
    /// The addresses of the pasted outputs, scanned for their history.
    PastedAddresses,
    /// Of the descriptors a gateway was handed in one call, the one at this
    /// index from 0. A gateway that refuses one descriptor of several names
    /// it this way; the engine turns it into the user's input through
    /// [`AnalysisError::at_resolved`].
    Resolved(usize),
    /// An input whose place the code that refused it does not know, such
    /// as a gateway handed one descriptor: the engine replaces it with the
    /// user's input through [`AnalysisError::at_input`].
    Unplaced,
}

impl std::fmt::Display for InputRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Descriptor(n) => write!(f, "descriptor {n}"),
            Self::OwnDescriptor(n) => write!(f, "own descriptor {n}"),
            Self::PastedAddresses => f.write_str("the pasted outputs' addresses"),
            Self::Resolved(_) | Self::Unplaced => f.write_str("a descriptor"),
        }
    }
}

/// What the caller can do about an error: one kind per cause it acts on.
///
/// Closed on purpose, unlike [`AnalysisError`]: a program that answers errors
/// (with an HTTP status, an exit code) matches on it exhaustively, and each new
/// variant of the error is given its kind in this crate, where the match is
/// exhaustive. A new kind is a breaking release.
///
/// Each kind has a stable [`name`](Self::name), for answers a program reads;
/// `stealth-api` answers a failure with its kind's name as the error code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    /// Fix the input.
    InvalidInput,
    /// The node does not know a transaction the user named.
    NotFound,
    /// The node lists a transaction it cannot return: check the node.
    NodeTxMissing,
    /// The node answered the call with an error: read Core's message.
    NodeRpcError,
    /// The node did not answer: start it, or check its address.
    NodeUnreachable,
    /// The node refused the credentials.
    NodeAuthFailed,
    /// The RPC cookie file cannot be used: check its path and permissions.
    NodeCookieUnreadable,
    /// The node does not allow a call (rpcwhitelist) or this host (rpcallowip).
    NodeForbidden,
    /// The node is busy or starting up: try again later.
    NodeBusy,
    /// The node's reply cannot be read: check that the address is a Core RPC port.
    NodeBadReply,
    /// The node cannot serve the history; see the error's reason.
    HistoryUnavailable,
    /// The history is above the limit: raise it or lift it.
    HistoryTooLarge,
    /// Stealth's own node settings are missing or cannot be used: no
    /// credentials, an RPC URL or a config file it cannot use.
    ScannerNotConfigured,
    /// The configuration given to the engine, such as detector thresholds,
    /// cannot be used: fix what the program hands the engine.
    EngineMisconfigured,
    /// The scan was cancelled.
    Cancelled,
    /// A failure on this machine: report it.
    InternalError,
}

impl ErrorKind {
    /// The kind's stable name, for answers a program reads.
    pub fn name(self) -> &'static str {
        match self {
            Self::InvalidInput => "invalid_input",
            Self::NotFound => "not_found",
            Self::NodeTxMissing => "node_tx_missing",
            Self::NodeRpcError => "node_rpc_error",
            Self::NodeUnreachable => "node_unreachable",
            Self::NodeAuthFailed => "node_auth_failed",
            Self::NodeCookieUnreadable => "node_cookie_unreadable",
            Self::NodeForbidden => "node_forbidden",
            Self::NodeBusy => "node_busy",
            Self::NodeBadReply => "node_bad_reply",
            Self::HistoryUnavailable => "history_unavailable",
            Self::HistoryTooLarge => "history_too_large",
            Self::ScannerNotConfigured => "scanner_not_configured",
            Self::EngineMisconfigured => "engine_misconfigured",
            Self::Cancelled => "cancelled",
            Self::InternalError => "internal_error",
        }
    }
}

impl AnalysisError {
    /// What the caller can do about this error.
    pub fn kind(&self) -> ErrorKind {
        match self {
            Self::EmptyDescriptor { .. }
            | Self::PrivateKeyDetected { .. }
            | Self::MultisigKeyUnsupported { .. }
            | Self::InvalidInput { .. } => ErrorKind::InvalidInput,
            Self::TransactionNotFound { .. } => ErrorKind::NotFound,
            Self::WalletTransactionMissing { .. } => ErrorKind::NodeTxMissing,
            Self::Rpc { .. } => ErrorKind::NodeRpcError,
            Self::Transport { .. } => ErrorKind::NodeUnreachable,
            Self::Auth { .. } => ErrorKind::NodeAuthFailed,
            Self::CookieUnreadable { .. } => ErrorKind::NodeCookieUnreadable,
            Self::RpcForbidden { .. } => ErrorKind::NodeForbidden,
            Self::NodeBusy { .. } => ErrorKind::NodeBusy,
            Self::UnexpectedReply { .. } => ErrorKind::NodeBadReply,
            Self::HistoryUnavailable { .. } => ErrorKind::HistoryUnavailable,
            Self::HistoryTooLarge { .. } => ErrorKind::HistoryTooLarge,
            Self::Config { .. } | Self::NoCredentials { .. } => ErrorKind::ScannerNotConfigured,
            Self::InvalidThresholds { .. } => ErrorKind::EngineMisconfigured,
            Self::Cancelled { .. } => ErrorKind::Cancelled,
            Self::Internal { .. } => ErrorKind::InternalError,
        }
    }

    /// The input an input error is about, if this is one.
    pub fn input(&self) -> Option<InputRef> {
        match self {
            Self::EmptyDescriptor { input }
            | Self::PrivateKeyDetected { input }
            | Self::MultisigKeyUnsupported { input }
            | Self::InvalidInput { input, .. } => Some(*input),
            _ => None,
        }
    }
}

impl InputRef {
    /// The stable name of the input's kind, for answers a program reads:
    /// `descriptor`, `own_descriptor` or `pasted_addresses`.
    pub fn kind_name(self) -> &'static str {
        match self {
            Self::Descriptor(_) | Self::Resolved(_) | Self::Unplaced => "descriptor",
            Self::OwnDescriptor(_) => "own_descriptor",
            Self::PastedAddresses => "pasted_addresses",
        }
    }

    /// The input's position among its kind, from 1, where the user gave one.
    pub fn position(self) -> Option<usize> {
        match self {
            Self::Descriptor(n) | Self::OwnDescriptor(n) => Some(n),
            Self::PastedAddresses | Self::Resolved(_) | Self::Unplaced => None,
        }
    }
}

impl HistoryUnavailableReason {
    /// The stable name of the reason, for answers a program reads.
    pub fn name(self) -> &'static str {
        match self {
            Self::NoWalletSupport => "no_wallet_support",
            Self::Pruned => "pruned",
            Self::AssumeUtxo => "assumeutxo",
            Self::NoTxindex => "no_txindex",
        }
    }
}

/// `txid`, or `txid:vout` for an output.
fn outpoint(txid: &Txid, vout: Option<u32>) -> String {
    match vout {
        Some(vout) => format!("output {txid}:{vout}"),
        None => txid.to_string(),
    }
}

/// The call an RPC error answered, after what it was for.
fn call(context: &str, method: &str) -> String {
    if context.is_empty() {
        method.to_owned()
    } else {
        format!("{context}: {method}")
    }
}

/// Why an RPC cookie file cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CookieProblem {
    /// No cookie file in any of the places Core writes one.
    NotFound,
    /// The file cannot be read, for the operating system's reason. Built
    /// outside this crate with [`CookieProblem::unreadable`].
    #[non_exhaustive]
    Unreadable {
        /// The reason, as [`std::io::Error::kind`] gives it.
        io_kind: std::io::ErrorKind,
    },
    /// The file is not `user:password`.
    Malformed,
}

impl CookieProblem {
    /// Builds [`Self::Unreadable`].
    pub fn unreadable(io_kind: std::io::ErrorKind) -> Self {
        Self::Unreadable { io_kind }
    }
}

impl std::fmt::Display for CookieProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => f.write_str("no cookie file where Bitcoin Core writes one"),
            Self::Unreadable { io_kind } => f.write_str(&io_reason(*io_kind)),
            Self::Malformed => f.write_str("it does not hold user:password"),
        }
    }
}

/// The operating system's reason in the words a user would use: "not found"
/// rather than the standard library's "entity not found".
fn io_reason(kind: std::io::ErrorKind) -> String {
    match kind {
        std::io::ErrorKind::NotFound => "not found".to_owned(),
        std::io::ErrorKind::PermissionDenied => "permission denied".to_owned(),
        other => other.to_string(),
    }
}

/// Why the node cannot serve a scan's history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HistoryUnavailableReason {
    /// Wallet support disabled, or a build without descriptor wallets.
    NoWalletSupport,
    /// The blocks to rescan were pruned, or a confirmed transaction cannot
    /// be looked up on a pruned node, which cannot run `-txindex`.
    Pruned,
    /// The blocks to rescan are not validated yet behind an assumeutxo
    /// snapshot.
    AssumeUtxo,
    /// A confirmed transaction of the history can only be looked up with a
    /// synced `-txindex`, which the node does not have.
    NoTxindex,
}

/// Whose history a scan counted against its limit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum HistoryOf {
    /// The scanned descriptors' (an xpub's, an address's) own history.
    #[default]
    Wallet,
    /// The addresses of the outputs a UTXO scan was given.
    PastedAddresses,
}

impl HistoryOf {
    /// The stable name of whose history it is, for answers a program reads:
    /// `wallet` or `pasted_addresses`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Wallet => "wallet",
            Self::PastedAddresses => "pasted_addresses",
        }
    }
}

impl std::fmt::Display for HistoryOf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Wallet => "this scan's history",
            Self::PastedAddresses => "the history of the pasted outputs' addresses",
        })
    }
}

const PRIVATE_KEY_PREFIXES: [&str; 10] = [
    "xprv", "tprv", "yprv", "zprv", "uprv", "vprv", "Yprv", "Zprv", "Uprv", "Vprv",
];

/// Replace any alphanumeric run starting with an extended private key
/// prefix by a marker, so key material never reaches logs or the wire.
fn redact_private_keys(text: &str) -> String {
    let mut result = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = PRIVATE_KEY_PREFIXES
        .iter()
        .filter_map(|prefix| rest.find(prefix))
        .min()
    {
        result.push_str(&rest[..start]);
        let tail = &rest[start..];
        let end = tail
            .find(|c: char| !c.is_ascii_alphanumeric())
            .unwrap_or(tail.len());
        result.push_str("[redacted private key]");
        rest = &tail[end..];
    }
    result.push_str(rest);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    // BIP-32 test vector 1, chain m (private key). Safe to embed: it is
    // a published spec vector, used here only to prove redaction.
    const BIP32_VECTOR1_XPRV: &str = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jP\
                                      PqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
    const TXID: &str = "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b";

    fn rpc(context: &str, method: &str) -> AnalysisError {
        AnalysisError::Rpc {
            method: method.into(),
            context: context.into(),
            code: -18,
            message: "no wallet".into(),
        }
    }

    #[test]
    fn an_invalid_input_names_the_input_and_redacts_private_keys() {
        let error = AnalysisError::InvalidInput {
            input: InputRef::Descriptor(2),
            reason: format!("RPC rejected wpkh({BIP32_VECTOR1_XPRV}/0/*)"),
        };
        let rendered = error.to_string();
        assert!(
            rendered.starts_with("invalid input: descriptor 2: "),
            "{rendered}"
        );
        assert!(
            !rendered.contains(BIP32_VECTOR1_XPRV),
            "private key leaked: {rendered}"
        );
    }

    #[test]
    fn a_gateways_index_becomes_the_users_input() {
        let refused = |input| AnalysisError::InvalidInput {
            input,
            reason: "bad".into(),
        };
        let placed = refused(InputRef::Resolved(1)).at_resolved(|i| InputRef::Descriptor(i + 3));
        assert_eq!(placed, refused(InputRef::Descriptor(4)));
        assert_eq!(
            refused(InputRef::Unplaced).at_resolved(|_| InputRef::Descriptor(9)),
            refused(InputRef::Unplaced)
        );
        assert_eq!(
            refused(InputRef::Unplaced).at_input(InputRef::OwnDescriptor(2)),
            refused(InputRef::OwnDescriptor(2))
        );
    }

    #[test]
    fn each_node_failure_prints_its_own_message() {
        assert_eq!(
            rpc("", "listunspent").to_string(),
            "listunspent: no wallet (RPC error -18)"
        );
        assert_eq!(
            rpc("scan wallet", "listunspent").to_string(),
            "scan wallet: listunspent: no wallet (RPC error -18)"
        );
        for error in [
            AnalysisError::Transport {
                message: "x".into(),
            },
            AnalysisError::Auth {
                message: "x".into(),
            },
            AnalysisError::Config {
                message: "x".into(),
            },
            AnalysisError::UnexpectedReply {
                message: "x".into(),
            },
            AnalysisError::NodeBusy {
                message: "x".into(),
                rpc_code: None,
            },
        ] {
            assert_eq!(error.to_string(), "x", "{error:?}");
        }
        assert_eq!(
            AnalysisError::Internal {
                message: "x".into()
            }
            .to_string(),
            "internal error: x"
        );
        assert_eq!(
            AnalysisError::Cancelled { on_node: true }.to_string(),
            "the scan was cancelled"
        );
    }

    #[test]
    fn an_rpc_error_display_redacts_private_keys_and_keeps_the_code() {
        let error = AnalysisError::Rpc {
            method: "importdescriptors".into(),
            context: String::new(),
            code: -5,
            message: format!("bad wpkh({BIP32_VECTOR1_XPRV}/0/*)"),
        };
        let rendered = error.to_string();
        assert!(!rendered.contains(BIP32_VECTOR1_XPRV), "{rendered}");
        assert!(rendered.ends_with("(RPC error -5)"), "{rendered}");
    }

    #[test]
    fn a_missing_transaction_names_its_txid_and_the_output_when_there_is_one() {
        let txid: Txid = TXID.parse().unwrap();
        let missing = |vout| AnalysisError::TransactionNotFound {
            txid,
            vout,
            message: "getrawtransaction: gone".into(),
        };
        assert_eq!(
            missing(None).to_string(),
            format!("transaction not found: {TXID}: getrawtransaction: gone")
        );
        assert_eq!(
            missing(Some(3)).to_string(),
            format!("transaction not found: output {TXID}:3: getrawtransaction: gone")
        );
    }

    #[test]
    fn a_lost_wallet_transaction_says_the_node_lists_it() {
        let txid: Txid = TXID.parse().unwrap();
        let lost = AnalysisError::WalletTransactionMissing {
            txid,
            message: "getrawtransaction: gone".into(),
        };
        assert_eq!(
            lost.to_string(),
            format!(
                "the node lists a transaction it cannot return: {TXID}: getrawtransaction: gone"
            )
        );
        assert_eq!(lost.clone().in_context("pasted output x:0"), lost);
    }

    #[test]
    fn a_cookie_error_never_prints_its_path() {
        let error = AnalysisError::CookieUnreadable {
            path: Some(PathBuf::from("/home/alice/.bitcoin/.cookie")),
            problem: CookieProblem::Malformed,
        };
        let rendered = error.to_string();
        assert!(!rendered.contains("alice"), "{rendered}");
        assert!(
            rendered.contains("does not hold user:password"),
            "{rendered}"
        );
        for (problem, says) in [
            (CookieProblem::NotFound, "no cookie file"),
            (
                CookieProblem::Unreadable {
                    io_kind: std::io::ErrorKind::PermissionDenied,
                },
                "permission denied",
            ),
        ] {
            let error = AnalysisError::CookieUnreadable {
                path: None,
                problem,
            };
            assert!(error.to_string().contains(says), "{error}");
        }
    }

    #[test]
    fn each_input_is_named_by_kind_and_position() {
        for (input, says) in [
            (InputRef::Descriptor(1), "descriptor 1"),
            (InputRef::OwnDescriptor(2), "own descriptor 2"),
            (InputRef::PastedAddresses, "the pasted outputs' addresses"),
            (InputRef::Unplaced, "a descriptor"),
        ] {
            assert_eq!(input.to_string(), says);
        }
    }

    #[test]
    fn only_an_unplaced_input_error_takes_its_input() {
        let unplaced: [fn(InputRef) -> AnalysisError; 3] = [
            |input| AnalysisError::EmptyDescriptor { input },
            |input| AnalysisError::PrivateKeyDetected { input },
            |input| AnalysisError::MultisigKeyUnsupported { input },
        ];
        for error in unplaced {
            assert_eq!(
                error(InputRef::Unplaced).at_input(InputRef::Descriptor(3)),
                error(InputRef::Descriptor(3))
            );
            assert_eq!(
                error(InputRef::Descriptor(1)).at_input(InputRef::Descriptor(3)),
                error(InputRef::Descriptor(1))
            );
        }
        assert_eq!(
            AnalysisError::Cancelled { on_node: false }.at_input(InputRef::Descriptor(3)),
            AnalysisError::Cancelled { on_node: false }
        );
    }

    #[test]
    fn a_missing_or_unreadable_cookie_reads_as_the_user_would_say_it() {
        let says = |io_kind| {
            AnalysisError::cookie_unreadable(None, CookieProblem::unreadable(io_kind)).to_string()
        };
        assert!(says(std::io::ErrorKind::NotFound).ends_with(": not found"));
        assert!(says(std::io::ErrorKind::PermissionDenied).ends_with(": permission denied"));
    }

    #[test]
    fn no_credentials_at_all_is_not_a_cookie_problem() {
        let error = AnalysisError::no_credentials();
        let rendered = error.to_string();
        assert!(rendered.contains("no RPC credentials given"), "{rendered}");
        assert!(!rendered.contains("cookie file:"), "{rendered}");
    }

    #[test]
    fn each_constructor_builds_its_variant() {
        let txid: Txid = TXID.parse().unwrap();
        assert_eq!(
            AnalysisError::rpc("getblock", "", -5, "gone"),
            AnalysisError::Rpc {
                method: "getblock".into(),
                context: String::new(),
                code: -5,
                message: "gone".into(),
            }
        );
        assert_eq!(
            AnalysisError::transaction_not_found(txid, Some(1), "m"),
            AnalysisError::TransactionNotFound {
                txid,
                vout: Some(1),
                message: "m".into(),
            }
        );
        assert_eq!(
            AnalysisError::node_busy("m", Some(-28)),
            AnalysisError::NodeBusy {
                message: "m".into(),
                rpc_code: Some(-28),
            }
        );
        assert_eq!(
            AnalysisError::cancelled(true),
            AnalysisError::Cancelled { on_node: true }
        );
    }

    #[test]
    fn each_error_has_the_kind_of_what_to_do_about_it() {
        let txid: Txid = TXID.parse().unwrap();
        let message = || "x".to_owned();
        for (error, kind) in [
            (
                AnalysisError::EmptyDescriptor {
                    input: InputRef::Unplaced,
                },
                ErrorKind::InvalidInput,
            ),
            (
                AnalysisError::PrivateKeyDetected {
                    input: InputRef::Unplaced,
                },
                ErrorKind::InvalidInput,
            ),
            (
                AnalysisError::MultisigKeyUnsupported {
                    input: InputRef::Unplaced,
                },
                ErrorKind::InvalidInput,
            ),
            (
                AnalysisError::InvalidInput {
                    input: InputRef::Unplaced,
                    reason: message(),
                },
                ErrorKind::InvalidInput,
            ),
            (
                AnalysisError::TransactionNotFound {
                    txid,
                    vout: None,
                    message: message(),
                },
                ErrorKind::NotFound,
            ),
            (
                AnalysisError::WalletTransactionMissing {
                    txid,
                    message: message(),
                },
                ErrorKind::NodeTxMissing,
            ),
            (rpc("", "x"), ErrorKind::NodeRpcError),
            (
                AnalysisError::Transport { message: message() },
                ErrorKind::NodeUnreachable,
            ),
            (
                AnalysisError::Auth { message: message() },
                ErrorKind::NodeAuthFailed,
            ),
            (
                AnalysisError::CookieUnreadable {
                    path: None,
                    problem: CookieProblem::NotFound,
                },
                ErrorKind::NodeCookieUnreadable,
            ),
            (
                AnalysisError::RpcForbidden {
                    method: message(),
                    detail: String::new(),
                },
                ErrorKind::NodeForbidden,
            ),
            (
                AnalysisError::NodeBusy {
                    message: message(),
                    rpc_code: Some(-28),
                },
                ErrorKind::NodeBusy,
            ),
            (
                AnalysisError::UnexpectedReply { message: message() },
                ErrorKind::NodeBadReply,
            ),
            (
                AnalysisError::HistoryUnavailable {
                    reason: HistoryUnavailableReason::NoTxindex,
                    message: message(),
                },
                ErrorKind::HistoryUnavailable,
            ),
            (
                AnalysisError::HistoryTooLarge {
                    of: HistoryOf::Wallet,
                    tx_count: 2,
                    limit: 1,
                },
                ErrorKind::HistoryTooLarge,
            ),
            (
                AnalysisError::Config { message: message() },
                ErrorKind::ScannerNotConfigured,
            ),
            (
                AnalysisError::InvalidThresholds { message: message() },
                ErrorKind::EngineMisconfigured,
            ),
            (
                AnalysisError::Cancelled { on_node: true },
                ErrorKind::Cancelled,
            ),
            (
                AnalysisError::Internal { message: message() },
                ErrorKind::InternalError,
            ),
        ] {
            assert_eq!(error.kind(), kind, "{error:?}");
        }
    }

    #[test]
    fn each_stable_name_is_fixed() {
        for (reason, name) in [
            (
                HistoryUnavailableReason::NoWalletSupport,
                "no_wallet_support",
            ),
            (HistoryUnavailableReason::Pruned, "pruned"),
            (HistoryUnavailableReason::AssumeUtxo, "assumeutxo"),
            (HistoryUnavailableReason::NoTxindex, "no_txindex"),
        ] {
            assert_eq!(reason.name(), name);
        }
        for (input, kind, position) in [
            (InputRef::Descriptor(2), "descriptor", Some(2)),
            (InputRef::OwnDescriptor(1), "own_descriptor", Some(1)),
            (InputRef::PastedAddresses, "pasted_addresses", None),
            (InputRef::Resolved(0), "descriptor", None),
            (InputRef::Unplaced, "descriptor", None),
        ] {
            assert_eq!(input.kind_name(), kind);
            assert_eq!(input.position(), position);
        }
        // One vocabulary: a kind's name is the code a program answers it with.
        for (kind, name) in [
            (ErrorKind::InvalidInput, "invalid_input"),
            (ErrorKind::NotFound, "not_found"),
            (ErrorKind::NodeTxMissing, "node_tx_missing"),
            (ErrorKind::NodeRpcError, "node_rpc_error"),
            (ErrorKind::NodeUnreachable, "node_unreachable"),
            (ErrorKind::NodeAuthFailed, "node_auth_failed"),
            (ErrorKind::NodeCookieUnreadable, "node_cookie_unreadable"),
            (ErrorKind::NodeForbidden, "node_forbidden"),
            (ErrorKind::NodeBusy, "node_busy"),
            (ErrorKind::NodeBadReply, "node_bad_reply"),
            (ErrorKind::HistoryUnavailable, "history_unavailable"),
            (ErrorKind::HistoryTooLarge, "history_too_large"),
            (ErrorKind::ScannerNotConfigured, "scanner_not_configured"),
            (ErrorKind::EngineMisconfigured, "engine_misconfigured"),
            (ErrorKind::Cancelled, "cancelled"),
            (ErrorKind::InternalError, "internal_error"),
        ] {
            assert_eq!(kind.name(), name);
        }
        assert_eq!(
            AnalysisError::no_credentials().kind(),
            ErrorKind::ScannerNotConfigured
        );
        let invalid = AnalysisError::InvalidInput {
            input: InputRef::Descriptor(3),
            reason: "x".into(),
        };
        assert_eq!(invalid.input(), Some(InputRef::Descriptor(3)));
        assert_eq!(AnalysisError::Cancelled { on_node: true }.input(), None);
    }

    #[test]
    fn whose_history_has_a_stable_name() {
        assert_eq!(HistoryOf::Wallet.name(), "wallet");
        assert_eq!(HistoryOf::PastedAddresses.name(), "pasted_addresses");
    }

    #[test]
    fn context_names_the_call_of_node_errors_only() {
        let named = rpc("", "getrawtransaction").in_context("pasted output x:0");
        assert_eq!(
            named.to_string(),
            "pasted output x:0: getrawtransaction: no wallet (RPC error -18)"
        );
        let twice = rpc("transaction t", "getrawtransaction").in_context("pasted output x:0");
        assert_eq!(
            twice.to_string(),
            "pasted output x:0: transaction t: getrawtransaction: no wallet (RPC error -18)"
        );
        let txid: Txid = TXID.parse().unwrap();
        for untouched in [
            AnalysisError::HistoryUnavailable {
                reason: HistoryUnavailableReason::Pruned,
                message: "pruned".into(),
            },
            AnalysisError::InvalidThresholds {
                message: "0 > 50".into(),
            },
            AnalysisError::EmptyDescriptor {
                input: InputRef::Unplaced,
            },
            AnalysisError::Cancelled { on_node: false },
            AnalysisError::TransactionNotFound {
                txid,
                vout: None,
                message: "gone".into(),
            },
        ] {
            assert_eq!(untouched.clone().in_context("pasted output x:0"), untouched);
        }
    }

    #[test]
    fn context_names_a_pasted_output_on_the_failures_of_its_lookup_only() {
        let place = "pasted output x:0";
        let lookup: [fn(String) -> AnalysisError; 3] = [
            |message| AnalysisError::Transport { message },
            |message| AnalysisError::NodeBusy {
                message,
                rpc_code: Some(-4),
            },
            |message| AnalysisError::UnexpectedReply { message },
        ];
        for failure in lookup {
            let named = failure(format!("{place}: m"));
            assert_eq!(failure("m".into()).in_context(place), named);
        }
        // No pasted output causes a credentials, settings or internal error.
        let elsewhere: [fn(String) -> AnalysisError; 3] = [
            |message| AnalysisError::Auth { message },
            |message| AnalysisError::Config { message },
            |message| AnalysisError::Internal { message },
        ];
        for failure in elsewhere {
            assert_eq!(failure("m".into()).in_context(place), failure("m".into()));
        }
    }
}
