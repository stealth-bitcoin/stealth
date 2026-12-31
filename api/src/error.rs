use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde::Serialize;
use thiserror::Error;

use stealth_engine::error::{AnalysisError, ErrorKind};

#[derive(Debug, Error)]
pub enum ApiError {
    #[error("{0}")]
    BadRequest(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Analysis(#[from] AnalysisError),
    #[error("scanner not configured; set STEALTH_RPC_URL")]
    ScannerNotConfigured,
    #[error("internal error: {0}")]
    Internal(String),
    /// A request axum could not read into what the route takes.
    #[error("{message}")]
    Rejected { status: StatusCode, message: String },
}

impl ApiError {
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::BadRequest(message.into())
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::NotFound(message.into())
    }

    pub(crate) fn rejected(status: StatusCode, message: impl Into<String>) -> Self {
        Self::Rejected {
            status,
            message: message.into(),
        }
    }

    fn status_code(&self) -> StatusCode {
        self.answer().0
    }

    /// The stable name a client branches on; api/README.md lists them all.
    fn error_code(&self) -> &'static str {
        self.answer().1
    }

    /// The status and the code. A model error's code is its kind's name, one
    /// vocabulary for both; the kinds are matched exhaustively, so a new kind does not
    /// compile until it is answered.
    fn answer(&self) -> (StatusCode, &'static str) {
        match self {
            Self::BadRequest(_) => (StatusCode::BAD_REQUEST, ErrorKind::InvalidInput.name()),
            Self::Rejected { status, .. } => (*status, ErrorKind::InvalidInput.name()),
            Self::NotFound(_) => (StatusCode::NOT_FOUND, ErrorKind::NotFound.name()),
            Self::ScannerNotConfigured => (
                StatusCode::SERVICE_UNAVAILABLE,
                ErrorKind::ScannerNotConfigured.name(),
            ),
            Self::Internal(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                ErrorKind::InternalError.name(),
            ),
            Self::Analysis(error) => (status_of(error.kind()), error.kind().name()),
        }
    }

    /// The `error` object of a failed request, and of a failed scan job.
    pub(crate) fn body(&self) -> ErrorBody {
        let (of, tx_count, limit) = match self {
            Self::Analysis(AnalysisError::HistoryTooLarge {
                of,
                tx_count,
                limit,
                ..
            }) => (Some(of.name()), Some(*tx_count), Some(*limit)),
            _ => (None, None, None),
        };
        ErrorBody {
            code: self.error_code(),
            message: self.to_string(),
            input: match self {
                Self::Analysis(error) => error.input().map(|input| InputBody {
                    kind: input.kind_name(),
                    index: input.position(),
                }),
                _ => None,
            },
            rpc_method: match self {
                Self::Analysis(AnalysisError::Rpc { method, .. }) => Some(method.clone()),
                _ => None,
            },
            rpc_code: match self {
                Self::Analysis(AnalysisError::Rpc { code, .. }) => Some(*code),
                Self::Analysis(AnalysisError::NodeBusy { rpc_code, .. }) => *rpc_code,
                _ => None,
            },
            reason: match self {
                Self::Analysis(AnalysisError::HistoryUnavailable { reason, .. }) => {
                    Some(reason.name())
                }
                _ => None,
            },
            txid: match self {
                Self::Analysis(AnalysisError::TransactionNotFound { txid, .. })
                | Self::Analysis(AnalysisError::WalletTransactionMissing { txid, .. }) => {
                    Some(txid.to_string())
                }
                _ => None,
            },
            vout: match self {
                Self::Analysis(AnalysisError::TransactionNotFound { vout, .. }) => *vout,
                _ => None,
            },
            of,
            tx_count,
            limit,
        }
    }
}

/// The HTTP status of each kind of model error.
fn status_of(kind: ErrorKind) -> StatusCode {
    match kind {
        ErrorKind::InvalidInput => StatusCode::BAD_REQUEST,
        ErrorKind::NotFound => StatusCode::NOT_FOUND,
        // An abort of the scan's rescan on the node (abortrescan); a job cancelled
        // through DELETE ends in the state `cancelled` instead.
        ErrorKind::Cancelled => StatusCode::CONFLICT,
        ErrorKind::HistoryTooLarge => StatusCode::UNPROCESSABLE_ENTITY,
        ErrorKind::NodeRpcError
        | ErrorKind::NodeAuthFailed
        | ErrorKind::NodeForbidden
        | ErrorKind::NodeBadReply
        | ErrorKind::NodeTxMissing
        | ErrorKind::HistoryUnavailable => StatusCode::BAD_GATEWAY,
        ErrorKind::NodeUnreachable
        | ErrorKind::NodeBusy
        | ErrorKind::NodeCookieUnreadable
        | ErrorKind::ScannerNotConfigured => StatusCode::SERVICE_UNAVAILABLE,
        // The server's own detector thresholds: no request sets them.
        ErrorKind::EngineMisconfigured | ErrorKind::InternalError => {
            StatusCode::INTERNAL_SERVER_ERROR
        }
    }
}

impl ApiError {
    /// The `error` object of a failure, the operator told in the log what the
    /// object leaves out: the cookie file the API could not read.
    pub(crate) fn failure_body(&self) -> ErrorBody {
        if let Self::Analysis(AnalysisError::CookieUnreadable {
            path: Some(path), ..
        }) = self
        {
            tracing::warn!(cookie = %path.display(), "{self}");
        }
        self.body()
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = self.status_code();
        let body = Json(ErrorResponse {
            error: self.failure_body(),
        });
        (status, body).into_response()
    }
}

#[derive(Debug, Serialize)]
struct ErrorResponse {
    error: ErrorBody,
}

/// What a client can rely on: `code` and `message` are always present;
/// the other fields only for the codes that name them.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct ErrorBody {
    pub(crate) code: &'static str,
    pub(crate) message: String,
    /// The input an `invalid_input` is about, when the scan knows it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) input: Option<InputBody>,
    /// The RPC method the node answered with an error, for `node_rpc_error`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) rpc_method: Option<String>,
    /// Bitcoin Core's JSON-RPC error code, for `node_rpc_error` and a
    /// `node_busy` that came with one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) rpc_code: Option<i64>,
    /// Why the node cannot serve the history, for `history_unavailable`:
    /// `no_wallet_support`, `pruned`, `assumeutxo` or `no_txindex`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) reason: Option<&'static str>,
    /// The transaction, for `not_found` and `node_tx_missing`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) txid: Option<String>,
    /// The pasted output's index, for a `not_found` looked up for one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) vout: Option<u32>,
    /// Set for `history_too_large`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) of: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) tx_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) limit: Option<u64>,
}

/// Which input: `kind` is `descriptor`, `own_descriptor` or `pasted_addresses`,
/// `index` its position from 1 when known.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct InputBody {
    pub(crate) kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) index: Option<usize>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::Hash;
    use stealth_engine::error::{CookieProblem, HistoryOf, HistoryUnavailableReason, InputRef};

    fn rpc(code: i64) -> AnalysisError {
        AnalysisError::rpc("getrawtransaction", String::new(), code, "boom")
    }

    fn txid() -> bitcoin::Txid {
        bitcoin::Txid::from_byte_array([7; 32])
    }

    /// A log writer the test reads back.
    #[derive(Clone)]
    struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_failure_logs_the_cookie_file_its_body_never_names() {
        let logged = Captured(Default::default());
        let writer = logged.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        let error = ApiError::from(AnalysisError::cookie_unreadable(
            Some("/srv/node/.cookie".into()),
            CookieProblem::Malformed,
        ));
        // A failed job's error goes through the same call as a failed request.
        let body = tracing::subscriber::with_default(subscriber, || error.failure_body());
        let log = String::from_utf8(logged.0.lock().unwrap().clone()).unwrap();
        assert!(log.contains("/srv/node/.cookie"), "{log}");
        assert!(!body.message.contains("/srv/node"), "{}", body.message);
    }

    #[test]
    fn each_error_answers_its_own_status_and_code() {
        let cases = [
            (
                AnalysisError::invalid_input(InputRef::Descriptor(1), "x"),
                400,
                "invalid_input",
            ),
            (
                AnalysisError::empty_descriptor(InputRef::Descriptor(1)),
                400,
                "invalid_input",
            ),
            (
                AnalysisError::private_key_detected(InputRef::Descriptor(1)),
                400,
                "invalid_input",
            ),
            (
                AnalysisError::multisig_key_unsupported(InputRef::Descriptor(1)),
                400,
                "invalid_input",
            ),
            (
                AnalysisError::transaction_not_found(txid(), None, "x"),
                404,
                "not_found",
            ),
            (
                AnalysisError::wallet_transaction_missing(txid(), "x"),
                502,
                "node_tx_missing",
            ),
            (AnalysisError::cancelled(true), 409, "cancelled"),
            (
                AnalysisError::history_too_large(HistoryOf::Wallet, 2, 1),
                422,
                "history_too_large",
            ),
            (rpc(-8), 502, "node_rpc_error"),
            (AnalysisError::auth("x"), 502, "node_auth_failed"),
            (
                AnalysisError::rpc_forbidden("listunspent", String::new()),
                502,
                "node_forbidden",
            ),
            (AnalysisError::unexpected_reply("x"), 502, "node_bad_reply"),
            (
                AnalysisError::history_unavailable(HistoryUnavailableReason::Pruned, "x"),
                502,
                "history_unavailable",
            ),
            (AnalysisError::transport("x"), 503, "node_unreachable"),
            (AnalysisError::node_busy("x", Some(-28)), 503, "node_busy"),
            (
                AnalysisError::cookie_unreadable(None, CookieProblem::NotFound),
                503,
                "node_cookie_unreadable",
            ),
            (AnalysisError::config("x"), 503, "scanner_not_configured"),
            (
                AnalysisError::no_credentials(),
                503,
                "scanner_not_configured",
            ),
            (AnalysisError::internal("x"), 500, "internal_error"),
            (
                AnalysisError::invalid_thresholds("0 > 50"),
                500,
                "engine_misconfigured",
            ),
        ];
        for (error, status, code) in cases {
            let label = format!("{error:?}");
            let error = ApiError::from(error);
            assert_eq!(error.status_code().as_u16(), status, "{label}");
            assert_eq!(error.error_code(), code, "{label}");
        }
    }

    #[test]
    fn a_transaction_the_node_does_not_know_names_it_in_the_body() {
        let error = ApiError::from(AnalysisError::transaction_not_found(
            txid(),
            Some(3),
            "getrawtransaction: gone",
        ));
        assert_eq!(error.status_code(), StatusCode::NOT_FOUND);
        let body = serde_json::to_value(error.body()).unwrap();
        assert_eq!(body["txid"], txid().to_string(), "{body}");
        assert_eq!(body["vout"], 3, "{body}");
    }

    #[test]
    fn an_rpc_error_body_keeps_cores_code() {
        let body = serde_json::to_value(ApiError::from(rpc(-5)).body()).unwrap();
        assert_eq!(
            body,
            serde_json::json!({
                "code": "node_rpc_error",
                "message": "getrawtransaction: boom (RPC error -5)",
                "rpc_method": "getrawtransaction",
                "rpc_code": -5,
            })
        );
    }

    #[test]
    fn an_input_error_body_names_the_input() {
        let body = serde_json::to_value(
            ApiError::from(AnalysisError::invalid_input(
                InputRef::Descriptor(2),
                "Address is not valid",
            ))
            .body(),
        )
        .unwrap();
        assert_eq!(
            body["input"],
            serde_json::json!({ "kind": "descriptor", "index": 2 })
        );
        let pasted = serde_json::to_value(
            ApiError::from(AnalysisError::invalid_input(
                InputRef::PastedAddresses,
                "Address is not valid",
            ))
            .body(),
        )
        .unwrap();
        assert_eq!(
            pasted["input"],
            serde_json::json!({ "kind": "pasted_addresses" })
        );
    }

    #[test]
    fn a_history_the_node_cannot_serve_says_why() {
        let body = serde_json::to_value(
            ApiError::from(AnalysisError::history_unavailable(
                HistoryUnavailableReason::NoTxindex,
                "needs -txindex",
            ))
            .body(),
        )
        .unwrap();
        assert_eq!(body["code"], "history_unavailable", "{body}");
        assert_eq!(body["reason"], "no_txindex", "{body}");
    }

    #[test]
    fn a_cookie_error_body_never_names_the_servers_path() {
        let body = serde_json::to_value(
            ApiError::from(AnalysisError::cookie_unreadable(
                Some("/home/operator/.bitcoin/.cookie".into()),
                CookieProblem::Malformed,
            ))
            .body(),
        )
        .unwrap();
        assert!(!body.to_string().contains("operator"), "{body}");
    }

    #[test]
    fn a_wallet_still_rescanning_is_busy_and_keeps_cores_code() {
        let error = ApiError::from(AnalysisError::node_busy(
            "importdescriptors: Wallet is currently rescanning",
            Some(-4),
        ));
        assert_eq!(error.status_code(), StatusCode::SERVICE_UNAVAILABLE);
        let body = serde_json::to_value(error.body()).unwrap();
        assert_eq!(
            body,
            serde_json::json!({
                "code": "node_busy",
                "message": "importdescriptors: Wallet is currently rescanning",
                "rpc_code": -4,
            })
        );
        let full_queue = ApiError::from(AnalysisError::node_busy("getblockcount: 503", None));
        let body = serde_json::to_value(full_queue.body()).unwrap();
        assert!(body.get("rpc_code").is_none(), "{body}");
    }

    #[test]
    fn a_body_without_extra_fields_has_only_code_and_message() {
        let body = serde_json::to_value(ApiError::bad_request("no input").body()).unwrap();
        assert_eq!(
            body,
            serde_json::json!({ "code": "invalid_input", "message": "no input" })
        );
    }
}
