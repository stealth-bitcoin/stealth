use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde::Serialize;
use thiserror::Error;

use stealth_engine::error::{AnalysisError, HistoryOf};

/// Whose history a stop at the limit counted, as the API names it.
pub(crate) fn history_of_name(of: HistoryOf) -> &'static str {
    of.name()
}

#[derive(Debug, Error)]
pub enum ApiError {
    #[error("{0}")]
    BadRequest(String),
    #[error("{0}")]
    NotFound(String),
    #[error("analysis failed: {0}")]
    Analysis(#[from] AnalysisError),
    #[error("scanner not configured – set STEALTH_RPC_URL")]
    ScannerNotConfigured,
    #[error("internal error: {0}")]
    Internal(String),
}

impl ApiError {
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::BadRequest(message.into())
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::NotFound(message.into())
    }

    fn status_code(&self) -> StatusCode {
        match self {
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::Analysis(AnalysisError::EmptyDescriptor { .. })
            | Self::Analysis(AnalysisError::InvalidInput { .. }) => StatusCode::BAD_REQUEST,
            Self::Analysis(AnalysisError::HistoryTooLarge { .. }) => {
                StatusCode::UNPROCESSABLE_ENTITY
            }
            Self::Analysis(AnalysisError::Rpc { .. })
            | Self::Analysis(AnalysisError::Transport { .. })
            | Self::Analysis(AnalysisError::Auth { .. })
            | Self::Analysis(AnalysisError::Config { .. })
            | Self::Analysis(AnalysisError::NodeBusy { .. })
            | Self::Analysis(AnalysisError::UnexpectedReply { .. })
            | Self::Analysis(AnalysisError::Cancelled { .. })
            | Self::Analysis(AnalysisError::Internal { .. })
            | Self::Analysis(AnalysisError::CookieUnreadable { .. })
            | Self::Analysis(AnalysisError::NoCredentials { .. })
            | Self::Analysis(AnalysisError::TransactionNotFound { .. })
            | Self::Analysis(AnalysisError::WalletTransactionMissing { .. })
            | Self::Analysis(AnalysisError::HistoryUnavailable { .. })
            | Self::Analysis(AnalysisError::RpcForbidden { .. }) => StatusCode::BAD_GATEWAY,
            Self::Analysis(_) => StatusCode::INTERNAL_SERVER_ERROR,
            Self::ScannerNotConfigured => StatusCode::SERVICE_UNAVAILABLE,
            Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    fn error_code(&self) -> &'static str {
        match self {
            Self::BadRequest(_) => "bad_request",
            Self::NotFound(_) => "not_found",
            Self::Analysis(AnalysisError::HistoryTooLarge { .. }) => "history_too_large",
            Self::Analysis(_) => "scan_failed",
            Self::ScannerNotConfigured => "scanner_not_configured",
            Self::Internal(_) => "internal_error",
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
            }) => (Some(history_of_name(*of)), Some(*tx_count), Some(*limit)),
            _ => (None, None, None),
        };
        ErrorBody {
            code: self.error_code(),
            message: self.to_string(),
            of,
            tx_count,
            limit,
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = self.status_code();
        let body = Json(ErrorResponse { error: self.body() });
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
    /// Set for `history_too_large`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) of: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) tx_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) limit: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::Hash;
    use stealth_engine::error::{CookieProblem, HistoryUnavailableReason};

    #[test]
    fn node_side_failures_are_bad_gateway() {
        for error in [
            AnalysisError::transport("down"),
            AnalysisError::transaction_not_found(
                bitcoin::Txid::from_byte_array([7; 32]),
                None,
                "gone",
            ),
            AnalysisError::history_unavailable(HistoryUnavailableReason::Pruned, "pruned"),
            AnalysisError::cookie_unreadable(None, CookieProblem::NotFound),
            AnalysisError::no_credentials(),
            AnalysisError::rpc_forbidden("listunspent", String::new()),
        ] {
            assert_eq!(ApiError::from(error).status_code(), StatusCode::BAD_GATEWAY);
        }
    }

    // The variants split out of the environment error keep its 502 until the
    // API answers each by its cause.
    #[test]
    fn the_variants_split_from_the_environment_error_keep_its_status() {
        for error in [
            AnalysisError::rpc("getblockcount", String::new(), -1, "Loading block index..."),
            AnalysisError::auth("refused"),
            AnalysisError::config("not http://host:port"),
            AnalysisError::node_busy("busy", None),
            AnalysisError::unexpected_reply("not JSON"),
            AnalysisError::cancelled(true),
            AnalysisError::internal("system clock"),
            AnalysisError::wallet_transaction_missing(
                bitcoin::Txid::from_byte_array([7; 32]),
                "listed, then gone",
            ),
        ] {
            let label = format!("{error:?}");
            let error = ApiError::from(error);
            assert_eq!(error.status_code(), StatusCode::BAD_GATEWAY, "{label}");
            assert_eq!(error.error_code(), "scan_failed", "{label}");
        }
    }

    #[test]
    fn a_descriptor_the_node_cannot_parse_is_a_bad_request_with_its_code_unchanged() {
        let error = ApiError::from(AnalysisError::invalid_input(
            stealth_engine::error::InputRef::Descriptor(1),
            "Address is not valid",
        ));
        assert_eq!(error.status_code(), StatusCode::BAD_REQUEST);
        // The code changes once, with every other, when the API answers each kind.
        assert_eq!(error.error_code(), "scan_failed");
    }

    #[test]
    fn invalid_thresholds_are_the_servers_fault_as_no_request_sets_them() {
        let error = ApiError::from(AnalysisError::invalid_thresholds("43 >= 43"));
        assert_eq!(error.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(error.error_code(), "scan_failed");
    }
}
