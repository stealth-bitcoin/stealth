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
            | Self::Analysis(AnalysisError::DescriptorNormalization { .. }) => {
                StatusCode::BAD_REQUEST
            }
            Self::Analysis(AnalysisError::HistoryTooLarge { .. }) => {
                StatusCode::UNPROCESSABLE_ENTITY
            }
            Self::Analysis(AnalysisError::EnvironmentUnavailable { .. })
            | Self::Analysis(AnalysisError::TransactionNotFound { .. })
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
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = self.status_code();
        let message = self.to_string();
        let code = self.error_code();
        let (of, tx_count, limit) = match self {
            Self::Analysis(AnalysisError::HistoryTooLarge {
                of,
                tx_count,
                limit,
                ..
            }) => (Some(history_of_name(of)), Some(tx_count), Some(limit)),
            _ => (None, None, None),
        };
        let body = Json(ErrorResponse {
            error: ErrorDetails {
                code,
                message,
                of,
                tx_count,
                limit,
            },
        });
        (status, body).into_response()
    }
}

#[derive(Debug, Serialize)]
struct ErrorResponse {
    error: ErrorDetails,
}

#[derive(Debug, Serialize)]
struct ErrorDetails {
    code: &'static str,
    message: String,
    /// Set for `history_too_large`.
    #[serde(skip_serializing_if = "Option::is_none")]
    of: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tx_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    limit: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::Hash;

    #[test]
    fn node_side_failures_are_bad_gateway() {
        for error in [
            AnalysisError::environment_unavailable("down"),
            AnalysisError::transaction_not_found(
                bitcoin::Txid::from_byte_array([7; 32]),
                None,
                "gone",
            ),
            AnalysisError::history_unavailable(
                stealth_engine::error::HistoryUnavailableReason::Pruned,
                "pruned",
            ),
            AnalysisError::rpc_forbidden("listunspent", String::new()),
        ] {
            assert_eq!(ApiError::from(error).status_code(), StatusCode::BAD_GATEWAY);
        }
    }

    #[test]
    fn invalid_thresholds_are_the_servers_fault_as_no_request_sets_them() {
        let error = ApiError::from(AnalysisError::invalid_thresholds("43 >= 43"));
        assert_eq!(error.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(error.error_code(), "scan_failed");
    }
}
