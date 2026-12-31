//! Request extractors whose rejections answer with the API's error object.
//!
//! Axum's own rejections are plain text, and the one for a body serde cannot read
//! quotes the value it choked on, which may be a descriptor holding a key.

use axum::body::Bytes;
use axum::extract::{FromRequest, FromRequestParts, Path, Request};
use axum::http::{header, request::Parts, StatusCode};
use serde::de::DeserializeOwned;

use crate::error::ApiError;

/// A JSON body, read by serde; a body it cannot read is named by line and column.
pub(crate) struct JsonBody<T>(pub(crate) T);

impl<T: DeserializeOwned, S: Send + Sync> FromRequest<S> for JsonBody<T> {
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        if !is_json(req.headers().get(header::CONTENT_TYPE)) {
            return Err(ApiError::rejected(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "the request body must be JSON, with Content-Type: application/json",
            ));
        }
        let bytes = Bytes::from_request(req, state).await.map_err(|rejection| {
            let status = rejection.status();
            let message = if status == StatusCode::PAYLOAD_TOO_LARGE {
                "the request body is too large: the limit is 2 MiB"
            } else {
                "the request body cannot be read"
            };
            ApiError::rejected(status, message)
        })?;
        serde_json::from_slice(&bytes).map(Self).map_err(|error| {
            let (status, what) = match error.classify() {
                serde_json::error::Category::Data => (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "not what this route takes",
                ),
                serde_json::error::Category::Eof => (StatusCode::BAD_REQUEST, "it ends early"),
                serde_json::error::Category::Syntax | serde_json::error::Category::Io => {
                    (StatusCode::BAD_REQUEST, "it is not valid JSON")
                }
            };
            ApiError::rejected(
                status,
                format!(
                    "the request body cannot be read at line {}, column {}: {what}",
                    error.line(),
                    error.column()
                ),
            )
        })
    }
}

/// `application/json`, or a type ending in `+json`, as axum's own `Json` takes.
fn is_json(content_type: Option<&header::HeaderValue>) -> bool {
    let Some(essence) = content_type
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(|value| value.trim().to_ascii_lowercase())
    else {
        return false;
    };
    essence == "application/json"
        || (essence.starts_with("application/") && essence.ends_with("+json"))
}

/// A path parameter; one that cannot be read is invalid input.
pub(crate) struct PathParam<T>(pub(crate) T);

impl<T: DeserializeOwned + Send, S: Send + Sync> FromRequestParts<S> for PathParam<T> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        Path::<T>::from_request_parts(parts, state)
            .await
            .map(|Path(value)| Self(value))
            .map_err(|rejection| ApiError::rejected(rejection.status(), "the path cannot be read"))
    }
}
