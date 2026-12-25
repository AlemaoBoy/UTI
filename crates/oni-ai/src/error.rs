//! Error type shared by every provider.

/// Maximum size, in bytes, of a provider error body kept in [`AiError::Status`].
pub const MAX_ERROR_BODY_BYTES: usize = 8 * 1024;

/// Errors returned by the AI adapter layer.
///
/// Values of this type never contain the configured API key: provider code
/// redacts the key from every message and from non-2xx response bodies before
/// constructing an error, and `Status.body` is always capped at
/// [`MAX_ERROR_BODY_BYTES`] bytes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AiError {
    /// The HTTP request could not be sent or the connection failed.
    #[error("HTTP request failed: {0}")]
    Http(String),

    /// The provider answered with a non-success HTTP status code.
    ///
    /// `body` is the sanitized, UTF-8 lossy view of the response body,
    /// truncated to at most [`MAX_ERROR_BODY_BYTES`] bytes.
    #[error("provider returned HTTP {code}: {body}")]
    Status {
        /// HTTP status code.
        code: u16,
        /// Sanitized and truncated response body.
        body: String,
    },

    /// The provider response was malformed or signalled an in-stream error.
    #[error("invalid provider response: {0}")]
    Protocol(String),

    /// The provider configuration is invalid.
    #[error("invalid provider configuration: {0}")]
    Config(String),

    /// An I/O error happened while reading a response stream or body.
    #[error("I/O error: {0}")]
    Io(String),
}

impl AiError {
    /// Returns a copy of the error with `secret` replaced by `***` in every
    /// text field. [`AiError::Status::body`] is re-truncated afterwards so the
    /// byte cap still holds even if replacement grows the string.
    pub(crate) fn redacted(&self, secret: &str) -> Self {
        match self {
            Self::Http(message) => Self::Http(redact_secret(message, secret)),
            Self::Status { code, body } => Self::Status {
                code: *code,
                body: truncate_utf8(&redact_secret(body, secret), MAX_ERROR_BODY_BYTES),
            },
            Self::Protocol(message) => Self::Protocol(redact_secret(message, secret)),
            Self::Config(message) => Self::Config(redact_secret(message, secret)),
            Self::Io(message) => Self::Io(redact_secret(message, secret)),
        }
    }
}

/// Replaces every occurrence of `secret` with `***`.
///
/// An empty secret is treated as "nothing to redact" so callers cannot turn
/// arbitrary text into asterisks by passing an empty string.
pub(crate) fn redact_secret(text: &str, secret: &str) -> String {
    if secret.is_empty() {
        text.to_string()
    } else {
        text.replace(secret, "***")
    }
}

/// Truncates `text` to at most `max_bytes` bytes without splitting a UTF-8
/// scalar value.
pub(crate) fn truncate_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}
