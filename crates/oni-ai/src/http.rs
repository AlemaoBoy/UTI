//! Shared HTTP, URL, request-validation and response helpers used by the
//! provider adapters.

use std::io::Read;
use std::time::Duration;

use reqwest::blocking::{Client, Response};
use reqwest::header::{
    HeaderMap, HeaderName, HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE,
};
use reqwest::{Url};
use serde_json::Value;

use crate::error::{redact_secret, truncate_utf8, AiError, MAX_ERROR_BODY_BYTES};
use crate::sse::{SseEvent, SseParser};
use crate::types::{ChatRequest, ProviderKind, Role};

/// Timeout for establishing the TCP/TLS connection.
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Per-operation timeout for the blocking client.
///
/// `reqwest::blocking` applies this timer to each individual read/write wait,
/// not to the lifetime of a streaming response, so long SSE streams stay open
/// as long as chunks keep arriving within this window.
pub(crate) const IO_TIMEOUT: Duration = Duration::from_secs(120);

/// Maximum bytes read from a non-2xx body before redaction/truncation.
const MAX_ERROR_READ_BYTES: u64 = 64 * 1024;

/// Maximum bytes accepted for a non-streaming JSON response body.
const MAX_JSON_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum bytes kept from a provider-supplied error detail.
pub(crate) const MAX_PROTOCOL_DETAIL_BYTES: usize = 2048;

/// Which authentication header scheme a provider uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthMode {
    /// `Authorization: Bearer <key>` (OpenAI-compatible APIs).
    Bearer,
    /// `x-api-key: <key>` (Anthropic).
    XApiKey,
}

/// Whether the SSE consumer wants more events or has reached its terminal one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SseFlow {
    Continue,
    Stop,
}

/// Validates an API key before it is placed in an HTTP header.
///
/// The returned error never includes the key.
pub(crate) fn validate_api_key(api_key: &str) -> Result<(), AiError> {
    if api_key.is_empty() || api_key.trim() != api_key {
        return Err(AiError::Config(
            "API key must not be empty or contain surrounding whitespace".to_string(),
        ));
    }
    // Header values are bytes; restrict to visible ASCII so control characters
    // (CR/LF) can never reach a header and non-ASCII cannot be mis-encoded.
    if !api_key.bytes().all(|byte| (0x21..=0x7e).contains(&byte)) {
        return Err(AiError::Config(
            "API key contains characters that are not valid in an HTTP header".to_string(),
        ));
    }
    Ok(())
}

/// Parses and validates a provider base URL, falling back to the provider's
/// default. Credentials, query strings and fragments are rejected so endpoint
/// construction is a plain path join.
pub(crate) fn resolve_base_url(
    kind: ProviderKind,
    configured: Option<&str>,
) -> Result<Url, AiError> {
    let raw = configured.unwrap_or_else(|| kind.default_base_url()).trim();
    if raw.is_empty() {
        return Err(AiError::Config("base URL must not be empty".to_string()));
    }
    let url = Url::parse(raw)
        .map_err(|_| AiError::Config("base URL is not a valid absolute URL".to_string()))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(AiError::Config(
            "base URL scheme must be http or https".to_string(),
        ));
    }
    if url.host_str().is_none() {
        return Err(AiError::Config(
            "base URL must include a host".to_string(),
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(AiError::Config(
            "base URL must not include a query string or fragment".to_string(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(AiError::Config(
            "base URL must not embed credentials".to_string(),
        ));
    }
    Ok(url)
}

/// Returns true when the URL path ends in a version segment such as `/v1` or
/// `/v4` (case-insensitive `v` followed only by ASCII digits).
fn path_has_version_suffix(path: &str) -> bool {
    let last = match path.trim_end_matches('/').rsplit('/').next() {
        Some(segment) => segment,
        None => return false,
    };
    let rest = match last.strip_prefix('v').or_else(|| last.strip_prefix('V')) {
        Some(rest) => rest,
        None => return false,
    };
    !rest.is_empty() && rest.bytes().all(|byte| byte.is_ascii_digit())
}

/// Builds a provider endpoint from a validated base URL.
///
/// `with_version` is appended when the base path already ends in `/vN`;
/// otherwise `without_version` (which carries `/v1/...`) is appended.
pub(crate) fn endpoint_for(base: &Url, with_version: &str, without_version: &str) -> String {
    let root = base.as_str().trim_end_matches('/');
    if path_has_version_suffix(base.path()) {
        format!("{root}{with_version}")
    } else {
        format!("{root}{without_version}")
    }
}

/// Creates the blocking HTTP client used by providers.
pub(crate) fn build_client() -> Result<Client, AiError> {
    Client::builder()
        .timeout(Some(IO_TIMEOUT))
        .connect_timeout(Some(CONNECT_TIMEOUT))
        // Never follow redirects: a redirected POST could leak credentials or
        // silently change the endpoint. 3xx becomes a normal Status error.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|error| {
            AiError::Http(truncate_utf8(
                &format!("failed to initialize HTTP client: {error}"),
                MAX_PROTOCOL_DETAIL_BYTES,
            ))
        })
}

/// Sends a JSON POST and returns the raw response regardless of status.
pub(crate) fn post_json(
    client: &Client,
    endpoint: &str,
    auth: AuthMode,
    api_key: &str,
    extra_headers: &[(&'static str, &'static str)],
    payload: &[u8],
) -> Result<Response, AiError> {
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(ACCEPT, HeaderValue::from_static("text/event-stream"));

    match auth {
        AuthMode::Bearer => {
            let value = HeaderValue::from_str(&format!("Bearer {api_key}")).map_err(|_| {
                AiError::Config(
                    "API key contains characters that are not valid in an HTTP header".to_string(),
                )
            })?;
            headers.insert(AUTHORIZATION, value);
        }
        AuthMode::XApiKey => {
            let value = HeaderValue::from_str(api_key).map_err(|_| {
                AiError::Config(
                    "API key contains characters that are not valid in an HTTP header".to_string(),
                )
            })?;
            headers.insert(HeaderName::from_static("x-api-key"), value);
        }
    }

    for (name, value) in extra_headers {
        headers.insert(HeaderName::from_static(name), HeaderValue::from_static(value));
    }

    client
        .post(endpoint)
        .headers(headers)
        .body(payload.to_vec())
        .send()
        .map_err(|error| {
            let detail = redact_secret(&format!("{error}"), api_key);
            AiError::Http(truncate_utf8(&detail, MAX_PROTOCOL_DETAIL_BYTES))
        })
}

/// Builds the sanitized and bounded [`AiError::Status`] for a non-2xx response.
pub(crate) fn status_error(response: Response, status: u16, api_key: &str) -> AiError {
    let mut limited = response.take(MAX_ERROR_READ_BYTES);
    let mut bytes = Vec::new();
    // A failure while reading an error body still leaves a usable Status error
    // with whatever bytes arrived; the status code is the primary information.
    let _ = limited.read_to_end(&mut bytes);
    let text = String::from_utf8_lossy(&bytes);
    let redacted = redact_secret(&text, api_key);
    let body = truncate_utf8(&redacted, MAX_ERROR_BODY_BYTES);
    AiError::Status { code: status, body }
}

/// Returns true when the response advertises an SSE content type.
pub(crate) fn response_is_sse(response: &Response) -> bool {
    response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(|value| {
            value
                .trim()
                .to_ascii_lowercase()
                .starts_with("text/event-stream")
        })
        .unwrap_or(false)
}

/// Reads a non-streaming JSON response body with a hard byte cap.
pub(crate) fn read_json_response(response: Response, api_key: &str) -> Result<Value, AiError> {
    let mut limited = response.take((MAX_JSON_RESPONSE_BYTES as u64) + 1);
    let mut bytes = Vec::new();
    limited.read_to_end(&mut bytes).map_err(|error| {
        let detail = redact_secret(&format!("failed reading response body: {error}"), api_key);
        AiError::Io(truncate_utf8(&detail, MAX_PROTOCOL_DETAIL_BYTES))
    })?;
    if bytes.len() > MAX_JSON_RESPONSE_BYTES {
        return Err(AiError::Protocol(format!(
            "response body exceeds {MAX_JSON_RESPONSE_BYTES} bytes"
        )));
    }
    serde_json::from_slice::<Value>(&bytes).map_err(|error| {
        AiError::Protocol(format!("invalid JSON response body: {error}"))
    })
}

/// Streams SSE events from `response` into `on_event`.
///
/// `on_event` returns [`SseFlow::Stop`] after handling a terminal event (for
/// example `[DONE]` or `message_stop`) so the caller does not depend on the
/// server closing the TCP connection immediately afterwards.
pub(crate) fn read_sse<F>(
    mut response: Response,
    api_key: &str,
    mut on_event: F,
) -> Result<(), AiError>
where
    F: FnMut(SseEvent) -> Result<SseFlow, AiError>,
{
    let mut parser = SseParser::new();
    let mut buffer = [0u8; 8192];

    loop {
        let read = match response.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                let detail =
                    redact_secret(&format!("failed reading response stream: {error}"), api_key);
                return Err(AiError::Io(truncate_utf8(&detail, MAX_PROTOCOL_DETAIL_BYTES)));
            }
        };

        let events = parser
            .feed(&buffer[..read])
            .map_err(|error| AiError::Protocol(format!("invalid SSE stream: {error}")))?;
        for event in events {
            if matches!(on_event(event)?, SseFlow::Stop) {
                return Ok(());
            }
        }
    }

    let events = parser
        .finish()
        .map_err(|error| AiError::Protocol(format!("invalid SSE stream: {error}")))?;
    for event in events {
        if matches!(on_event(event)?, SseFlow::Stop) {
            return Ok(());
        }
    }
    Ok(())
}

/// Validates fields shared by every provider before building a request body.
pub(crate) fn validate_request(request: &ChatRequest) -> Result<(), AiError> {
    if request.model.trim().is_empty() {
        return Err(AiError::Config("model must not be empty".to_string()));
    }
    if request.max_tokens == Some(0) {
        return Err(AiError::Config(
            "max_tokens must be greater than zero".to_string(),
        ));
    }
    if let Some(temperature) = request.temperature {
        if !temperature.is_finite() {
            return Err(AiError::Config(
                "temperature must be a finite number".to_string(),
            ));
        }
    }
    for message in &request.messages {
        if message.role == Role::Tool {
            let has_id = message
                .tool_call_id
                .as_deref()
                .map(|id| !id.trim().is_empty())
                .unwrap_or(false);
            if !has_id {
                return Err(AiError::Config(
                    "tool message is missing tool_call_id".to_string(),
                ));
            }
        }
    }
    Ok(())
}

/// Converts an optional temperature into a JSON number, rejecting non-finite
/// values because JSON cannot represent NaN or infinity.
pub(crate) fn temperature_value(temperature: Option<f32>) -> Result<Option<Value>, AiError> {
    let some = match temperature {
        None => return Ok(None),
        Some(value) => value,
    };
    if !some.is_finite() {
        return Err(AiError::Config(
            "temperature must be a finite number".to_string(),
        ));
    }
    let number = serde_json::Number::from_f64(f64::from(some)).ok_or_else(|| {
        AiError::Config("temperature must be a finite number".to_string())
    })?;
    Ok(Some(Value::Number(number)))
}

/// Builds a protocol error whose provider-supplied detail is bounded. The
/// provider's `chat_stream` wrapper redacts the API key from the final error.
pub(crate) fn protocol_error(prefix: &str, detail: &str) -> AiError {
    AiError::Protocol(format!(
        "{prefix}: {}",
        truncate_utf8(detail, MAX_PROTOCOL_DETAIL_BYTES)
    ))
}

/// Extracts a readable message from a provider error JSON value.
///
/// Accepts `{"error": ...}`, `{"error": {"type", "code", "message"}}`, plain
/// strings and arbitrary JSON values.
pub(crate) fn describe_error_value(value: &Value) -> String {
    let target = match value.get("error") {
        Some(error) if !error.is_null() => error,
        _ => value,
    };
    match target {
        Value::String(text) => text.clone(),
        Value::Object(object) => {
            let mut parts: Vec<String> = Vec::new();
            if let Some(kind) = object.get("type").and_then(Value::as_str) {
                if !kind.is_empty() {
                    parts.push(kind.to_string());
                }
            }
            if let Some(code) = object.get("code") {
                if !code.is_null() {
                    let code_text = match code {
                        Value::String(text) => text.clone(),
                        other => other.to_string(),
                    };
                    if !code_text.is_empty() && !parts.iter().any(|part| part == &code_text) {
                        parts.push(code_text);
                    }
                }
            }
            if let Some(message) = object.get("message").and_then(Value::as_str) {
                if !message.is_empty() && !parts.iter().any(|part| part == message) {
                    parts.push(message.to_string());
                }
            }
            if parts.is_empty() {
                target.to_string()
            } else {
                parts.join(": ")
            }
        }
        Value::Null => "unknown provider error".to_string(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_resolution_handles_versioned_and_plain_bases() {
        let deepseek = Url::parse("https://api.deepseek.com").unwrap();
        assert_eq!(
            endpoint_for(&deepseek, "/chat/completions", "/v1/chat/completions"),
            "https://api.deepseek.com/v1/chat/completions"
        );

        let openai = Url::parse("https://api.openai.com/v1").unwrap();
        assert_eq!(
            endpoint_for(&openai, "/chat/completions", "/v1/chat/completions"),
            "https://api.openai.com/v1/chat/completions"
        );

        let openai_slash = Url::parse("https://api.openai.com/v1/").unwrap();
        assert_eq!(
            endpoint_for(&openai_slash, "/chat/completions", "/v1/chat/completions"),
            "https://api.openai.com/v1/chat/completions"
        );

        let custom = Url::parse("http://127.0.0.1:11434/api/v4").unwrap();
        assert_eq!(
            endpoint_for(&custom, "/chat/completions", "/v1/chat/completions"),
            "http://127.0.0.1:11434/api/v4/chat/completions"
        );

        let anthropic = Url::parse("https://api.anthropic.com").unwrap();
        assert_eq!(
            endpoint_for(&anthropic, "/messages", "/v1/messages"),
            "https://api.anthropic.com/v1/messages"
        );

        let anthropic_v1 = Url::parse("https://gateway.example/anthropic/v1").unwrap();
        assert_eq!(
            endpoint_for(&anthropic_v1, "/messages", "/v1/messages"),
            "https://gateway.example/anthropic/v1/messages"
        );

        let local = Url::parse("http://127.0.0.1:8080").unwrap();
        assert_eq!(
            endpoint_for(&local, "/messages", "/v1/messages"),
            "http://127.0.0.1:8080/v1/messages"
        );

        assert!(!path_has_version_suffix("/v1beta"));
        assert!(!path_has_version_suffix("/v"));
        assert!(!path_has_version_suffix("/api/version"));
        assert!(path_has_version_suffix("/v2/"));
        assert!(path_has_version_suffix("/api/V12"));
    }

    #[test]
    fn base_url_resolution_uses_defaults_and_rejects_bad_urls() {
        let base = resolve_base_url(ProviderKind::DeepSeek, None).unwrap();
        assert_eq!(base.as_str(), "https://api.deepseek.com/");
        let base = resolve_base_url(ProviderKind::OpenAi, Some(" https://example.test/v1 ")).unwrap();
        assert_eq!(base.as_str(), "https://example.test/v1");
        let local = resolve_base_url(ProviderKind::Anthropic, Some("http://127.0.0.1:9")).unwrap();
        assert_eq!(local.as_str(), "http://127.0.0.1:9/");

        for bad in [
            "",
            "   ",
            "not a url",
            "ftp://example.test/v1",
            "file:///etc/passwd",
            "https://example.test/v1?x=1",
            "https://example.test/v1#frag",
            "https://user:password@example.test/v1",
        ] {
            let error = resolve_base_url(ProviderKind::OpenAi, Some(bad)).unwrap_err();
            assert!(matches!(error, AiError::Config(_)), "bad URL {bad:?} -> {error:?}");
            assert!(!error.to_string().contains("password"));
        }
    }

    #[test]
    fn api_key_validation_rejects_empty_whitespace_and_header_injection() {
        assert!(validate_api_key("sk-valid_KEY.123+abc/=").is_ok());

        for bad in ["", "   ", " sk-leading", "sk-trailing\n", "sk-\r\nX-Evil: 1", "sk-chave-ç"] {
            let error = validate_api_key(bad).unwrap_err();
            match error {
                AiError::Config(_) => {}
                other => panic!("unexpected error variant: {other:?}"),
            }
            let rendered = error.to_string();
            if !bad.trim().is_empty() {
                assert!(!rendered.contains(bad.trim()));
            }
        }
    }

    #[test]
    fn request_validation_rejects_bad_model_limits_temperature_and_tool_results() {
        use crate::types::{Message, ToolCall};

        let mut request = ChatRequest::new("m", vec![Message::user("oi")]);
        assert!(validate_request(&request).is_ok());

        request.max_tokens = Some(0);
        assert!(matches!(validate_request(&request), Err(AiError::Config(_))));
        request.max_tokens = Some(10);

        request.temperature = Some(f32::NAN);
        assert!(matches!(validate_request(&request), Err(AiError::Config(_))));
        request.temperature = Some(0.5);
        assert!(validate_request(&request).is_ok());

        request.model = "  ".to_string();
        assert!(matches!(validate_request(&request), Err(AiError::Config(_))));
        request.model = "m".to_string();

        let mut broken_tool = Message::tool_result("id", "tool", "ok");
        broken_tool.tool_call_id = Some("  ".to_string());
        request.messages.push(broken_tool);
        assert!(matches!(validate_request(&request), Err(AiError::Config(_))));

        let _ = ToolCall {
            id: "x".into(),
            name: "y".into(),
            arguments: "{}".into(),
        };
    }

    #[test]
    fn temperature_value_rejects_non_finite_and_formats_finite() {
        assert!(temperature_value(None).unwrap().is_none());
        assert!(temperature_value(Some(f32::INFINITY)).is_err());
        assert!(temperature_value(Some(f32::NAN)).is_err());
        let value = temperature_value(Some(0.7)).unwrap().unwrap();
        assert!(value.is_number());
        assert!((value.as_f64().unwrap() - 0.7).abs() < 1e-6);
    }

    #[test]
    fn error_description_extracts_nested_provider_error_fields() {
        let value = serde_json::json!({
            "type": "error",
            "error": {"type": "overloaded_error", "message": "Overloaded"}
        });
        let described = describe_error_value(&value);
        assert!(described.contains("overloaded_error"));
        assert!(described.contains("Overloaded"));

        assert_eq!(
            describe_error_value(&serde_json::json!({"error": "plain"})),
            "plain"
        );
        assert_eq!(
            describe_error_value(&serde_json::json!({"code": 429, "message": "slow down"})),
            "429: slow down"
        );
    }
}
