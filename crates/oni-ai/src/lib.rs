//! Native multi-provider AI adapter layer for the oni browser (RF-13).
//!
//! This crate provides a blocking [`AiProvider`] abstraction with SSE
//! streaming and tool calling for DeepSeek, OpenAI GPT and Anthropic Claude.
//!
//! - DeepSeek and OpenAI share the OpenAI-compatible Chat Completions wire
//!   format. DeepSeek's base URL is configurable, including local endpoints.
//! - Anthropic implements the Messages API with `x-api-key` authentication,
//!   hoisted system prompts and native `tool_use` / `tool_result` blocks.
//! - [`PageContext`] packages clean page text, selection, tab logs and an
//!   optional screenshot; [`browser_tools`] exposes the native browser tool
//!   definitions and [`requires_confirmation`] decides which calls need
//!   explicit user confirmation.
//! - API keys are validated before use, redacted from errors and `Debug`
//!   output, and non-2xx response bodies kept in [`AiError::Status`] are
//!   sanitized and bounded.
//!
//! # Example
//!
//! ```no_run
//! use oni_ai::{create_provider, ChatRequest, Message, ProviderConfig, ProviderKind};
//!
//! # fn main() -> Result<(), oni_ai::AiError> {
//! let provider = create_provider(&ProviderConfig::new(ProviderKind::DeepSeek, "sk-key"))?;
//! let request = ChatRequest::new("deepseek-chat", vec![Message::user("Olá")]);
//! let turn = oni_ai::collect_turn(&*provider, request)?;
//! println!("{}", turn.text);
//! # Ok(())
//! # }
//! ```

mod anthropic;
mod context;
mod error;
mod http;
mod openai;
mod sse;
mod tools;
mod types;

use anthropic::AnthropicProvider;
use openai::OpenAiProvider;

pub use context::{
    build_context_prompt, build_user_message, is_onion_url, LogEntry, LogLevel, LogSource,
    PageContext, MAX_CONTEXT_LOGS, MAX_CONTEXT_LOG_BYTES, MAX_CONTEXT_LOG_MESSAGE_CHARS,
    MAX_CONTEXT_SELECTION_CHARS, MAX_CONTEXT_TEXT_CHARS, MAX_CONTEXT_TITLE_CHARS,
    MAX_CONTEXT_URL_CHARS, TRUNCATION_MARKER,
};
pub use error::{AiError, MAX_ERROR_BODY_BYTES};
pub use sse::{SseError, SseEvent, SseParser, MAX_SSE_LINE_BYTES};
pub use tools::{browser_tools, is_sensitive_selector, requires_confirmation, BROWSER_TOOL_NAMES};
pub use types::{
    collect_turn, AiProvider, AssistantTurn, ChatRequest, InlineImage, Message, ModelInfo,
    ProviderConfig, ProviderKind, Role, StreamEvent, ToolCall, ToolDef, Usage,
};

/// Creates the provider adapter described by `config`.
///
/// # Errors
///
/// Returns [`AiError::Config`] when the API key is empty, has surrounding
/// whitespace, or contains characters invalid in an HTTP header, when the
/// base URL is invalid, or when the HTTP client cannot be initialized.
pub fn create_provider(config: &ProviderConfig) -> Result<Box<dyn AiProvider>, AiError> {
    match config.kind {
        ProviderKind::DeepSeek | ProviderKind::OpenAi => {
            Ok(Box::new(OpenAiProvider::new(config)?))
        }
        ProviderKind::Anthropic => Ok(Box::new(AnthropicProvider::new(config)?)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_provider_dispatches_each_kind_and_redacts_config_errors() {
        for kind in [ProviderKind::DeepSeek, ProviderKind::OpenAi, ProviderKind::Anthropic] {
            let provider = create_provider(&ProviderConfig::new(kind, "sk-test-key")).unwrap();
            assert_eq!(provider.kind(), kind);
            let debug = format!("{provider:?}");
            assert!(!debug.contains("sk-test-key"));
            assert!(debug.contains("***"));
        }
    }

    #[test]
    fn create_provider_rejects_bad_keys_and_urls_without_echoing_secrets() {
        let secret = "sk-do-not-print-me";
        for key in ["", "   ", " sk-leading", "sk-trailing\n", "sk-\r\nX-Evil: 1"] {
            let error = create_provider(&ProviderConfig::new(ProviderKind::OpenAi, key)).unwrap_err();
            assert!(matches!(error, AiError::Config(_)));
            let rendered = format!("{error} {error:?}");
            if !key.trim().is_empty() {
                assert!(!rendered.contains(key.trim()));
            }
        }

        let error = create_provider(
            &ProviderConfig::new(ProviderKind::DeepSeek, secret)
                .with_base_url("https://user:super-secret-pass@example.test/v1"),
        )
        .unwrap_err();
        assert!(matches!(error, AiError::Config(_)));
        assert!(!format!("{error} {error:?}").contains("super-secret-pass"));
        assert!(!format!("{error} {error:?}").contains(secret));
    }
}
