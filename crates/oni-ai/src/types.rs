//! Core data types, the [`AiProvider`] trait and turn collection helpers.

use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::AiError;

/// A model offered by a provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelInfo {
    /// Identifier sent as `model` in requests.
    pub id: &'static str,
    /// Human-readable label for model selectors.
    pub label: &'static str,
    /// Whether the model accepts image input.
    pub vision: bool,
    /// Context window size in tokens.
    pub context_tokens: u32,
}

/// Supported AI provider families.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProviderKind {
    /// DeepSeek (OpenAI-compatible chat completions API, endpoint configurable).
    DeepSeek,
    /// OpenAI GPT (chat completions API).
    OpenAi,
    /// Anthropic Claude (Messages API).
    Anthropic,
}

const DEEPSEEK_MODELS: &[ModelInfo] = &[
    ModelInfo {
        id: "deepseek-chat",
        label: "DeepSeek Chat",
        vision: false,
        context_tokens: 128_000,
    },
    ModelInfo {
        id: "deepseek-reasoner",
        label: "DeepSeek Reasoner",
        vision: false,
        context_tokens: 128_000,
    },
];

const OPENAI_MODELS: &[ModelInfo] = &[
    ModelInfo {
        id: "gpt-4.1",
        label: "GPT-4.1",
        vision: true,
        context_tokens: 1_047_576,
    },
    ModelInfo {
        id: "gpt-4.1-mini",
        label: "GPT-4.1 mini",
        vision: true,
        context_tokens: 1_047_576,
    },
    ModelInfo {
        id: "gpt-4o",
        label: "GPT-4o",
        vision: true,
        context_tokens: 128_000,
    },
    ModelInfo {
        id: "o4-mini",
        label: "o4-mini",
        vision: true,
        context_tokens: 200_000,
    },
];

const ANTHROPIC_MODELS: &[ModelInfo] = &[
    ModelInfo {
        id: "claude-sonnet-4-5",
        label: "Claude Sonnet 4.5",
        vision: true,
        context_tokens: 200_000,
    },
    ModelInfo {
        id: "claude-opus-4-1",
        label: "Claude Opus 4.1",
        vision: true,
        context_tokens: 200_000,
    },
    ModelInfo {
        id: "claude-haiku-4-5",
        label: "Claude Haiku 4.5",
        vision: true,
        context_tokens: 200_000,
    },
];

impl ProviderKind {
    /// Stable identifier used in configuration and UI state.
    pub fn id(self) -> &'static str {
        match self {
            Self::DeepSeek => "deepseek",
            Self::OpenAi => "openai",
            Self::Anthropic => "anthropic",
        }
    }

    /// Human-readable provider name.
    pub fn label(self) -> &'static str {
        match self {
            Self::DeepSeek => "DeepSeek",
            Self::OpenAi => "OpenAI",
            Self::Anthropic => "Anthropic",
        }
    }

    /// Default API base URL. A custom URL may be supplied through
    /// [`ProviderConfig::base_url`].
    pub fn default_base_url(self) -> &'static str {
        match self {
            Self::DeepSeek => "https://api.deepseek.com",
            Self::OpenAi => "https://api.openai.com/v1",
            Self::Anthropic => "https://api.anthropic.com",
        }
    }

    /// Built-in model catalogue for this provider.
    pub fn models(self) -> &'static [ModelInfo] {
        match self {
            Self::DeepSeek => DEEPSEEK_MODELS,
            Self::OpenAi => OPENAI_MODELS,
            Self::Anthropic => ANTHROPIC_MODELS,
        }
    }
}

/// Configuration used by [`crate::create_provider`].
///
/// The `Debug` implementation always redacts `api_key`.
#[derive(Clone, PartialEq, Eq)]
pub struct ProviderConfig {
    /// Provider family.
    pub kind: ProviderKind,
    /// API key. Empty or whitespace-only keys are rejected.
    pub api_key: String,
    /// Optional custom base URL (for example a local OpenAI-compatible server).
    pub base_url: Option<String>,
}

impl ProviderConfig {
    /// Creates a config for `kind` with the default base URL.
    pub fn new(kind: ProviderKind, api_key: impl Into<String>) -> Self {
        Self {
            kind,
            api_key: api_key.into(),
            base_url: None,
        }
    }

    /// Sets a custom base URL.
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = Some(base_url.into());
        self
    }
}

impl fmt::Debug for ProviderConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderConfig")
            .field("kind", &self.kind)
            .field("api_key", &"***")
            .field("base_url", &self.base_url)
            .finish()
    }
}

/// Conversation role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// System / developer instructions.
    System,
    /// End-user input.
    User,
    /// Model output (optionally carrying tool calls).
    Assistant,
    /// Result of executing a tool call.
    Tool,
}

/// Base64-encoded image attached to a user message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InlineImage {
    /// MIME type, for example `image/png`.
    pub media_type: String,
    /// Raw base64 payload without a `data:` prefix.
    pub data_base64: String,
}

impl InlineImage {
    /// Builds a PNG image from raw base64 data.
    pub fn from_png_base64(data: impl Into<String>) -> Self {
        Self {
            media_type: "image/png".to_string(),
            data_base64: data.into(),
        }
    }

    /// Formats the image as a `data:<media-type>;base64,<data>` URL.
    pub fn data_url(&self) -> String {
        format!("data:{};base64,{}", self.media_type, self.data_base64)
    }
}

/// A tool invocation requested by the model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolCall {
    /// Provider-assigned call identifier, echoed back on the tool result.
    pub id: String,
    /// Tool name.
    pub name: String,
    /// Raw JSON argument text exactly as streamed by the provider.
    pub arguments: String,
}

impl ToolCall {
    /// Parses [`ToolCall::arguments`] as JSON.
    ///
    /// Empty or whitespace-only arguments are treated as an empty object.
    pub fn parsed_arguments(&self) -> Result<Value, serde_json::Error> {
        if self.arguments.trim().is_empty() {
            return Ok(Value::Object(serde_json::Map::new()));
        }
        serde_json::from_str(&self.arguments)
    }
}

/// One chat message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// Conversation role.
    pub role: Role,
    /// Text content (or tool result content for [`Role::Tool`]).
    pub content: String,
    /// Images attached to a [`Role::User`] message.
    pub images: Vec<InlineImage>,
    /// Tool calls requested by an assistant message.
    pub tool_calls: Vec<ToolCall>,
    /// Identifier of the tool call this message responds to.
    pub tool_call_id: Option<String>,
    /// Name of the tool this message responds to.
    pub tool_name: Option<String>,
}

impl Message {
    fn plain(role: Role, text: impl Into<String>) -> Self {
        Self {
            role,
            content: text.into(),
            images: Vec::new(),
            tool_calls: Vec::new(),
            tool_call_id: None,
            tool_name: None,
        }
    }

    /// System instruction message.
    pub fn system(text: impl Into<String>) -> Self {
        Self::plain(Role::System, text)
    }

    /// Plain user message.
    pub fn user(text: impl Into<String>) -> Self {
        Self::plain(Role::User, text)
    }

    /// User message with text and attached images.
    pub fn user_with_images(
        text: impl Into<String>,
        images: impl IntoIterator<Item = InlineImage>,
    ) -> Self {
        Self {
            role: Role::User,
            content: text.into(),
            images: images.into_iter().collect(),
            tool_calls: Vec::new(),
            tool_call_id: None,
            tool_name: None,
        }
    }

    /// Plain assistant message.
    pub fn assistant(text: impl Into<String>) -> Self {
        Self::plain(Role::Assistant, text)
    }

    /// Assistant message carrying optional text and tool calls.
    pub fn assistant_with_tool_calls(
        text: impl Into<String>,
        tool_calls: impl IntoIterator<Item = ToolCall>,
    ) -> Self {
        Self {
            role: Role::Assistant,
            content: text.into(),
            images: Vec::new(),
            tool_calls: tool_calls.into_iter().collect(),
            tool_call_id: None,
            tool_name: None,
        }
    }

    /// Result of executing a tool call.
    pub fn tool_result(
        tool_call_id: impl Into<String>,
        tool_name: impl Into<String>,
        content: impl Into<String>,
    ) -> Self {
        Self {
            role: Role::Tool,
            content: content.into(),
            images: Vec::new(),
            tool_calls: Vec::new(),
            tool_call_id: Some(tool_call_id.into()),
            tool_name: Some(tool_name.into()),
        }
    }
}

/// Tool definition exposed to the model.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolDef {
    /// Tool name.
    pub name: String,
    /// Description of what the tool does.
    pub description: String,
    /// JSON Schema for the tool arguments.
    pub parameters: Value,
}

/// One model invocation.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ChatRequest {
    /// Model identifier.
    pub model: String,
    /// Conversation history.
    pub messages: Vec<Message>,
    /// Tools available to the model. Omitted from the wire request when empty.
    pub tools: Vec<ToolDef>,
    /// Maximum output tokens. Anthropic defaults to 4096 when absent.
    pub max_tokens: Option<u32>,
    /// Sampling temperature.
    pub temperature: Option<f32>,
}

impl ChatRequest {
    /// Creates a request with model and messages; tools and options start empty.
    pub fn new(model: impl Into<String>, messages: Vec<Message>) -> Self {
        Self {
            model: model.into(),
            messages,
            tools: Vec::new(),
            max_tokens: None,
            temperature: None,
        }
    }
}

/// Token accounting reported by a provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Usage {
    /// Input (prompt) tokens.
    pub input_tokens: Option<u64>,
    /// Output (completion) tokens.
    pub output_tokens: Option<u64>,
}

/// Event yielded by [`AiProvider::chat_stream`].
#[derive(Debug, Clone, PartialEq)]
pub enum StreamEvent {
    /// Incremental assistant text.
    TextDelta(String),
    /// A fully assembled tool call.
    ToolCall(ToolCall),
    /// Terminal event; emitted once when the stream ends.
    Done {
        /// Provider finish/stop reason, when reported.
        finish_reason: Option<String>,
        /// Token usage, when reported.
        usage: Option<Usage>,
    },
}

/// Accumulated assistant turn produced by [`collect_turn`].
#[derive(Debug, Clone, PartialEq, Default)]
pub struct AssistantTurn {
    /// Concatenation of all [`StreamEvent::TextDelta`] fragments.
    pub text: String,
    /// All assembled tool calls, in emission order.
    pub tool_calls: Vec<ToolCall>,
    /// Finish reason from [`StreamEvent::Done`].
    pub finish_reason: Option<String>,
    /// Usage from [`StreamEvent::Done`].
    pub usage: Option<Usage>,
}

/// Blocking streaming provider adapter.
///
/// Implementations are `Send + Sync + Debug` so a provider can live behind a
/// shared handle while the UI thread drives a request; `Debug` output must
/// never include the API key.
pub trait AiProvider: Send + Sync + fmt::Debug {
    /// Provider family implemented by this adapter.
    fn kind(&self) -> ProviderKind;

    /// Sends `request` and invokes `on_event` for every streamed event.
    ///
    /// On success the callback receives exactly one [`StreamEvent::Done`], as
    /// the last event.
    fn chat_stream(
        &self,
        request: ChatRequest,
        on_event: &mut dyn FnMut(StreamEvent),
    ) -> Result<(), AiError>;
}

impl<T: AiProvider + ?Sized> AiProvider for Box<T> {
    fn kind(&self) -> ProviderKind {
        (**self).kind()
    }

    fn chat_stream(
        &self,
        request: ChatRequest,
        on_event: &mut dyn FnMut(StreamEvent),
    ) -> Result<(), AiError> {
        (**self).chat_stream(request, on_event)
    }
}

impl<T: AiProvider + ?Sized> AiProvider for &T {
    fn kind(&self) -> ProviderKind {
        (**self).kind()
    }

    fn chat_stream(
        &self,
        request: ChatRequest,
        on_event: &mut dyn FnMut(StreamEvent),
    ) -> Result<(), AiError> {
        (**self).chat_stream(request, on_event)
    }
}

impl<T: AiProvider + ?Sized> AiProvider for Arc<T> {
    fn kind(&self) -> ProviderKind {
        (**self).kind()
    }

    fn chat_stream(
        &self,
        request: ChatRequest,
        on_event: &mut dyn FnMut(StreamEvent),
    ) -> Result<(), AiError> {
        (**self).chat_stream(request, on_event)
    }
}

/// Consumes [`AiProvider::chat_stream`] into a single [`AssistantTurn`].
pub fn collect_turn<P: AiProvider + ?Sized>(
    provider: &P,
    request: ChatRequest,
) -> Result<AssistantTurn, AiError> {
    let mut turn = AssistantTurn::default();
    provider.chat_stream(request, &mut |event| match event {
        StreamEvent::TextDelta(delta) => turn.text.push_str(&delta),
        StreamEvent::ToolCall(call) => turn.tool_calls.push(call),
        StreamEvent::Done {
            finish_reason,
            usage,
        } => {
            turn.finish_reason = finish_reason;
            turn.usage = usage;
        }
    })?;
    Ok(turn)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn provider_kinds_have_ids_labels_urls_and_non_empty_model_lists() {
        let kinds = [
            (ProviderKind::DeepSeek, "deepseek", "https://api.deepseek.com"),
            (ProviderKind::OpenAi, "openai", "https://api.openai.com/v1"),
            (ProviderKind::Anthropic, "anthropic", "https://api.anthropic.com"),
        ];
        for (kind, id, url) in kinds {
            assert_eq!(kind.id(), id);
            assert_eq!(kind.default_base_url(), url);
            assert!(!kind.label().is_empty());
            let models = kind.models();
            assert!(!models.is_empty(), "{id} must list at least one model");
            for model in models {
                assert!(!model.id.is_empty());
                assert!(!model.label.is_empty());
                assert!(model.context_tokens > 0);
            }
        }

        let deepseek_ids: Vec<_> = ProviderKind::DeepSeek.models().iter().map(|m| m.id).collect();
        assert_eq!(deepseek_ids, ["deepseek-chat", "deepseek-reasoner"]);
        assert!(ProviderKind::DeepSeek.models().iter().all(|m| !m.vision));

        let openai_ids: Vec<_> = ProviderKind::OpenAi.models().iter().map(|m| m.id).collect();
        assert_eq!(openai_ids, ["gpt-4.1", "gpt-4.1-mini", "gpt-4o", "o4-mini"]);

        let anthropic_ids: Vec<_> =
            ProviderKind::Anthropic.models().iter().map(|m| m.id).collect();
        assert_eq!(
            anthropic_ids,
            ["claude-sonnet-4-5", "claude-opus-4-1", "claude-haiku-4-5"]
        );
        assert!(ProviderKind::Anthropic.models().iter().all(|m| m.vision));
    }

    #[test]
    fn provider_config_debug_redacts_api_key() {
        let config = ProviderConfig {
            kind: ProviderKind::OpenAi,
            api_key: "sk-super-secret-value".to_string(),
            base_url: Some("http://127.0.0.1:11434/v1".to_string()),
        };
        let debug = format!("{config:?}");
        assert!(debug.contains("***"));
        assert!(!debug.contains("sk-super-secret-value"));
        assert!(debug.contains("OpenAi"));
        assert!(debug.contains("http://127.0.0.1:11434/v1"));

        let built = ProviderConfig::new(ProviderKind::DeepSeek, "chave-secreta")
            .with_base_url("http://localhost:8080");
        assert_eq!(built.base_url.as_deref(), Some("http://localhost:8080"));
        assert!(!format!("{built:?}").contains("chave-secreta"));
    }

    #[test]
    fn inline_image_formats_data_url() {
        let image = InlineImage::from_png_base64("iVBORw0KGgo=");
        assert_eq!(image.media_type, "image/png");
        assert_eq!(image.data_url(), "data:image/png;base64,iVBORw0KGgo=");
    }

    #[test]
    fn tool_call_parses_arguments_and_treats_empty_as_object() {
        let empty = ToolCall {
            id: "1".into(),
            name: "read_page".into(),
            arguments: "  ".into(),
        };
        assert_eq!(empty.parsed_arguments().unwrap(), json!({}));

        let call = ToolCall {
            id: "2".into(),
            name: "navigate".into(),
            arguments: r#"{"url":"https://example.com"}"#.into(),
        };
        assert_eq!(
            call.parsed_arguments().unwrap(),
            json!({"url": "https://example.com"})
        );

        let broken = ToolCall {
            id: "3".into(),
            name: "x".into(),
            arguments: "{".into(),
        };
        assert!(broken.parsed_arguments().is_err());
    }

    #[test]
    fn message_constructors_fill_roles_and_metadata() {
        let sys = Message::system("regras");
        assert_eq!(sys.role, Role::System);
        assert_eq!(sys.content, "regras");
        assert!(sys.images.is_empty() && sys.tool_calls.is_empty());

        let user = Message::user("oi");
        assert_eq!(user.role, Role::User);
        assert!(user.tool_call_id.is_none() && user.tool_name.is_none());

        let images = vec![InlineImage::from_png_base64("AAAA")];
        let visual = Message::user_with_images("veja", images.clone());
        assert_eq!(visual.role, Role::User);
        assert_eq!(visual.images, images);

        let assistant = Message::assistant("feito");
        assert_eq!(assistant.role, Role::Assistant);

        let call = ToolCall {
            id: "call_1".into(),
            name: "screenshot".into(),
            arguments: "{}".into(),
        };
        let with_call = Message::assistant_with_tool_calls("vou capturar", vec![call.clone()]);
        assert_eq!(with_call.role, Role::Assistant);
        assert_eq!(with_call.tool_calls, vec![call]);

        let result = Message::tool_result("call_1", "screenshot", "ok");
        assert_eq!(result.role, Role::Tool);
        assert_eq!(result.tool_call_id.as_deref(), Some("call_1"));
        assert_eq!(result.tool_name.as_deref(), Some("screenshot"));
        assert_eq!(result.content, "ok");
    }

    #[test]
    fn error_display_and_redaction_keep_secret_out_and_body_bounded() {
        let secret = "sk-very-secret";
        let long_body = format!("before {secret} {}", "x".repeat(20_000));
        let error = AiError::Status {
            code: 401,
            body: long_body,
        }
        .redacted(secret);
        match &error {
            AiError::Status { code, body } => {
                assert_eq!(*code, 401);
                assert!(body.len() <= crate::error::MAX_ERROR_BODY_BYTES);
                assert!(!body.contains(secret));
                assert!(body.contains("***"));
            }
            other => panic!("unexpected variant: {other:?}"),
        }
        let rendered = format!("{error} | {error:?}");
        assert!(!rendered.contains(secret));
    }
}
