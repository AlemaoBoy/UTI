//! OpenAI-compatible Chat Completions provider (OpenAI GPT and DeepSeek).
//!
//! DeepSeek exposes the same `/v1/chat/completions` wire protocol as OpenAI,
//! so both share one implementation; the only differences are the default
//! base URL, the exposed [`ProviderKind`], and the `max_tokens` field name for
//! OpenAI o-series reasoning models.

use std::collections::BTreeMap;
use std::fmt;

use reqwest::blocking::Client;
use serde_json::{Map, Value};

use crate::error::AiError;
use crate::http::{self, AuthMode, SseFlow};
use crate::sse::SseEvent;
use crate::types::{
    AiProvider, ChatRequest, Message, ProviderConfig, ProviderKind, Role, StreamEvent, ToolCall,
    ToolDef, Usage,
};

/// Chat Completions adapter for DeepSeek and OpenAI.
pub(crate) struct OpenAiProvider {
    kind: ProviderKind,
    endpoint: String,
    api_key: String,
    client: Client,
}

impl fmt::Debug for OpenAiProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenAiProvider")
            .field("kind", &self.kind)
            .field("endpoint", &self.endpoint)
            .field("api_key", &"***")
            .finish()
    }
}

impl OpenAiProvider {
    pub(crate) fn new(config: &ProviderConfig) -> Result<Self, AiError> {
        if !matches!(config.kind, ProviderKind::DeepSeek | ProviderKind::OpenAi) {
            return Err(AiError::Config(
                "OpenAI-compatible provider requires DeepSeek or OpenAI kind".to_string(),
            ));
        }
        http::validate_api_key(&config.api_key)?;
        let base = http::resolve_base_url(config.kind, config.base_url.as_deref())?;
        let endpoint = http::endpoint_for(&base, "/chat/completions", "/v1/chat/completions");
        let client = http::build_client()?;
        Ok(Self {
            kind: config.kind,
            endpoint,
            api_key: config.api_key.clone(),
            client,
        })
    }

    fn chat_stream_inner(
        &self,
        request: ChatRequest,
        on_event: &mut dyn FnMut(StreamEvent),
    ) -> Result<(), AiError> {
        let body = build_body(self.kind, &request)?;
        let payload = serde_json::to_vec(&body).map_err(|error| {
            AiError::Config(format!("failed to encode request body: {error}"))
        })?;

        let response = http::post_json(
            &self.client,
            &self.endpoint,
            AuthMode::Bearer,
            &self.api_key,
            &[],
            &payload,
        )?;
        let status = response.status();
        if !status.is_success() {
            return Err(http::status_error(
                response,
                status.as_u16(),
                &self.api_key,
            ));
        }

        if http::response_is_sse(&response) {
            let mut state = StreamState::default();
            http::read_sse(response, &self.api_key, |event| {
                state.handle_event(event, &mut *on_event)
            })?;
            // Covers streams that end cleanly without an explicit `[DONE]`.
            state.finish(&mut *on_event)?;
            Ok(())
        } else {
            let value = http::read_json_response(response, &self.api_key)?;
            parse_json_fallback(&value, &mut *on_event)
        }
    }
}

impl AiProvider for OpenAiProvider {
    fn kind(&self) -> ProviderKind {
        self.kind
    }

    fn chat_stream(
        &self,
        request: ChatRequest,
        on_event: &mut dyn FnMut(StreamEvent),
    ) -> Result<(), AiError> {
        self.chat_stream_inner(request, on_event)
            .map_err(|error| error.redacted(&self.api_key))
    }
}

fn text_value(text: &str) -> Value {
    Value::String(text.to_string())
}

fn build_body(kind: ProviderKind, request: &ChatRequest) -> Result<Value, AiError> {
    http::validate_request(request)?;

    let messages: Vec<Value> = request
        .messages
        .iter()
        .map(serialize_message)
        .collect::<Result<_, _>>()?;

    let mut body = Map::new();
    body.insert("model".into(), text_value(&request.model));
    body.insert("messages".into(), Value::Array(messages));
    body.insert("stream".into(), Value::Bool(true));

    if !request.tools.is_empty() {
        let tools = request.tools.iter().map(serialize_tool).collect();
        body.insert("tools".into(), Value::Array(tools));
    }

    if let Some(max_tokens) = request.max_tokens {
        // OpenAI's o-series rejects `max_tokens`; every other supported model
        // (GPT-4.1/4o and DeepSeek) takes `max_tokens`.
        let key = if kind == ProviderKind::OpenAi && is_openai_reasoning_model(&request.model) {
            "max_completion_tokens"
        } else {
            "max_tokens"
        };
        body.insert(key.into(), Value::from(max_tokens));
    }

    if let Some(temperature) = http::temperature_value(request.temperature)? {
        body.insert("temperature".into(), temperature);
    }

    Ok(Value::Object(body))
}

fn is_openai_reasoning_model(model: &str) -> bool {
    let mut chars = model.trim().chars();
    matches!((chars.next(), chars.next()), (Some('o' | 'O'), Some(digit)) if digit.is_ascii_digit())
}

fn serialize_tool(tool: &ToolDef) -> Value {
    let mut function = Map::new();
    function.insert("name".into(), text_value(&tool.name));
    function.insert("description".into(), text_value(&tool.description));
    function.insert("parameters".into(), tool.parameters.clone());

    let mut object = Map::new();
    object.insert("type".into(), text_value("function"));
    object.insert("function".into(), Value::Object(function));
    Value::Object(object)
}

fn serialize_message(message: &Message) -> Result<Value, AiError> {
    let mut object = Map::new();

    match message.role {
        Role::System => {
            object.insert("role".into(), text_value("system"));
            object.insert("content".into(), text_value(&message.content));
        }
        Role::User => {
            object.insert("role".into(), text_value("user"));
            if message.images.is_empty() {
                object.insert("content".into(), text_value(&message.content));
            } else {
                let mut parts = Vec::with_capacity(message.images.len() + 1);
                if !message.content.is_empty() {
                    let mut part = Map::new();
                    part.insert("type".into(), text_value("text"));
                    part.insert("text".into(), text_value(&message.content));
                    parts.push(Value::Object(part));
                }
                for image in &message.images {
                    let mut image_url = Map::new();
                    image_url.insert("url".into(), Value::String(image.data_url()));

                    let mut part = Map::new();
                    part.insert("type".into(), text_value("image_url"));
                    part.insert("image_url".into(), Value::Object(image_url));
                    parts.push(Value::Object(part));
                }
                object.insert("content".into(), Value::Array(parts));
            }
        }
        Role::Assistant => {
            object.insert("role".into(), text_value("assistant"));
            if message.tool_calls.is_empty() {
                object.insert("content".into(), text_value(&message.content));
            } else {
                if message.content.is_empty() {
                    object.insert("content".into(), Value::Null);
                } else {
                    object.insert("content".into(), text_value(&message.content));
                }
                let calls = message
                    .tool_calls
                    .iter()
                    .map(|call| {
                        let mut function = Map::new();
                        function.insert("name".into(), text_value(&call.name));
                        function.insert("arguments".into(), text_value(&call.arguments));

                        let mut entry = Map::new();
                        entry.insert("id".into(), text_value(&call.id));
                        entry.insert("type".into(), text_value("function"));
                        entry.insert("function".into(), Value::Object(function));
                        Value::Object(entry)
                    })
                    .collect();
                object.insert("tool_calls".into(), Value::Array(calls));
            }
        }
        Role::Tool => {
            let call_id = message
                .tool_call_id
                .as_deref()
                .filter(|id| !id.trim().is_empty())
                .ok_or_else(|| {
                    AiError::Config("tool message is missing tool_call_id".to_string())
                })?;
            object.insert("role".into(), text_value("tool"));
            object.insert("tool_call_id".into(), text_value(call_id));
            object.insert("content".into(), text_value(&message.content));
        }
    }

    Ok(Value::Object(object))
}

#[derive(Debug, Default)]
struct PendingTool {
    id: String,
    name: String,
    arguments: String,
}

#[derive(Debug, Default)]
struct StreamState {
    pending: BTreeMap<u64, PendingTool>,
    finish_reason: Option<String>,
    usage: Option<Usage>,
    done: bool,
}

impl StreamState {
    fn flush_tools(
        &mut self,
        on_event: &mut dyn FnMut(StreamEvent),
    ) -> Result<(), AiError> {
        let pending = std::mem::take(&mut self.pending);
        for (_, tool) in pending {
            if tool.id.is_empty() && tool.name.is_empty() && tool.arguments.is_empty() {
                continue;
            }
            if tool.id.trim().is_empty() {
                return Err(AiError::Protocol(
                    "tool call fragment is missing an id".to_string(),
                ));
            }
            if tool.name.trim().is_empty() {
                return Err(AiError::Protocol(
                    "tool call fragment is missing a function name".to_string(),
                ));
            }
            on_event(StreamEvent::ToolCall(ToolCall {
                id: tool.id,
                name: tool.name,
                arguments: tool.arguments,
            }));
        }
        Ok(())
    }

    fn finish(&mut self, on_event: &mut dyn FnMut(StreamEvent)) -> Result<(), AiError> {
        if self.done {
            return Ok(());
        }
        self.flush_tools(on_event)?;
        on_event(StreamEvent::Done {
            finish_reason: self.finish_reason.take(),
            usage: self.usage,
        });
        self.done = true;
        Ok(())
    }

    fn handle_event(
        &mut self,
        event: SseEvent,
        on_event: &mut dyn FnMut(StreamEvent),
    ) -> Result<SseFlow, AiError> {
        if event.event.as_deref() == Some("error") {
            let detail = match serde_json::from_str::<Value>(event.data.trim()) {
                Ok(value) => http::describe_error_value(&value),
                Err(_) => event.data.trim().to_string(),
            };
            return Err(http::protocol_error("provider stream error", &detail));
        }

        let data = event.data.trim();
        if data.is_empty() {
            return Ok(SseFlow::Continue);
        }
        if data == "[DONE]" {
            self.finish(on_event)?;
            return Ok(SseFlow::Stop);
        }

        let value: Value = serde_json::from_str(data)
            .map_err(|error| AiError::Protocol(format!("invalid JSON in SSE event: {error}")))?;

        if value
            .get("error")
            .map(|error| !error.is_null())
            .unwrap_or(false)
        {
            return Err(http::protocol_error(
                "provider stream error",
                &http::describe_error_value(&value),
            ));
        }

        if let Some(usage) = parse_usage(value.get("usage")) {
            self.usage = Some(usage);
        }

        if let Some(choices) = value.get("choices").and_then(Value::as_array) {
            for choice in choices {
                if let Some(delta) = choice.get("delta").and_then(Value::as_object) {
                    self.handle_parts(delta, on_event)?;
                } else if let Some(message) = choice.get("message").and_then(Value::as_object) {
                    self.handle_parts(message, on_event)?;
                }

                if let Some(reason) = choice.get("finish_reason").and_then(Value::as_str) {
                    self.finish_reason = Some(reason.to_string());
                    self.flush_tools(on_event)?;
                }
            }
        }

        Ok(SseFlow::Continue)
    }

    fn handle_parts(
        &mut self,
        parts: &Map<String, Value>,
        on_event: &mut dyn FnMut(StreamEvent),
    ) -> Result<(), AiError> {
        if let Some(content) = parts.get("content") {
            match content {
                Value::String(text) => {
                    if !text.is_empty() {
                        on_event(StreamEvent::TextDelta(text.clone()));
                    }
                }
                Value::Array(blocks) => {
                    for block in blocks {
                        if let Some(text) = block.get("text").and_then(Value::as_str) {
                            if !text.is_empty() {
                                on_event(StreamEvent::TextDelta(text.to_string()));
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        if let Some(calls) = parts.get("tool_calls").and_then(Value::as_array) {
            for (position, call) in calls.iter().enumerate() {
                let index = call
                    .get("index")
                    .and_then(Value::as_u64)
                    .unwrap_or(position as u64);
                let entry = self.pending.entry(index).or_default();

                if let Some(id) = call.get("id").and_then(Value::as_str) {
                    entry.id.push_str(id);
                }
                if let Some(function) = call.get("function") {
                    if let Some(name) = function.get("name").and_then(Value::as_str) {
                        entry.name.push_str(name);
                    }
                    match function.get("arguments") {
                        Some(Value::String(arguments)) => entry.arguments.push_str(arguments),
                        Some(Value::Object(object)) => {
                            let encoded = serde_json::to_string(&Value::Object(object.clone()))
                                .map_err(|error| {
                                    AiError::Protocol(format!(
                                        "failed to encode tool arguments: {error}"
                                    ))
                                })?;
                            entry.arguments.push_str(&encoded);
                        }
                        _ => {}
                    }
                }
            }
        }

        Ok(())
    }
}

fn parse_usage(usage: Option<&Value>) -> Option<Usage> {
    let object = usage?.as_object()?;
    let input = object
        .get("prompt_tokens")
        .or_else(|| object.get("input_tokens"))
        .and_then(Value::as_u64);
    let output = object
        .get("completion_tokens")
        .or_else(|| object.get("output_tokens"))
        .and_then(Value::as_u64);
    if input.is_none() && output.is_none() {
        return None;
    }
    Some(Usage {
        input_tokens: input,
        output_tokens: output,
    })
}

fn parse_json_fallback(
    value: &Value,
    on_event: &mut dyn FnMut(StreamEvent),
) -> Result<(), AiError> {
    if value
        .get("error")
        .map(|error| !error.is_null())
        .unwrap_or(false)
    {
        return Err(http::protocol_error(
            "provider error",
            &http::describe_error_value(value),
        ));
    }

    let choices = value
        .get("choices")
        .and_then(Value::as_array)
        .ok_or_else(|| AiError::Protocol("response JSON has no choices array".to_string()))?;
    let first = choices
        .first()
        .ok_or_else(|| AiError::Protocol("response JSON has no choices".to_string()))?;
    let message = first
        .get("message")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            AiError::Protocol("response choice has no message object".to_string())
        })?;

    let mut state = StreamState::default();
    state.usage = parse_usage(value.get("usage"));
    state.finish_reason = first
        .get("finish_reason")
        .and_then(Value::as_str)
        .map(str::to_string);

    state.handle_parts(message, on_event)?;
    state.finish(on_event)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reasoning_model_detection_matches_o_series_only() {
        assert!(is_openai_reasoning_model("o1"));
        assert!(is_openai_reasoning_model("o3-mini"));
        assert!(is_openai_reasoning_model("o4-mini"));
        assert!(is_openai_reasoning_model(" O4-mini "));
        assert!(!is_openai_reasoning_model("gpt-4.1"));
        assert!(!is_openai_reasoning_model("gpt-4o"));
        assert!(!is_openai_reasoning_model("openai-model"));
        assert!(!is_openai_reasoning_model(""));
    }

    #[test]
    fn body_uses_max_completion_tokens_for_openai_reasoning_models() {
        let request = ChatRequest {
            max_tokens: Some(512),
            ..ChatRequest::new("o4-mini", vec![Message::user("oi")])
        };
        let body = build_body(ProviderKind::OpenAi, &request).unwrap();
        assert_eq!(body["max_completion_tokens"], 512);
        assert!(body.get("max_tokens").is_none());

        let deepseek = build_body(ProviderKind::DeepSeek, &request).unwrap();
        assert_eq!(deepseek["max_tokens"], 512);
        assert!(deepseek.get("max_completion_tokens").is_none());
    }

    #[test]
    fn body_omits_optional_fields_when_absent_and_includes_them_when_set() {
        let minimal = build_body(
            ProviderKind::DeepSeek,
            &ChatRequest::new("deepseek-chat", vec![Message::user("oi")]),
        )
        .unwrap();
        assert_eq!(minimal["stream"], true);
        assert!(minimal.get("tools").is_none());
        assert!(minimal.get("max_tokens").is_none());
        assert!(minimal.get("temperature").is_none());

        let full = ChatRequest {
            tools: vec![ToolDef {
                name: "read_page".into(),
                description: "Lê a página".into(),
                parameters: serde_json::json!({"type": "object", "properties": {}}),
            }],
            max_tokens: Some(100),
            temperature: Some(0.2),
            ..ChatRequest::new("deepseek-chat", vec![Message::user("oi")])
        };
        let body = build_body(ProviderKind::DeepSeek, &full).unwrap();
        assert_eq!(body["max_tokens"], 100);
        assert!((body["temperature"].as_f64().unwrap() - 0.2).abs() < 1e-6);
        assert_eq!(body["tools"][0]["type"], "function");
        assert_eq!(body["tools"][0]["function"]["name"], "read_page");
    }

    #[test]
    fn assistant_empty_text_with_tool_calls_serializes_null_content() {
        let message = Message::assistant_with_tool_calls(
            "",
            vec![ToolCall {
                id: "call_1".into(),
                name: "read_page".into(),
                arguments: "{}".into(),
            }],
        );
        let value = serialize_message(&message).unwrap();
        assert!(value["content"].is_null());
        assert_eq!(value["tool_calls"][0]["id"], "call_1");
        assert_eq!(value["tool_calls"][0]["type"], "function");
        assert_eq!(value["tool_calls"][0]["function"]["name"], "read_page");
        assert_eq!(value["tool_calls"][0]["function"]["arguments"], "{}");
    }
}
