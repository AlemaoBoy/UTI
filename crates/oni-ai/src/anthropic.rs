//! Anthropic Messages API provider (Claude) with SSE streaming and tool use.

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

/// Anthropic requires `max_tokens`; this is used when the request omits it.
pub(crate) const DEFAULT_MAX_TOKENS: u32 = 4096;

/// API version header required by the Anthropic Messages API.
pub(crate) const ANTHROPIC_VERSION: &str = "2023-06-01";

/// Claude Messages API adapter.
pub(crate) struct AnthropicProvider {
    endpoint: String,
    api_key: String,
    client: Client,
}

impl fmt::Debug for AnthropicProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnthropicProvider")
            .field("endpoint", &self.endpoint)
            .field("api_key", &"***")
            .finish()
    }
}

impl AnthropicProvider {
    pub(crate) fn new(config: &ProviderConfig) -> Result<Self, AiError> {
        if config.kind != ProviderKind::Anthropic {
            return Err(AiError::Config(
                "Anthropic provider requires the Anthropic kind".to_string(),
            ));
        }
        http::validate_api_key(&config.api_key)?;
        let base = http::resolve_base_url(config.kind, config.base_url.as_deref())?;
        let endpoint = http::endpoint_for(&base, "/messages", "/v1/messages");
        let client = http::build_client()?;
        Ok(Self {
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
        let body = build_body(&request)?;
        let payload = serde_json::to_vec(&body).map_err(|error| {
            AiError::Config(format!("failed to encode request body: {error}"))
        })?;

        let response = http::post_json(
            &self.client,
            &self.endpoint,
            AuthMode::XApiKey,
            &self.api_key,
            &[("anthropic-version", ANTHROPIC_VERSION)],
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
            // Covers streams that end cleanly without `message_stop`.
            state.finish(&mut *on_event)?;
            Ok(())
        } else {
            let value = http::read_json_response(response, &self.api_key)?;
            parse_json_fallback(&value, &mut *on_event)
        }
    }
}

impl AiProvider for AnthropicProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Anthropic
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

fn empty_object() -> Value {
    Value::Object(Map::new())
}

fn text_block(text: &str) -> Value {
    let mut block = Map::new();
    block.insert("type".into(), text_value("text"));
    block.insert("text".into(), text_value(text));
    Value::Object(block)
}

fn build_body(request: &ChatRequest) -> Result<Value, AiError> {
    http::validate_request(request)?;

    let mut system_parts: Vec<&str> = Vec::new();
    let mut messages: Vec<Value> = Vec::new();
    for message in &request.messages {
        match message.role {
            Role::System => system_parts.push(message.content.as_str()),
            Role::User => messages.push(serialize_user(message)),
            Role::Assistant => messages.push(serialize_assistant(message)?),
            Role::Tool => messages.push(serialize_tool_result(message)?),
        }
    }

    let mut body = Map::new();
    body.insert("model".into(), text_value(&request.model));
    body.insert(
        "max_tokens".into(),
        Value::from(request.max_tokens.unwrap_or(DEFAULT_MAX_TOKENS)),
    );
    body.insert("stream".into(), Value::Bool(true));

    if !system_parts.is_empty() {
        let system = system_parts.join("\n\n");
        if !system.trim().is_empty() {
            body.insert("system".into(), Value::String(system));
        }
    }

    body.insert("messages".into(), Value::Array(messages));

    if !request.tools.is_empty() {
        let tools = request.tools.iter().map(serialize_tool).collect();
        body.insert("tools".into(), Value::Array(tools));
    }

    if let Some(temperature) = http::temperature_value(request.temperature)? {
        body.insert("temperature".into(), temperature);
    }

    Ok(Value::Object(body))
}

fn serialize_tool(tool: &ToolDef) -> Value {
    let mut object = Map::new();
    object.insert("name".into(), text_value(&tool.name));
    object.insert("description".into(), text_value(&tool.description));
    object.insert("input_schema".into(), tool.parameters.clone());
    Value::Object(object)
}

fn serialize_user(message: &Message) -> Value {
    let mut blocks = Vec::with_capacity(message.images.len() + 1);
    if !message.content.is_empty() || message.images.is_empty() {
        blocks.push(text_block(&message.content));
    }
    for image in &message.images {
        let mut source = Map::new();
        source.insert("type".into(), text_value("base64"));
        source.insert("media_type".into(), text_value(&image.media_type));
        source.insert("data".into(), text_value(&image.data_base64));

        let mut block = Map::new();
        block.insert("type".into(), text_value("image"));
        block.insert("source".into(), Value::Object(source));
        blocks.push(Value::Object(block));
    }

    let mut object = Map::new();
    object.insert("role".into(), text_value("user"));
    object.insert("content".into(), Value::Array(blocks));
    Value::Object(object)
}

fn serialize_assistant(message: &Message) -> Result<Value, AiError> {
    let mut blocks = Vec::with_capacity(message.tool_calls.len() + 1);
    if !message.content.is_empty() {
        blocks.push(text_block(&message.content));
    }
    for call in &message.tool_calls {
        let input = call.parsed_arguments().map_err(|error| {
            AiError::Protocol(format!("invalid tool call arguments JSON: {error}"))
        })?;
        if !input.is_object() {
            return Err(AiError::Protocol(
                "tool call arguments must be a JSON object".to_string(),
            ));
        }
        let mut block = Map::new();
        block.insert("type".into(), text_value("tool_use"));
        block.insert("id".into(), text_value(&call.id));
        block.insert("name".into(), text_value(&call.name));
        block.insert("input".into(), input);
        blocks.push(Value::Object(block));
    }
    if blocks.is_empty() {
        blocks.push(text_block(""));
    }

    let mut object = Map::new();
    object.insert("role".into(), text_value("assistant"));
    object.insert("content".into(), Value::Array(blocks));
    Ok(Value::Object(object))
}

fn serialize_tool_result(message: &Message) -> Result<Value, AiError> {
    let call_id = message
        .tool_call_id
        .as_deref()
        .filter(|id| !id.trim().is_empty())
        .ok_or_else(|| AiError::Config("tool message is missing tool_call_id".to_string()))?;

    let mut block = Map::new();
    block.insert("type".into(), text_value("tool_result"));
    block.insert("tool_use_id".into(), text_value(call_id));
    block.insert("content".into(), text_value(&message.content));

    let mut object = Map::new();
    object.insert("role".into(), text_value("user"));
    object.insert("content".into(), Value::Array(vec![Value::Object(block)]));
    Ok(Value::Object(object))
}

struct ToolBlock {
    id: String,
    name: String,
    initial_input: Value,
    partial_json: String,
}

enum Block {
    Text,
    Tool(ToolBlock),
    Other,
}

#[derive(Default)]
struct StreamState {
    blocks: BTreeMap<u64, Block>,
    finish_reason: Option<String>,
    input_tokens: Option<u64>,
    output_tokens: Option<u64>,
    saw_usage: bool,
    done: bool,
}

impl StreamState {
    fn usage(&self) -> Option<Usage> {
        if self.saw_usage {
            Some(Usage {
                input_tokens: self.input_tokens,
                output_tokens: self.output_tokens,
            })
        } else {
            None
        }
    }

    fn apply_usage(&mut self, usage: &Value) {
        if let Some(object) = usage.as_object() {
            if let Some(input) = object.get("input_tokens").and_then(Value::as_u64) {
                self.input_tokens = Some(input);
                self.saw_usage = true;
            }
            if let Some(output) = object.get("output_tokens").and_then(Value::as_u64) {
                self.output_tokens = Some(output);
                self.saw_usage = true;
            }
        }
    }

    fn finish(&mut self, on_event: &mut dyn FnMut(StreamEvent)) -> Result<(), AiError> {
        if self.done {
            return Ok(());
        }
        let blocks = std::mem::take(&mut self.blocks);
        for (_, block) in blocks {
            if let Block::Tool(tool) = block {
                on_event(StreamEvent::ToolCall(finish_tool(tool)?));
            }
        }
        on_event(StreamEvent::Done {
            finish_reason: self.finish_reason.take(),
            usage: self.usage(),
        });
        self.done = true;
        Ok(())
    }

    fn handle_event(
        &mut self,
        event: SseEvent,
        on_event: &mut dyn FnMut(StreamEvent),
    ) -> Result<SseFlow, AiError> {
        let data = event.data.trim();
        if data.is_empty() {
            return Ok(SseFlow::Continue);
        }
        let value: Value = serde_json::from_str(data)
            .map_err(|error| AiError::Protocol(format!("invalid JSON in SSE event: {error}")))?;

        let event_type = match event.event.as_deref() {
            Some(name) if !name.is_empty() => name,
            _ => value.get("type").and_then(Value::as_str).unwrap_or(""),
        };

        match event_type {
            "ping" => Ok(SseFlow::Continue),
            "message_start" => {
                let message = value.get("message").ok_or_else(|| {
                    AiError::Protocol("message_start event has no message object".to_string())
                })?;
                if let Some(usage) = message.get("usage") {
                    if !usage.is_null() {
                        self.apply_usage(usage);
                    }
                }
                Ok(SseFlow::Continue)
            }
            "content_block_start" => {
                self.handle_block_start(&value, on_event)?;
                Ok(SseFlow::Continue)
            }
            "content_block_delta" => {
                self.handle_block_delta(&value, on_event)?;
                Ok(SseFlow::Continue)
            }
            "content_block_stop" => {
                self.handle_block_stop(&value, on_event)?;
                Ok(SseFlow::Continue)
            }
            "message_delta" => {
                if let Some(delta) = value.get("delta").and_then(Value::as_object) {
                    if let Some(reason) = delta.get("stop_reason").and_then(Value::as_str) {
                        if !reason.is_empty() {
                            self.finish_reason = Some(reason.to_string());
                        }
                    }
                }
                if let Some(usage) = value.get("usage") {
                    if !usage.is_null() {
                        self.apply_usage(usage);
                    }
                }
                Ok(SseFlow::Continue)
            }
            "message_stop" => {
                self.finish(on_event)?;
                Ok(SseFlow::Stop)
            }
            "error" => Err(http::protocol_error(
                "provider stream error",
                &http::describe_error_value(&value),
            )),
            _ => {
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
                Ok(SseFlow::Continue)
            }
        }
    }

    fn handle_block_start(
        &mut self,
        value: &Value,
        on_event: &mut dyn FnMut(StreamEvent),
    ) -> Result<(), AiError> {
        let index = required_index(value)?;
        let block = value
            .get("content_block")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                AiError::Protocol("content_block_start event has no content_block".to_string())
            })?;
        match block.get("type").and_then(Value::as_str).unwrap_or("") {
            "text" => {
                if let Some(text) = block.get("text").and_then(Value::as_str) {
                    if !text.is_empty() {
                        on_event(StreamEvent::TextDelta(text.to_string()));
                    }
                }
                self.blocks.insert(index, Block::Text);
            }
            "tool_use" => {
                let id = block
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let name = block
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let initial_input = block.get("input").cloned().unwrap_or_else(empty_object);
                self.blocks.insert(
                    index,
                    Block::Tool(ToolBlock {
                        id,
                        name,
                        initial_input,
                        partial_json: String::new(),
                    }),
                );
            }
            _ => {
                self.blocks.insert(index, Block::Other);
            }
        }
        Ok(())
    }

    fn handle_block_delta(
        &mut self,
        value: &Value,
        on_event: &mut dyn FnMut(StreamEvent),
    ) -> Result<(), AiError> {
        let index = required_index(value)?;
        let delta = value
            .get("delta")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                AiError::Protocol("content_block_delta event has no delta object".to_string())
            })?;
        match delta.get("type").and_then(Value::as_str).unwrap_or("") {
            "text_delta" => {
                if let Some(text) = delta.get("text").and_then(Value::as_str) {
                    if !text.is_empty() {
                        on_event(StreamEvent::TextDelta(text.to_string()));
                    }
                }
            }
            "input_json_delta" => {
                let partial = delta
                    .get("partial_json")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                match self.blocks.get_mut(&index) {
                    Some(Block::Tool(tool)) => tool.partial_json.push_str(partial),
                    Some(_) => {
                        return Err(AiError::Protocol(format!(
                            "input_json_delta for non-tool content block {index}"
                        )));
                    }
                    None => {
                        return Err(AiError::Protocol(format!(
                            "input_json_delta for unknown content block {index}"
                        )));
                    }
                }
            }
            // thinking_delta, signature_delta, citations_delta and unknown
            // delta types are intentionally ignored.
            _ => {}
        }
        Ok(())
    }

    fn handle_block_stop(
        &mut self,
        value: &Value,
        on_event: &mut dyn FnMut(StreamEvent),
    ) -> Result<(), AiError> {
        let index = required_index(value)?;
        if let Some(Block::Tool(tool)) = self.blocks.remove(&index) {
            let call = finish_tool(tool)?;
            on_event(StreamEvent::ToolCall(call));
        }
        Ok(())
    }
}

fn required_index(value: &Value) -> Result<u64, AiError> {
    value
        .get("index")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            AiError::Protocol("Anthropic stream event is missing a numeric index".to_string())
        })
}

fn finish_tool(tool: ToolBlock) -> Result<ToolCall, AiError> {
    if tool.id.trim().is_empty() {
        return Err(AiError::Protocol(
            "tool_use block is missing an id".to_string(),
        ));
    }
    if tool.name.trim().is_empty() {
        return Err(AiError::Protocol(
            "tool_use block is missing a name".to_string(),
        ));
    }
    let arguments = if !tool.partial_json.is_empty() {
        tool.partial_json
    } else {
        let has_initial_input = tool
            .initial_input
            .as_object()
            .map(|object| !object.is_empty())
            .unwrap_or(false);
        if has_initial_input {
            serde_json::to_string(&tool.initial_input).map_err(|error| {
                AiError::Protocol(format!("failed to encode tool_use input: {error}"))
            })?
        } else {
            "{}".to_string()
        }
    };
    Ok(ToolCall {
        id: tool.id,
        name: tool.name,
        arguments,
    })
}

fn parse_usage(usage: Option<&Value>) -> Option<Usage> {
    let object = usage?.as_object()?;
    let input = object.get("input_tokens").and_then(Value::as_u64);
    let output = object.get("output_tokens").and_then(Value::as_u64);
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
        || value.get("type").and_then(Value::as_str) == Some("error")
    {
        return Err(http::protocol_error(
            "provider error",
            &http::describe_error_value(value),
        ));
    }

    let content = value
        .get("content")
        .and_then(Value::as_array)
        .ok_or_else(|| AiError::Protocol("response JSON has no content array".to_string()))?;
    let finish_reason = value
        .get("stop_reason")
        .and_then(Value::as_str)
        .map(str::to_string);
    let usage = parse_usage(value.get("usage"));

    for block in content {
        match block.get("type").and_then(Value::as_str).unwrap_or("") {
            "text" => {
                if let Some(text) = block.get("text").and_then(Value::as_str) {
                    if !text.is_empty() {
                        on_event(StreamEvent::TextDelta(text.to_string()));
                    }
                }
            }
            "tool_use" => {
                let id = block
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|id| !id.trim().is_empty())
                    .ok_or_else(|| {
                        AiError::Protocol("tool_use block is missing an id".to_string())
                    })?;
                let name = block
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|name| !name.trim().is_empty())
                    .ok_or_else(|| {
                        AiError::Protocol("tool_use block is missing a name".to_string())
                    })?;
                let input = block.get("input").cloned().unwrap_or_else(empty_object);
                if !input.is_object() {
                    return Err(AiError::Protocol(
                        "tool_use input must be a JSON object".to_string(),
                    ));
                }
                let arguments = serde_json::to_string(&input).map_err(|error| {
                    AiError::Protocol(format!("failed to encode tool_use input: {error}"))
                })?;
                on_event(StreamEvent::ToolCall(ToolCall {
                    id: id.to_string(),
                    name: name.to_string(),
                    arguments,
                }));
            }
            _ => {}
        }
    }

    on_event(StreamEvent::Done {
        finish_reason,
        usage,
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::InlineImage;

    #[test]
    fn body_hoists_system_and_serializes_messages_for_anthropic() {
        let request = ChatRequest {
            tools: vec![ToolDef {
                name: "click".into(),
                description: "Clica num elemento".into(),
                parameters: serde_json::json!({
                    "type": "object",
                    "properties": {"selector": {"type": "string"}},
                    "required": ["selector"]
                }),
            }],
            temperature: Some(0.3),
            ..ChatRequest::new(
                "claude-sonnet-4-5",
                vec![
                    Message::system("Regras 1"),
                    Message::system("Regras 2"),
                    Message::user_with_images(
                        "Veja a tela",
                        vec![InlineImage::from_png_base64("QUJD")],
                    ),
                    Message::assistant_with_tool_calls(
                        "vou clicar",
                        vec![ToolCall {
                            id: "toolu_1".into(),
                            name: "click".into(),
                            arguments: "{\"selector\":\"#go\"}".into(),
                        }],
                    ),
                    Message::tool_result("toolu_1", "click", "ok"),
                    Message::user("próximo"),
                ],
            )
        };

        let body = build_body(&request).unwrap();
        assert_eq!(body["model"], "claude-sonnet-4-5");
        assert_eq!(body["max_tokens"], DEFAULT_MAX_TOKENS);
        assert_eq!(body["stream"], true);
        assert_eq!(body["system"], "Regras 1\n\nRegras 2");
        assert!((body["temperature"].as_f64().unwrap() - 0.3).abs() < 1e-6);

        let messages = body["messages"].as_array().unwrap();
        assert_eq!(messages.len(), 4);
        assert_eq!(messages[0]["role"], "user");
        assert_eq!(messages[0]["content"][0]["type"], "text");
        assert_eq!(messages[0]["content"][0]["text"], "Veja a tela");
        assert_eq!(messages[0]["content"][1]["type"], "image");
        assert_eq!(messages[0]["content"][1]["source"]["type"], "base64");
        assert_eq!(messages[0]["content"][1]["source"]["media_type"], "image/png");
        assert_eq!(messages[0]["content"][1]["source"]["data"], "QUJD");

        assert_eq!(messages[1]["role"], "assistant");
        assert_eq!(messages[1]["content"][0]["type"], "text");
        assert_eq!(messages[1]["content"][1]["type"], "tool_use");
        assert_eq!(messages[1]["content"][1]["id"], "toolu_1");
        assert_eq!(messages[1]["content"][1]["input"]["selector"], "#go");

        assert_eq!(messages[2]["role"], "user");
        assert_eq!(messages[2]["content"][0]["type"], "tool_result");
        assert_eq!(messages[2]["content"][0]["tool_use_id"], "toolu_1");
        assert_eq!(messages[2]["content"][0]["content"], "ok");

        assert_eq!(messages[3]["content"][0]["text"], "próximo");
        assert!(messages.iter().all(|message| message["role"] != "system"));

        let tools = body["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0]["name"], "click");
        assert_eq!(tools[0]["input_schema"]["required"][0], "selector");
        assert!(tools[0].get("type").is_none());
    }

    #[test]
    fn body_uses_explicit_max_tokens_and_rejects_invalid_tool_arguments() {
        let mut request = ChatRequest::new("claude-haiku-4-5", vec![Message::user("oi")]);
        request.max_tokens = Some(128);
        let body = build_body(&request).unwrap();
        assert_eq!(body["max_tokens"], 128);
        assert!(body.get("system").is_none());
        assert!(body.get("tools").is_none());

        let bad = ChatRequest::new(
            "claude-haiku-4-5",
            vec![Message::assistant_with_tool_calls(
                "",
                vec![ToolCall {
                    id: "t".into(),
                    name: "x".into(),
                    arguments: "[1,2]".into(),
                }],
            )],
        );
        assert!(matches!(build_body(&bad), Err(AiError::Protocol(_))));

        let empty_args = ChatRequest::new(
            "claude-haiku-4-5",
            vec![Message::assistant_with_tool_calls(
                "",
                vec![ToolCall {
                    id: "t".into(),
                    name: "x".into(),
                    arguments: String::new(),
                }],
            )],
        );
        let body = build_body(&empty_args).unwrap();
        assert_eq!(body["messages"][0]["content"][0]["input"], serde_json::json!({}));
    }
}
