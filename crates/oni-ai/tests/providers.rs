use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use oni_ai::{
    browser_tools, build_user_message, collect_turn, create_provider, AiError, AssistantTurn,
    ChatRequest, InlineImage, LogEntry, LogLevel, Message, PageContext, ProviderConfig, ProviderKind,
    StreamEvent, ToolCall, Usage, MAX_ERROR_BODY_BYTES,
};
use serde_json::{json, Value};

#[derive(Debug)]
struct CapturedRequest {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl CapturedRequest {
    fn header(&self, name: &str) -> Option<&str> {
        let wanted = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(header_name, _)| header_name == &wanted)
            .map(|(_, value)| value.as_str())
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).expect("mock request body is JSON")
    }

    fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

struct MockServer {
    base_url: String,
    handle: Option<JoinHandle<Vec<CapturedRequest>>>,
}

impl MockServer {
    fn start<F>(expected_requests: usize, handler: F) -> Self
    where
        F: Fn(usize, &CapturedRequest) -> MockResponse + Send + 'static,
    {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind mock server");
        let address = listener.local_addr().expect("mock server address");
        let handle = thread::spawn(move || {
            let mut captured = Vec::with_capacity(expected_requests);
            for index in 0..expected_requests {
                let (mut stream, _) = listener.accept().expect("accept mock connection");
                let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                let request = read_http_request(&mut stream).expect("read mock request");
                let response = handler(index, &request);
                // A client is allowed to stop reading after `[DONE]` or
                // `message_stop`; a closed socket here is not a server error.
                let _ = write_response(&mut stream, &response);
                captured.push(request);
            }
            captured
        });
        Self {
            base_url: format!("http://{address}"),
            handle: Some(handle),
        }
    }

    fn base_url(&self) -> &str {
        &self.base_url
    }

    fn finish(mut self) -> Vec<CapturedRequest> {
        self.handle
            .take()
            .expect("mock server already finished")
            .join()
            .expect("mock server thread panicked")
    }
}

enum MockResponse {
    Full {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
    Chunked {
        status: u16,
        headers: Vec<(String, String)>,
        chunks: Vec<Vec<u8>>,
    },
}

impl MockResponse {
    fn json(status: u16, value: &Value) -> Self {
        Self::Full {
            status,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: serde_json::to_vec(value).expect("serialize mock JSON"),
        }
    }

    fn text(status: u16, content_type: &str, body: impl AsRef<[u8]>) -> Self {
        Self::Full {
            status,
            headers: vec![("Content-Type".into(), content_type.into())],
            body: body.as_ref().to_vec(),
        }
    }

    fn sse(body: impl AsRef<[u8]>) -> Self {
        Self::text(200, "text/event-stream; charset=utf-8", body)
    }

    fn chunked_sse(payload: &str, chunk_size: usize) -> Self {
        let chunks = payload
            .as_bytes()
            .chunks(chunk_size.max(1))
            .map(|chunk| chunk.to_vec())
            .collect();
        Self::Chunked {
            status: 200,
            headers: vec![(
                "Content-Type".into(),
                "text/event-stream; charset=utf-8".into(),
            )],
            chunks,
        }
    }
}

fn canonical_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        _ => "Status",
    }
}

fn write_response(stream: &mut TcpStream, response: &MockResponse) -> io::Result<()> {
    match response {
        MockResponse::Full {
            status,
            headers,
            body,
        } => {
            let mut head = format!("HTTP/1.1 {status} {}\r\n", canonical_reason(*status));
            for (name, value) in headers {
                head.push_str(&format!("{name}: {value}\r\n"));
            }
            head.push_str(&format!(
                "Content-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            ));
            stream.write_all(head.as_bytes())?;
            stream.write_all(body)?;
            stream.flush()
        }
        MockResponse::Chunked {
            status,
            headers,
            chunks,
        } => {
            let mut head = format!("HTTP/1.1 {status} {}\r\n", canonical_reason(*status));
            for (name, value) in headers {
                head.push_str(&format!("{name}: {value}\r\n"));
            }
            head.push_str("Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
            stream.write_all(head.as_bytes())?;
            for chunk in chunks {
                if chunk.is_empty() {
                    continue;
                }
                stream.write_all(format!("{:x}\r\n", chunk.len()).as_bytes())?;
                stream.write_all(chunk)?;
                stream.write_all(b"\r\n")?;
                stream.flush()?;
            }
            stream.write_all(b"0\r\n\r\n")?;
            stream.flush()
        }
    }
}

fn read_http_request(stream: &mut TcpStream) -> io::Result<CapturedRequest> {
    const MAX_HEADER_BYTES: usize = 64 * 1024;
    let mut head_bytes = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        stream.read_exact(&mut byte)?;
        head_bytes.push(byte[0]);
        if head_bytes.ends_with(b"\r\n\r\n") {
            break;
        }
        if head_bytes.len() > MAX_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request headers too large",
            ));
        }
    }

    let head = std::str::from_utf8(&head_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 request head"))?;
    let mut lines = head.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing request line"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing method"))?
        .to_string();
    let target = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing target"))?
        .to_string();

    let mut headers = Vec::new();
    let mut content_length = 0usize;
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim().to_string();
        if name == "content-length" {
            content_length = value.parse().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid Content-Length")
            })?;
        }
        headers.push((name, value));
    }

    if content_length > 16 * 1024 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "request body too large for mock",
        ));
    }
    let mut body = vec![0u8; content_length];
    stream.read_exact(&mut body)?;

    Ok(CapturedRequest {
        method,
        target,
        headers,
        body,
    })
}

fn anthropic_event(name: &str, value: Value) -> String {
    format!("event: {name}\ndata: {value}\n\n")
}

fn simple_request(model: &str) -> ChatRequest {
    ChatRequest::new(model, vec![Message::user("oi")])
}

fn assert_body_hides_secret(request: &CapturedRequest, secret: &str) {
    assert!(
        !request.body_text().contains(secret),
        "API key leaked into request body"
    );
}

#[test]
fn deepseek_streams_sse_text_tool_calls_and_usage_against_local_endpoint() {
    let secret = "sk-deep-secret";
    let stream_events = [
        json!({
            "id": "c1",
            "object": "chat.completion.chunk",
            "choices": [{"index": 0, "delta": {"role": "assistant", "content": ""}, "finish_reason": null}]
        }),
        json!({"choices": [{"index": 0, "delta": {"content": "Olá"}, "finish_reason": null}]}),
        json!({"choices": [{"index": 0, "delta": {"content": ", mundo"}, "finish_reason": null}]}),
        json!({"choices": [{"index": 0, "delta": {"tool_calls": [{
            "index": 0,
            "id": "call_1",
            "type": "function",
            "function": {"name": "navigate", "arguments": "{\"url\":\"https://exa"}
        }]}, "finish_reason": null}]}),
        json!({"choices": [{"index": 0, "delta": {"tool_calls": [{
            "index": 1,
            "id": "call_2",
            "type": "function",
            "function": {"name": "screenshot", "arguments": "{}"}
        }]}, "finish_reason": null}]}),
        json!({"choices": [{"index": 0, "delta": {"tool_calls": [{
            "index": 0,
            "function": {"arguments": "mple.com\"}"}
        }]}, "finish_reason": null}]}),
        json!({
            "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}],
            "usage": {"prompt_tokens": 12, "completion_tokens": 34, "total_tokens": 46}
        }),
    ];
    let mut sse_payload = String::new();
    for event in &stream_events {
        sse_payload.push_str(&format!("data: {event}\n\n"));
    }
    sse_payload.push_str("data: [DONE]\n\n");
    // Must be ignored because the consumer stops at `[DONE]`.
    sse_payload.push_str("data: {\"choices\":[{\"delta\":{\"content\":\"IGNORADO\"}}]}\n\n");

    let server = MockServer::start(2, move |_, _| MockResponse::chunked_sse(&sse_payload, 23));
    let provider = create_provider(
        &ProviderConfig::new(ProviderKind::DeepSeek, secret).with_base_url(server.base_url()),
    )
    .expect("DeepSeek provider builds");

    let mut request = ChatRequest::new(
        "deepseek-chat",
        vec![Message::system("Você é útil."), Message::user("Oi")],
    );
    request.tools = vec![browser_tools()[0].clone()];
    request.max_tokens = Some(256);
    request.temperature = Some(0.2);

    let mut events = Vec::new();
    provider
        .chat_stream(request.clone(), &mut |event| events.push(event))
        .expect("DeepSeek stream succeeds");

    let expected_tools = vec![
        ToolCall {
            id: "call_1".into(),
            name: "navigate".into(),
            arguments: "{\"url\":\"https://example.com\"}".into(),
        },
        ToolCall {
            id: "call_2".into(),
            name: "screenshot".into(),
            arguments: "{}".into(),
        },
    ];
    let expected_usage = Usage {
        input_tokens: Some(12),
        output_tokens: Some(34),
    };
    assert_eq!(
        events,
        vec![
            StreamEvent::TextDelta("Olá".into()),
            StreamEvent::TextDelta(", mundo".into()),
            StreamEvent::ToolCall(expected_tools[0].clone()),
            StreamEvent::ToolCall(expected_tools[1].clone()),
            StreamEvent::Done {
                finish_reason: Some("tool_calls".into()),
                usage: Some(expected_usage),
            },
        ]
    );

    let turn = collect_turn(provider.as_ref(), request).expect("collect_turn succeeds");
    assert_eq!(
        turn,
        AssistantTurn {
            text: "Olá, mundo".into(),
            tool_calls: expected_tools,
            finish_reason: Some("tool_calls".into()),
            usage: Some(expected_usage),
        }
    );

    let requests = server.finish();
    assert_eq!(requests.len(), 2);
    for request in &requests {
        assert_eq!(request.method, "POST");
        assert_eq!(request.target, "/v1/chat/completions");
        assert_eq!(request.header("authorization"), Some("Bearer sk-deep-secret"));
        assert_eq!(request.header("x-api-key"), None);
        assert!(request.header("content-type").unwrap().starts_with("application/json"));
        assert_eq!(request.header("accept"), Some("text/event-stream"));
        assert_body_hides_secret(request, secret);

        let body = request.json();
        assert_eq!(body["model"], "deepseek-chat");
        assert_eq!(body["stream"], true);
        assert_eq!(body["max_tokens"], 256);
        assert!((body["temperature"].as_f64().unwrap() - 0.2).abs() < 1e-5);
        assert_eq!(body["messages"][0]["role"], "system");
        assert_eq!(body["messages"][0]["content"], "Você é útil.");
        assert_eq!(body["messages"][1]["role"], "user");
        assert_eq!(body["messages"][1]["content"], "Oi");
        assert_eq!(body["tools"].as_array().unwrap().len(), 1);
        assert_eq!(body["tools"][0]["type"], "function");
        assert_eq!(body["tools"][0]["function"]["name"], "navigate");
        assert_eq!(body["tools"][0]["function"]["parameters"]["type"], "object");
    }
}

#[test]
fn openai_uses_bearer_image_parts_and_max_completion_tokens_for_reasoning_models() {
    let secret = "sk-openai-secret";
    let sse_payload = format!(
        "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
        json!({"choices": [{"index": 0, "delta": {"content": "ok"}, "finish_reason": null}]}),
        json!({
            "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 3, "completion_tokens": 4, "total_tokens": 7}
        })
    );
    let server = MockServer::start(2, move |_, _| MockResponse::sse(sse_payload.as_str()));
    let provider = create_provider(
        &ProviderConfig::new(ProviderKind::OpenAi, secret)
            .with_base_url(format!("{}/v1/", server.base_url())),
    )
    .expect("OpenAI provider builds");

    let mut reasoning = ChatRequest::new(
        "o4-mini",
        vec![Message::user_with_images(
            "Veja a imagem",
            vec![InlineImage::from_png_base64("QUJD")],
        )],
    );
    reasoning.max_tokens = Some(512);
    let turn = collect_turn(provider.as_ref(), reasoning).expect("reasoning call succeeds");
    assert_eq!(turn.text, "ok");
    assert_eq!(turn.finish_reason.as_deref(), Some("stop"));
    assert_eq!(
        turn.usage,
        Some(Usage {
            input_tokens: Some(3),
            output_tokens: Some(4),
        })
    );

    let mut regular = ChatRequest::new("gpt-4.1", vec![Message::user("Oi")]);
    regular.max_tokens = Some(128);
    let turn = collect_turn(provider.as_ref(), regular).expect("regular call succeeds");
    assert_eq!(turn.text, "ok");

    let requests = server.finish();
    assert_eq!(requests.len(), 2);
    for request in &requests {
        assert_eq!(request.method, "POST");
        assert_eq!(request.target, "/v1/chat/completions");
        assert_eq!(request.header("authorization"), Some("Bearer sk-openai-secret"));
        assert_eq!(request.header("x-api-key"), None);
        assert_body_hides_secret(request, secret);
    }

    let reasoning_body = requests[0].json();
    assert_eq!(reasoning_body["model"], "o4-mini");
    assert_eq!(reasoning_body["stream"], true);
    assert_eq!(reasoning_body["max_completion_tokens"], 512);
    assert!(reasoning_body.get("max_tokens").is_none());
    let parts = reasoning_body["messages"][0]["content"].as_array().unwrap();
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0]["type"], "text");
    assert_eq!(parts[0]["text"], "Veja a imagem");
    assert_eq!(parts[1]["type"], "image_url");
    assert_eq!(parts[1]["image_url"]["url"], "data:image/png;base64,QUJD");

    let regular_body = requests[1].json();
    assert_eq!(regular_body["model"], "gpt-4.1");
    assert_eq!(regular_body["max_tokens"], 128);
    assert!(regular_body.get("max_completion_tokens").is_none());
    assert_eq!(regular_body["messages"][0]["role"], "user");
    assert_eq!(regular_body["messages"][0]["content"], "Oi");
}

#[test]
fn anthropic_streams_text_tool_use_default_max_tokens_and_request_shape() {
    let secret = "sk-ant-secret";
    let mut payload = String::new();
    payload.push_str(&anthropic_event(
        "message_start",
        json!({
            "type": "message_start",
            "message": {
                "id": "msg_1",
                "type": "message",
                "role": "assistant",
                "content": [],
                "model": "claude-sonnet-4-5",
                "stop_reason": null,
                "usage": {"input_tokens": 25, "output_tokens": 1}
            }
        }),
    ));
    payload.push_str(&anthropic_event("ping", json!({"type": "ping"})));
    payload.push_str(&anthropic_event(
        "content_block_start",
        json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
    ));
    payload.push_str(&anthropic_event(
        "content_block_delta",
        json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Olá, "}}),
    ));
    payload.push_str(&anthropic_event(
        "content_block_delta",
        json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "mundo"}}),
    ));
    payload.push_str(&anthropic_event(
        "content_block_stop",
        json!({"type": "content_block_stop", "index": 0}),
    ));
    payload.push_str(&anthropic_event(
        "content_block_start",
        json!({
            "type": "content_block_start",
            "index": 1,
            "content_block": {"type": "tool_use", "id": "toolu_1", "name": "scroll", "input": {}}
        }),
    ));
    payload.push_str(&anthropic_event(
        "content_block_delta",
        json!({
            "type": "content_block_delta",
            "index": 1,
            "delta": {"type": "input_json_delta", "partial_json": "{\"direction\":"}
        }),
    ));
    payload.push_str(&anthropic_event(
        "content_block_delta",
        json!({
            "type": "content_block_delta",
            "index": 1,
            "delta": {"type": "input_json_delta", "partial_json": "\"down\",\"amount\":2}"}
        }),
    ));
    payload.push_str(&anthropic_event(
        "content_block_stop",
        json!({"type": "content_block_stop", "index": 1}),
    ));
    payload.push_str(&anthropic_event(
        "content_block_start",
        json!({
            "type": "content_block_start",
            "index": 2,
            "content_block": {"type": "tool_use", "id": "toolu_2", "name": "screenshot", "input": {}}
        }),
    ));
    payload.push_str(&anthropic_event(
        "content_block_stop",
        json!({"type": "content_block_stop", "index": 2}),
    ));
    payload.push_str(&anthropic_event(
        "message_delta",
        json!({
            "type": "message_delta",
            "delta": {"stop_reason": "tool_use", "stop_sequence": null},
            "usage": {"output_tokens": 42}
        }),
    ));
    payload.push_str(&anthropic_event(
        "message_stop",
        json!({"type": "message_stop"}),
    ));

    let server = MockServer::start(1, move |_, _| MockResponse::chunked_sse(&payload, 17));
    let provider = create_provider(
        &ProviderConfig::new(ProviderKind::Anthropic, secret).with_base_url(server.base_url()),
    )
    .expect("Anthropic provider builds");

    let mut request = ChatRequest::new(
        "claude-sonnet-4-5",
        vec![
            Message::system("Regras A"),
            Message::system("Regras B"),
            Message::user_with_images("Analise", vec![InlineImage::from_png_base64("QUJD")]),
            Message::assistant_with_tool_calls(
                "Vou rolar",
                vec![ToolCall {
                    id: "toolu_old".into(),
                    name: "scroll".into(),
                    arguments: "{\"direction\":\"down\"}".into(),
                }],
            ),
            Message::tool_result("toolu_old", "scroll", "ok"),
            Message::user("Agora capture"),
        ],
    );
    request.tools = browser_tools();
    request.temperature = Some(0.4);

    let mut events = Vec::new();
    provider
        .chat_stream(request, &mut |event| events.push(event))
        .expect("Anthropic stream succeeds");
    assert_eq!(
        events,
        vec![
            StreamEvent::TextDelta("Olá, ".into()),
            StreamEvent::TextDelta("mundo".into()),
            StreamEvent::ToolCall(ToolCall {
                id: "toolu_1".into(),
                name: "scroll".into(),
                arguments: "{\"direction\":\"down\",\"amount\":2}".into(),
            }),
            StreamEvent::ToolCall(ToolCall {
                id: "toolu_2".into(),
                name: "screenshot".into(),
                arguments: "{}".into(),
            }),
            StreamEvent::Done {
                finish_reason: Some("tool_use".into()),
                usage: Some(Usage {
                    input_tokens: Some(25),
                    output_tokens: Some(42),
                }),
            },
        ]
    );

    let requests = server.finish();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(request.method, "POST");
    assert_eq!(request.target, "/v1/messages");
    assert_eq!(request.header("x-api-key"), Some("sk-ant-secret"));
    assert_eq!(request.header("anthropic-version"), Some("2023-06-01"));
    assert_eq!(request.header("authorization"), None);
    assert!(request.header("content-type").unwrap().starts_with("application/json"));
    assert_eq!(request.header("accept"), Some("text/event-stream"));
    assert_body_hides_secret(request, secret);

    let body = request.json();
    assert_eq!(body["model"], "claude-sonnet-4-5");
    assert_eq!(body["max_tokens"], 4096);
    assert_eq!(body["stream"], true);
    assert_eq!(body["system"], "Regras A\n\nRegras B");
    assert!((body["temperature"].as_f64().unwrap() - 0.4).abs() < 1e-5);

    let messages = body["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 4);
    assert!(messages.iter().all(|message| message["role"] != "system"));

    assert_eq!(messages[0]["role"], "user");
    assert_eq!(messages[0]["content"][0]["type"], "text");
    assert_eq!(messages[0]["content"][0]["text"], "Analise");
    assert_eq!(messages[0]["content"][1]["type"], "image");
    assert_eq!(messages[0]["content"][1]["source"]["type"], "base64");
    assert_eq!(messages[0]["content"][1]["source"]["media_type"], "image/png");
    assert_eq!(messages[0]["content"][1]["source"]["data"], "QUJD");

    assert_eq!(messages[1]["role"], "assistant");
    assert_eq!(messages[1]["content"][0]["type"], "text");
    assert_eq!(messages[1]["content"][0]["text"], "Vou rolar");
    assert_eq!(messages[1]["content"][1]["type"], "tool_use");
    assert_eq!(messages[1]["content"][1]["id"], "toolu_old");
    assert_eq!(messages[1]["content"][1]["name"], "scroll");
    assert_eq!(messages[1]["content"][1]["input"]["direction"], "down");

    assert_eq!(messages[2]["role"], "user");
    assert_eq!(messages[2]["content"][0]["type"], "tool_result");
    assert_eq!(messages[2]["content"][0]["tool_use_id"], "toolu_old");
    assert_eq!(messages[2]["content"][0]["content"], "ok");

    assert_eq!(messages[3]["role"], "user");
    assert_eq!(messages[3]["content"][0]["text"], "Agora capture");

    let tools = body["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 7);
    assert_eq!(tools[0]["name"], "navigate");
    assert_eq!(tools[0]["input_schema"]["type"], "object");
    assert_eq!(tools[0]["input_schema"]["required"][0], "url");
    assert!(tools[0].get("type").is_none());
    assert!(tools[0].get("parameters").is_none());
}

#[test]
fn openai_non_stream_json_fallback_returns_text_tool_call_finish_and_usage() {
    let secret = "sk-openai-fallback";
    let response = json!({
        "id": "chatcmpl-1",
        "object": "chat.completion",
        "model": "gpt-4.1",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": "Resposta final",
                "tool_calls": [{
                    "id": "call_9",
                    "type": "function",
                    "function": {"name": "read_page", "arguments": "{\"x\":1}"}
                }]
            },
            "finish_reason": "tool_calls"
        }],
        "usage": {"prompt_tokens": 5, "completion_tokens": 7, "total_tokens": 12}
    });
    let server = MockServer::start(1, move |_, _| MockResponse::json(200, &response));
    let provider = create_provider(
        &ProviderConfig::new(ProviderKind::OpenAi, secret)
            .with_base_url(format!("{}/v1", server.base_url())),
    )
    .expect("OpenAI provider builds");

    let mut request = ChatRequest::new(
        "gpt-4.1",
        vec![Message::system("Sistema"), Message::user("Pergunta")],
    );
    request.max_tokens = Some(200);
    let turn = collect_turn(provider.as_ref(), request).expect("fallback succeeds");
    assert_eq!(
        turn,
        AssistantTurn {
            text: "Resposta final".into(),
            tool_calls: vec![ToolCall {
                id: "call_9".into(),
                name: "read_page".into(),
                arguments: "{\"x\":1}".into(),
            }],
            finish_reason: Some("tool_calls".into()),
            usage: Some(Usage {
                input_tokens: Some(5),
                output_tokens: Some(7),
            }),
        }
    );

    let requests = server.finish();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].target, "/v1/chat/completions");
    assert_eq!(requests[0].header("authorization"), Some("Bearer sk-openai-fallback"));
    assert_body_hides_secret(&requests[0], secret);
    let body = requests[0].json();
    assert_eq!(body["stream"], true);
    assert_eq!(body["max_tokens"], 200);
    assert!(body.get("tools").is_none());
}

#[test]
fn anthropic_non_stream_json_fallback_returns_text_tool_use_finish_and_usage() {
    let secret = "sk-ant-fallback";
    let response = json!({
        "id": "msg_2",
        "type": "message",
        "role": "assistant",
        "model": "claude-haiku-4-5",
        "content": [
            {"type": "text", "text": "Feito"},
            {"type": "tool_use", "id": "toolu_9", "name": "read_page", "input": {}}
        ],
        "stop_reason": "tool_use",
        "usage": {"input_tokens": 10, "output_tokens": 20}
    });
    let server = MockServer::start(1, move |_, _| MockResponse::json(200, &response));
    let provider = create_provider(
        &ProviderConfig::new(ProviderKind::Anthropic, secret).with_base_url(server.base_url()),
    )
    .expect("Anthropic provider builds");

    let request = ChatRequest::new(
        "claude-haiku-4-5",
        vec![Message::system("Sistema"), Message::user("Pergunta")],
    );
    let turn = collect_turn(provider.as_ref(), request).expect("fallback succeeds");
    assert_eq!(
        turn,
        AssistantTurn {
            text: "Feito".into(),
            tool_calls: vec![ToolCall {
                id: "toolu_9".into(),
                name: "read_page".into(),
                arguments: "{}".into(),
            }],
            finish_reason: Some("tool_use".into()),
            usage: Some(Usage {
                input_tokens: Some(10),
                output_tokens: Some(20),
            }),
        }
    );

    let requests = server.finish();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].target, "/v1/messages");
    assert_eq!(requests[0].header("x-api-key"), Some("sk-ant-fallback"));
    assert_eq!(requests[0].header("anthropic-version"), Some("2023-06-01"));
    assert_eq!(requests[0].header("authorization"), None);
    assert_body_hides_secret(&requests[0], secret);
    let body = requests[0].json();
    assert_eq!(body["max_tokens"], 4096);
    assert_eq!(body["system"], "Sistema");
    assert_eq!(body["messages"].as_array().unwrap().len(), 1);
    assert_eq!(body["messages"][0]["role"], "user");
}

#[test]
fn openai_stream_emits_single_done_when_connection_closes_without_done_marker() {
    let payload = format!(
        "data: {}\n\n",
        json!({"choices": [{"index": 0, "delta": {"content": "fim"}, "finish_reason": "stop"}]})
    );
    let server = MockServer::start(1, move |_, _| MockResponse::sse(payload.as_str()));
    let provider = create_provider(
        &ProviderConfig::new(ProviderKind::DeepSeek, "sk-close").with_base_url(server.base_url()),
    )
    .unwrap();

    let mut events = Vec::new();
    provider
        .chat_stream(simple_request("deepseek-chat"), &mut |event| events.push(event))
        .expect("stream without [DONE] still succeeds");
    assert_eq!(
        events,
        vec![
            StreamEvent::TextDelta("fim".into()),
            StreamEvent::Done {
                finish_reason: Some("stop".into()),
                usage: None,
            },
        ]
    );
    assert_eq!(server.finish().len(), 1);
}

#[test]
fn anthropic_stream_emits_single_done_when_connection_closes_without_message_stop() {
    let mut payload = String::new();
    payload.push_str(&anthropic_event(
        "message_start",
        json!({
            "type": "message_start",
            "message": {
                "id": "msg_close",
                "type": "message",
                "role": "assistant",
                "content": [],
                "model": "claude-haiku-4-5",
                "stop_reason": null,
                "usage": {"input_tokens": 7, "output_tokens": 1}
            }
        }),
    ));
    payload.push_str(&anthropic_event(
        "content_block_start",
        json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
    ));
    payload.push_str(&anthropic_event(
        "content_block_delta",
        json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "fim"}}),
    ));
    payload.push_str(&anthropic_event(
        "content_block_stop",
        json!({"type": "content_block_stop", "index": 0}),
    ));
    payload.push_str(&anthropic_event(
        "message_delta",
        json!({
            "type": "message_delta",
            "delta": {"stop_reason": "end_turn", "stop_sequence": null},
            "usage": {"output_tokens": 3}
        }),
    ));

    let server = MockServer::start(1, move |_, _| MockResponse::sse(payload.as_str()));
    let provider = create_provider(
        &ProviderConfig::new(ProviderKind::Anthropic, "sk-ant-close")
            .with_base_url(server.base_url()),
    )
    .unwrap();

    let mut events = Vec::new();
    provider
        .chat_stream(
            simple_request("claude-haiku-4-5"),
            &mut |event| events.push(event),
        )
        .expect("stream without message_stop still succeeds");
    assert_eq!(
        events,
        vec![
            StreamEvent::TextDelta("fim".into()),
            StreamEvent::Done {
                finish_reason: Some("end_turn".into()),
                usage: Some(Usage {
                    input_tokens: Some(7),
                    output_tokens: Some(3),
                }),
            },
        ]
    );
    assert_eq!(server.finish().len(), 1);
}

#[test]
fn status_errors_are_redacted_and_body_is_capped_for_every_provider() {
    for (kind, id) in [
        (ProviderKind::DeepSeek, "deepseek"),
        (ProviderKind::OpenAi, "openai"),
        (ProviderKind::Anthropic, "anthropic"),
    ] {
        let secret = format!("sk-status-secret-{id}");
        let response_body = format!("falha de autenticação para {secret}: {}", "ç".repeat(20_000));
        let server = MockServer::start(1, move |_, _| {
            MockResponse::text(401, "text/plain; charset=utf-8", response_body.as_bytes())
        });
        let provider = create_provider(
            &ProviderConfig::new(kind, &secret).with_base_url(server.base_url()),
        )
        .expect("provider with valid key builds");

        let error = collect_turn(provider.as_ref(), simple_request("model-test"))
            .expect_err("401 must fail");
        let requests = server.finish();
        assert_eq!(requests.len(), 1);
        assert_body_hides_secret(&requests[0], &secret);

        match &error {
            AiError::Status { code, body } => {
                assert_eq!(*code, 401);
                assert!(body.len() <= MAX_ERROR_BODY_BYTES, "{} bytes", body.len());
                assert!(!body.contains(&secret));
                assert!(body.starts_with("falha de autenticação para ***:"), "{body}");
                assert!(body.contains('ç'));
            }
            other => panic!("expected Status error for {kind:?}, got {other:?}"),
        }

        let rendered = format!("{error} | {error:?}");
        assert!(!rendered.contains(&secret));
        assert!(!format!("{provider:?}").contains(&secret));
    }
}

#[test]
fn openai_stream_errors_are_protocol_errors_and_redact_key() {
    let secret = "sk-stream-secret-123";
    let long_detail = "x".repeat(5_000);
    let error_payload = format!(
        "event: error\ndata: {}\n\n",
        json!({"error": {"type": "overloaded_error", "message": format!("falha {secret} {long_detail}")}})
    );
    let malformed = "data: {\"choices\": [\n\n";
    let server = MockServer::start(2, move |index, _| match index {
        0 => MockResponse::sse(error_payload.as_str()),
        _ => MockResponse::sse(malformed),
    });
    let provider = create_provider(
        &ProviderConfig::new(ProviderKind::OpenAi, secret).with_base_url(server.base_url()),
    )
    .unwrap();

    let first = collect_turn(provider.as_ref(), simple_request("gpt-4.1"))
        .expect_err("in-stream error event must fail");
    match &first {
        AiError::Protocol(message) => {
            assert!(!message.contains(secret));
            assert!(message.contains("***"));
            assert!(message.contains("overloaded_error"));
            assert!(message.len() < 2_300, "detail was not bounded: {}", message.len());
        }
        other => panic!("expected Protocol error, got {other:?}"),
    }
    let rendered = format!("{first} | {first:?}");
    assert!(!rendered.contains(secret));

    let second = collect_turn(provider.as_ref(), simple_request("gpt-4.1"))
        .expect_err("malformed SSE JSON must fail");
    assert!(matches!(second, AiError::Protocol(_)));
    let rendered = format!("{second} | {second:?}");
    assert!(rendered.contains("invalid JSON in SSE event"));
    assert!(!rendered.contains(secret));

    assert_eq!(server.finish().len(), 2);
}

#[test]
fn anthropic_stream_error_events_are_redacted() {
    let secret = "sk-ant-stream-secret";
    let payload = anthropic_event(
        "error",
        json!({
            "type": "error",
            "error": {"type": "overloaded_error", "message": format!("sobrecarga {secret}")}
        }),
    );
    let server = MockServer::start(1, move |_, _| MockResponse::sse(payload.as_str()));
    let provider = create_provider(
        &ProviderConfig::new(ProviderKind::Anthropic, secret).with_base_url(server.base_url()),
    )
    .unwrap();

    let error = collect_turn(provider.as_ref(), simple_request("claude-haiku-4-5"))
        .expect_err("in-stream error event must fail");
    match &error {
        AiError::Protocol(message) => {
            assert!(!message.contains(secret));
            assert!(message.contains("***"));
            assert!(message.contains("overloaded_error"));
            assert!(message.contains("sobrecarga"));
        }
        other => panic!("expected Protocol error, got {other:?}"),
    }
    let rendered = format!("{error} | {error:?}");
    assert!(!rendered.contains(secret));
    assert_eq!(server.finish().len(), 1);
}

#[test]
fn browser_context_and_tool_definitions_reach_wire_request() {
    let secret = "sk-context";
    let sse_payload = format!(
        "data: {}\n\ndata: [DONE]\n\n",
        json!({"choices": [{"index": 0, "delta": {"content": "ok"}, "finish_reason": "stop"}]})
    );
    let server = MockServer::start(1, move |_, _| MockResponse::sse(sse_payload.as_str()));
    let context = PageContext {
        url: "https://example.com/artigo".into(),
        title: "Artigo de teste".into(),
        text: "Texto limpo da página.".into(),
        selection: Some("trecho selecionado".into()),
        logs: vec![
            LogEntry::network(LogLevel::Info, "GET /api 200"),
            LogEntry::console(LogLevel::Warn, "aviso"),
        ],
        screenshot_base64: Some("QUJD".into()),
    };
    let user_message = build_user_message("Resuma a página.", &context);
    let mut request = ChatRequest::new(
        "gpt-4.1",
        vec![Message::system("Você é um assistente."), user_message],
    );
    request.tools = browser_tools();
    request.max_tokens = Some(64);

    let provider = create_provider(
        &ProviderConfig::new(ProviderKind::OpenAi, secret).with_base_url(server.base_url()),
    )
    .unwrap();
    let turn = collect_turn(provider.as_ref(), request).expect("context request succeeds");
    assert_eq!(turn.text, "ok");
    assert_eq!(turn.finish_reason.as_deref(), Some("stop"));
    assert_eq!(turn.tool_calls.len(), 0);

    let requests = server.finish();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(request.target, "/v1/chat/completions");
    assert_eq!(request.header("authorization"), Some("Bearer sk-context"));
    assert_body_hides_secret(request, secret);

    let body = request.json();
    let tools = body["tools"].as_array().unwrap();
    let names: Vec<&str> = tools
        .iter()
        .map(|tool| tool["function"]["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        ["navigate", "open_tab", "read_page", "scroll", "fill", "click", "screenshot"]
    );

    let content = body["messages"][1]["content"].as_array().unwrap();
    assert_eq!(content.len(), 2);
    let prompt = content[0]["text"].as_str().unwrap();
    assert!(prompt.starts_with("Resuma a página.\n\n"));
    for needle in [
        "## Contexto da página",
        "URL: https://example.com/artigo",
        "Título: Artigo de teste",
        "### Texto da página\nTexto limpo da página.",
        "### Seleção\ntrecho selecionado",
        "### Logs (rede/console)",
        "- [network:info] GET /api 200",
        "- [console:warn] aviso",
        "### Captura de tela",
    ] {
        assert!(prompt.contains(needle), "missing {needle:?} in prompt");
    }
    // The prompt only announces the screenshot; the raw base64 travels as
    // the separate multimodal image part.
    assert!(!prompt.contains("QUJD"));
    assert_eq!(content[1]["type"], "image_url");
    assert_eq!(content[1]["image_url"]["url"], "data:image/png;base64,QUJD");
}
