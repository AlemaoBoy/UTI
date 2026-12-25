//! Browser tool definitions and confirmation policy.
//!
//! The AI adapter exposes these tools to models; the browser executes them.
//! [`requires_confirmation`] is the single, deterministic policy deciding when
//! a tool call needs explicit user confirmation before execution.

use reqwest::Url;
use serde_json::{json, Value};

use crate::context::is_onion_url;
use crate::types::ToolDef;

/// Names of every built-in browser tool, in the order returned by
/// [`browser_tools`].
pub const BROWSER_TOOL_NAMES: [&str; 7] = [
    "navigate",
    "open_tab",
    "read_page",
    "scroll",
    "fill",
    "click",
    "screenshot",
];

/// Returns the JSON-schema definitions of all built-in browser tools.
pub fn browser_tools() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "navigate".into(),
            description: "Navega a aba ativa para uma URL http(s). Exige confirmação do usuário para .onion ou esquemas não http(s).".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "URL http(s) de destino."
                    }
                },
                "required": ["url"],
                "additionalProperties": false
            }),
        },
        ToolDef {
            name: "open_tab".into(),
            description: "Abre uma URL http(s) em uma nova aba. Exige confirmação do usuário para .onion ou esquemas não http(s).".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "URL http(s) a abrir na nova aba."
                    }
                },
                "required": ["url"],
                "additionalProperties": false
            }),
        },
        ToolDef {
            name: "read_page".into(),
            description: "Lê o título e o texto limpo da página atual.".into(),
            parameters: empty_parameters(),
        },
        ToolDef {
            name: "scroll".into(),
            description: "Rola a viewport da página atual.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "direction": {
                        "type": "string",
                        "enum": ["up", "down"],
                        "description": "Direção da rolagem."
                    },
                    "amount": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 10,
                        "default": 1,
                        "description": "Quantidade de alturas de viewport a rolar."
                    }
                },
                "required": ["direction"],
                "additionalProperties": false
            }),
        },
        ToolDef {
            name: "fill".into(),
            description: "Preenche um campo de formulário identificado por seletor CSS. Sempre exige confirmação explícita do usuário.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "selector": {
                        "type": "string",
                        "description": "Seletor CSS do campo."
                    },
                    "value": {
                        "type": "string",
                        "description": "Valor a digitar no campo."
                    }
                },
                "required": ["selector", "value"],
                "additionalProperties": false
            }),
        },
        ToolDef {
            name: "click".into(),
            description: "Clica em um elemento identificado por seletor CSS. Sempre exige confirmação explícita do usuário.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "selector": {
                        "type": "string",
                        "description": "Seletor CSS do elemento."
                    }
                },
                "required": ["selector"],
                "additionalProperties": false
            }),
        },
        ToolDef {
            name: "screenshot".into(),
            description: "Captura a viewport atual como imagem PNG em base64.".into(),
            parameters: empty_parameters(),
        },
    ]
}

fn empty_parameters() -> Value {
    json!({
        "type": "object",
        "properties": {},
        "required": [],
        "additionalProperties": false
    })
}

/// Returns `true` when executing `tool_name` with `arguments` requires
/// explicit user confirmation.
///
/// Policy:
/// - `fill` and `click` always require confirmation.
/// - `navigate` and `open_tab` require confirmation when `url` is missing,
///   unparseable, not `http`/`https`, or points to a `.onion` host.
/// - `read_page`, `scroll` and `screenshot` do not require confirmation.
/// - Unknown tool names fail closed and require confirmation.
pub fn requires_confirmation(tool_name: &str, arguments: &Value) -> bool {
    match tool_name {
        "navigate" | "open_tab" => target_requires_confirmation(arguments.get("url")),
        "fill" | "click" => true,
        "read_page" | "scroll" | "screenshot" => false,
        _ => true,
    }
}

fn target_requires_confirmation(target: Option<&Value>) -> bool {
    let Some(raw) = target.and_then(Value::as_str) else {
        return true;
    };
    let raw = raw.trim();
    if raw.is_empty() || raw.chars().any(char::is_whitespace) {
        return true;
    }
    match Url::parse(raw) {
        Ok(url) => {
            !matches!(url.scheme(), "http" | "https")
                || url.host_str().is_none()
                || is_onion_url(raw)
        }
        Err(_) => true,
    }
}

/// Heuristic hint identifying selectors that commonly target credentials,
/// payment data or other sensitive fields.
///
/// This is advisory UI metadata: `fill` and `click` require confirmation
/// regardless of the selector, so sensitive fields can receive a stronger
/// warning without changing the confirmation policy.
pub fn is_sensitive_selector(selector: &str) -> bool {
    let lower = selector.to_ascii_lowercase();
    if lower.trim().is_empty() {
        return false;
    }

    const NEEDLES: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "senha",
        "secret",
        "token",
        "api_key",
        "api-key",
        "apikey",
        "credit-card",
        "creditcard",
        "credit_card",
        "card-number",
        "card_number",
        "cardnumber",
        "cc-number",
        "cc-num",
        "cc-exp",
        "cvv",
        "cvc",
        "ssn",
        "social-security",
        "iban",
        "routing-number",
        "routing_number",
        "account-number",
        "account_number",
        "one-time",
        "one_time",
        "one-time-code",
        "2fa",
        "mfa",
        "private-key",
        "private_key",
        "mnemonic",
        "seed-phrase",
        "seed_phrase",
        "cartao",
        "cartão",
        "cpf",
        "cnpj",
    ];
    if NEEDLES.iter().any(|needle| lower.contains(needle)) {
        return true;
    }

    lower
        .split(|character: char| !character.is_ascii_alphanumeric())
        .filter(|token| !token.is_empty())
        .any(|token| {
            matches!(
                token,
                "pin" | "pwd" | "otp" | "cvv" | "cvc" | "ssn" | "iban" | "seed" | "wallet" | "passcode"
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn browser_tools_expose_exactly_the_seven_named_tools_with_valid_schemas() {
        let tools = browser_tools();
        let names: Vec<&str> = tools.iter().map(|tool| tool.name.as_str()).collect();
        assert_eq!(names, BROWSER_TOOL_NAMES);
        assert_eq!(tools.len(), 7);

        let unique: BTreeSet<&str> = names.iter().copied().collect();
        assert_eq!(unique.len(), tools.len());

        for tool in &tools {
            assert!(!tool.description.trim().is_empty(), "{} lacks description", tool.name);
            assert_eq!(tool.parameters["type"], "object");
            assert!(tool.parameters["properties"].is_object());
            assert_eq!(tool.parameters["additionalProperties"], false);
            assert!(tool.parameters["required"].is_array());
        }

        let required = |name: &str| -> Vec<String> {
            tools
                .iter()
                .find(|tool| tool.name == name)
                .unwrap()
                .parameters["required"]
                .as_array()
                .unwrap()
                .iter()
                .map(|value| value.as_str().unwrap().to_string())
                .collect()
        };
        assert_eq!(required("navigate"), ["url"]);
        assert_eq!(required("open_tab"), ["url"]);
        assert!(required("read_page").is_empty());
        assert_eq!(required("scroll"), ["direction"]);
        assert_eq!(required("fill"), ["selector", "value"]);
        assert_eq!(required("click"), ["selector"]);
        assert!(required("screenshot").is_empty());
    }

    #[test]
    fn fill_and_click_always_require_confirmation() {
        for arguments in [
            json!({"selector": "#search", "value": "oi"}),
            json!({}),
            json!(null),
            json!({"selector": "#go"}),
        ] {
            assert!(requires_confirmation("fill", &arguments));
            assert!(requires_confirmation("click", &arguments));
        }
    }

    #[test]
    fn read_scroll_and_screenshot_never_require_confirmation() {
        for tool in ["read_page", "scroll", "screenshot"] {
            assert!(!requires_confirmation(tool, &json!({})));
            assert!(!requires_confirmation(tool, &json!({"direction": "down"})));
            assert!(!requires_confirmation(tool, &Value::Null));
        }
    }

    #[test]
    fn navigation_to_regular_http_urls_does_not_require_confirmation() {
        for tool in ["navigate", "open_tab"] {
            for url in [
                "https://example.com",
                "http://example.com/path?x=1",
                "https://sub.example.com:8443/a",
                "http://127.0.0.1:8080/",
                "http://[::1]:3000/",
                "  https://example.com/trimmed  ",
            ] {
                assert!(
                    !requires_confirmation(tool, &json!({"url": url})),
                    "{tool} {url}"
                );
            }
        }
    }

    #[test]
    fn onion_non_http_and_unparseable_targets_require_confirmation() {
        for tool in ["navigate", "open_tab"] {
            for url in [
                "http://abcdef.onion/",
                "https://sub.ABCDEF.ONION/",
                "https://abcdef.onion./",
                "ftp://example.com/",
                "file:///C:/Windows/win.ini",
                "javascript:alert(1)",
                "data:text/html,<h1>x</h1>",
                "about:blank",
                "chrome://settings",
                "not a url",
                "https://",
                "://missing-scheme",
                "https://example.com/with space",
                "",
                "   ",
            ] {
                assert!(
                    requires_confirmation(tool, &json!({"url": url})),
                    "{tool} {url}"
                );
            }

            assert!(requires_confirmation(tool, &json!({})));
            assert!(requires_confirmation(tool, &json!({"url": null})));
            assert!(requires_confirmation(tool, &json!({"url": 42})));
            assert!(requires_confirmation(tool, &Value::Null));
        }
    }

    #[test]
    fn unknown_tools_fail_closed() {
        for tool in ["", "submit", "Click", "navigate ", "eval"] {
            assert!(requires_confirmation(tool, &json!({"url": "https://example.com"})));
        }
    }

    #[test]
    fn sensitive_selector_hints_cover_credentials_payment_and_identity_fields() {
        for selector in [
            "#password",
            "input[type=\"password\"]",
            "input[name=passwd]",
            "input[name=\"user_token\"]",
            "input[autocomplete=\"cc-number\"]",
            "input[autocomplete=\"cc-exp\"]",
            "#card-number",
            "input[name=\"cvv\"]",
            "input[name=\"cpf\"]",
            "input[name=\"senha\"]",
            "input[name=\"otp\"]",
            "input[name=\"2fa\"]",
            "input[name=\"private_key\"]",
            "input[name=\"seed-phrase\"]",
            "input[name=\"iban\"]",
            "input[name=\"social-security\"]",
            "#user_pin",
            "input[name=\"wallet\"]",
            "input[name=\"cartao\"]",
        ] {
            assert!(is_sensitive_selector(selector), "{selector}");
        }

        for selector in [
            "",
            "   ",
            "#search",
            "#username",
            "input[type=\"email\"]",
            ".btn-primary",
            "#compass",
            "#spinner",
            "input[name=\"mapping\"]",
            "#seedling",
        ] {
            assert!(!is_sensitive_selector(selector), "{selector}");
        }
    }
}
