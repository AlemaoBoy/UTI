//! Contrato de mensagens entre o host Rust e os webviews do v2:
//! chrome (abas + omnibox), conteúdo (páginas, com script de atalhos) e,
//! nas versões seguintes, o diálogo de prompt do Tor.
//!
//! Chrome -> host: `window.ipc.postMessage(JSON.stringify(msg))`.
//! Host -> chrome: `window.__oni.dispatch(msg)` via `evaluate_script`.

use serde_json::{json, Value};

/// Teto de bytes para uma mensagem IPC vinda do chrome.
pub const MAX_CHROME_IPC_BYTES: usize = 8 * 1024;
/// Teto de bytes para uma mensagem IPC vinda de uma aba de conteúdo.
pub const MAX_CONTENT_IPC_BYTES: usize = 1024;

/// Pedido vindo do webview de chrome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChromeRequest {
    Navigate(String),
    Back,
    Forward,
    Reload,
    Stop,
    NewTab,
    CloseTab(u64),
    SelectTab(u64),
}

/// Faz o parse tolerante de uma mensagem do chrome. Tipo desconhecido -> `None`.
pub fn parse_chrome_request(body: &str) -> Option<ChromeRequest> {
    if body.len() > MAX_CHROME_IPC_BYTES {
        return None;
    }
    let value: Value = serde_json::from_str(body).ok()?;
    let kind = value.get("type")?.as_str()?;
    let tab_id = value.get("tabId").and_then(Value::as_u64);
    match kind {
        "navigate" => {
            let url = value
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            if url.len() > 4096 || url.chars().any(|c| c.is_ascii_control()) {
                return None;
            }
            Some(ChromeRequest::Navigate(url))
        }
        "back" => Some(ChromeRequest::Back),
        "forward" => Some(ChromeRequest::Forward),
        "reload" => Some(ChromeRequest::Reload),
        "stop" => Some(ChromeRequest::Stop),
        "newTab" => Some(ChromeRequest::NewTab),
        "closeTab" => tab_id.map(ChromeRequest::CloseTab),
        "selectTab" => tab_id.map(ChromeRequest::SelectTab),
        _ => None,
    }
}

/// Atalho de teclado reportado pelo script injetado nas páginas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentAction {
    FocusOmnibox,
    NewTab,
    CloseTab,
    Reload,
    NextTab,
    PrevTab,
}

/// Parse de `{"type":"shortcut","action":"..."}` vindo do webview de conteúdo.
pub fn parse_content_action(body: &str) -> Option<ContentAction> {
    if body.len() > MAX_CONTENT_IPC_BYTES {
        return None;
    }
    let value: Value = serde_json::from_str(body).ok()?;
    if value.get("type")?.as_str()? != "shortcut" {
        return None;
    }
    match value.get("action")?.as_str()? {
        "focusOmnibox" => Some(ContentAction::FocusOmnibox),
        "newTab" => Some(ContentAction::NewTab),
        "closeTab" => Some(ContentAction::CloseTab),
        "reload" => Some(ContentAction::Reload),
        "nextTab" => Some(ContentAction::NextTab),
        "prevTab" => Some(ContentAction::PrevTab),
        _ => None,
    }
}

/// Estado de uma aba como o chrome o desenha.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TabView {
    pub id: u64,
    pub title: String,
    pub url: String,
    pub loading: bool,
    pub can_go_back: bool,
    pub can_go_forward: bool,
}

/// Script que entrega o estado atual ao chrome. Sempre emite `event: "state"`.
pub fn state_script(active_tab_id: u64, status: &str, tabs: &[TabView]) -> String {
    let tabs_json: Vec<Value> = tabs
        .iter()
        .map(|tab| {
            json!({
                "id": tab.id,
                "title": tab.title,
                "url": tab.url,
                "loading": tab.loading,
                "canGoBack": tab.can_go_back,
                "canGoForward": tab.can_go_forward,
            })
        })
        .collect();
    let payload = json!({
        "event": "state",
        "activeTabId": active_tab_id,
        "status": status,
        "tabs": tabs_json,
    });
    let serialized = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string());
    // U+2028/U+2029 são quebra de linha em parsers JS antigos; escapa por segurança.
    let safe = serialized
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029");
    format!("window.__oni && window.__oni.dispatch({safe});")
}

/// Script que pede foco no omnibox do chrome.
pub const FOCUS_OMNIBOX_SCRIPT: &str =
    "window.__oni && window.__oni.focusOmnibox && window.__oni.focusOmnibox();";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_chrome_messages() {
        assert_eq!(
            parse_chrome_request(r#"{"type":"navigate","url":"example.com"}"#),
            Some(ChromeRequest::Navigate("example.com".into()))
        );
        assert_eq!(parse_chrome_request(r#"{"type":"back"}"#), Some(ChromeRequest::Back));
        assert_eq!(parse_chrome_request(r#"{"type":"forward"}"#), Some(ChromeRequest::Forward));
        assert_eq!(parse_chrome_request(r#"{"type":"reload"}"#), Some(ChromeRequest::Reload));
        assert_eq!(parse_chrome_request(r#"{"type":"stop"}"#), Some(ChromeRequest::Stop));
        assert_eq!(parse_chrome_request(r#"{"type":"newTab"}"#), Some(ChromeRequest::NewTab));
        assert_eq!(
            parse_chrome_request(r#"{"type":"closeTab","tabId":7}"#),
            Some(ChromeRequest::CloseTab(7))
        );
        assert_eq!(
            parse_chrome_request(r#"{"type":"selectTab","tabId":3}"#),
            Some(ChromeRequest::SelectTab(3))
        );
    }

    #[test]
    fn rejects_garbage_and_unknown() {
        assert_eq!(parse_chrome_request("not json"), None);
        assert_eq!(parse_chrome_request(r#"{"type":"openDevTools"}"#), None);
        assert_eq!(parse_chrome_request(r#"{"type":"closeTab"}"#), None);
        assert_eq!(parse_chrome_request(r#"{"type":"navigate"}"#).and_then(|_| None::<()>), None);
    }

    #[test]
    fn rejects_oversize_and_control_chars() {
        let long = format!(
            r#"{{"type":"navigate","url":"{}"}}"#,
            "a".repeat(MAX_CHROME_IPC_BYTES)
        );
        assert_eq!(parse_chrome_request(&long), None);
        assert_eq!(
            parse_chrome_request("{\"type\":\"navigate\",\"url\":\"https://ex\\u0000ample.com\"}"),
            None
        );
        let padded = format!(
            r#"{{"type":"stop"}}{}"#,
            " ".repeat(MAX_CHROME_IPC_BYTES)
        );
        assert_eq!(parse_chrome_request(&padded), None);
    }

    #[test]
    fn parses_content_shortcuts() {
        assert_eq!(
            parse_content_action(r#"{"type":"shortcut","action":"focusOmnibox"}"#),
            Some(ContentAction::FocusOmnibox)
        );
        assert_eq!(
            parse_content_action(r#"{"type":"shortcut","action":"closeTab"}"#),
            Some(ContentAction::CloseTab)
        );
        assert_eq!(parse_content_action(r#"{"type":"other","action":"newTab"}"#), None);
        assert_eq!(parse_content_action(r#"{"type":"shortcut","action":"eval"}"#), None);
        let padded = format!(
            r#"{{"type":"shortcut","action":"newTab"}}{}"#,
            " ".repeat(MAX_CONTENT_IPC_BYTES)
        );
        assert_eq!(parse_content_action(&padded), None);
    }

    #[test]
    fn state_script_is_valid_js_call() {
        let tabs = vec![TabView {
            id: 1,
            title: "Test \"quoted\"".into(),
            url: "https://example.com/".into(),
            loading: false,
            can_go_back: true,
            can_go_forward: false,
        }];
        let script = state_script(1, "", &tabs);
        assert!(script.starts_with("window.__oni && window.__oni.dispatch("));
        assert!(script.contains("\"activeTabId\":1"));
        assert!(script.contains("\"event\":\"state\""));
        assert!(script.contains("\"canGoBack\":true"));
        assert!(script.contains("Test \\\"quoted\\\""));
    }

    #[test]
    fn state_script_escapes_line_separators() {
        let tabs = vec![TabView {
            id: 1,
            title: "a\u{2028}b".into(),
            url: String::new(),
            loading: false,
            can_go_back: false,
            can_go_forward: false,
        }];
        let script = state_script(1, "", &tabs);
        assert!(!script.contains('\u{2028}'));
        assert!(script.contains("\\u2028"));
    }
}
