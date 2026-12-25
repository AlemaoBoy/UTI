//! Contrato de mensagens entre o host Rust e os webviews do v2:
//! chrome (abas + omnibox + chip do Tor), conteúdo (páginas, com script de
//! atalhos) e o diálogo nativo do motor Tor (prompt/progresso/erro).
//!
//! Chrome -> host: `window.ipc.postMessage(JSON.stringify(msg))`.
//! Host -> chrome: `window.__oni.dispatch(msg)` via `evaluate_script`.
//! Host -> diálogo: `window.__oni.dialog.show(msg)` via `evaluate_script`.

use serde_json::{json, Value};

/// Teto de bytes para uma mensagem IPC vinda do chrome.
pub const MAX_CHROME_IPC_BYTES: usize = 8 * 1024;
/// Teto de bytes para uma mensagem IPC vinda de uma aba de conteúdo.
pub const MAX_CONTENT_IPC_BYTES: usize = 1024;
/// Teto de bytes para uma mensagem IPC vinda do diálogo nativo do Tor.
pub const MAX_DIALOG_IPC_BYTES: usize = 2 * 1024;
/// Teto de bytes para uma mensagem IPC vinda do painel lateral de IA.
pub const MAX_AI_IPC_BYTES: usize = 64 * 1024;
/// Teto de caracteres para o texto digitado no painel de IA.
pub const MAX_AI_PROMPT_CHARS: usize = 16_000;
/// Teto de caracteres para o campo de modelo no painel de IA.
pub const MAX_AI_MODEL_CHARS: usize = 128;
/// Teto de caracteres para a URL base customizada no painel de IA.
pub const MAX_AI_BASE_URL_CHARS: usize = 2048;
/// Teto de caracteres guardados de uma mensagem de log do console/rede.
pub const MAX_CONSOLE_MESSAGE_CHARS: usize = 300;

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
    TorStart,
    TorStop,
    ZoomIn,
    ZoomOut,
    ZoomReset,
    AiTogglePanel,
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
        "torStart" => Some(ChromeRequest::TorStart),
        "torStop" => Some(ChromeRequest::TorStop),
        "zoomIn" => Some(ChromeRequest::ZoomIn),
        "zoomOut" => Some(ChromeRequest::ZoomOut),
        "zoomReset" => Some(ChromeRequest::ZoomReset),
        "aiTogglePanel" => Some(ChromeRequest::AiTogglePanel),
        _ => None,
    }
}

/// Pedido vindo do painel lateral de IA (`{"type":"ai","action":"..."}`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AiRequest {
    /// Pede o estado atual (disparado pelo painel ao carregar).
    Ready,
    SetProvider(String),
    SetModel(String),
    /// URL base customizada do provedor ativo; vazio remove o override.
    SetBaseUrl(String),
    SaveKey(String),
    ClearKey,
    Send {
        prompt: String,
        with_context: bool,
    },
    /// Botão "Enviar contexto atual para a IA".
    SendContext {
        prompt: String,
    },
    /// Confirmação explícita do aviso de envio de contexto `.onion`.
    ConfirmOnion,
    CancelOnion,
    /// Confirmação explícita de uma ferramenta nativa sensível (v2.8).
    ConfirmTool,
    RejectTool,
    Cancel,
    ClearHistory,
    ClosePanel,
}

/// Parse de mensagens do painel de IA. Entrada inválida, ação desconhecida,
/// tipo errado ou acima do teto -> `None`.
pub fn parse_ai_request(body: &str) -> Option<AiRequest> {
    if body.len() > MAX_AI_IPC_BYTES {
        return None;
    }
    let value: Value = serde_json::from_str(body).ok()?;
    if value.get("type")?.as_str()? != "ai" {
        return None;
    }
    match value.get("action")?.as_str()? {
        "ready" => Some(AiRequest::Ready),
        "setProvider" => {
            let provider = value.get("provider")?.as_str()?;
            if !oni_config::is_ai_provider(provider) {
                return None;
            }
            Some(AiRequest::SetProvider(provider.to_string()))
        }
        "setModel" => {
            let model = valid_ai_text(value.get("model")?.as_str()?, MAX_AI_MODEL_CHARS, false)?;
            Some(AiRequest::SetModel(model))
        }
        "setBaseUrl" => {
            let url = value.get("url")?.as_str()?;
            let url = if url.is_empty() {
                String::new()
            } else {
                if url.len() > MAX_AI_BASE_URL_CHARS
                    || url.chars().any(|c| c.is_control() || c.is_whitespace())
                {
                    return None;
                }
                url.to_string()
            };
            Some(AiRequest::SetBaseUrl(url))
        }
        "saveKey" => {
            let key = value.get("key")?.as_str()?;
            if key.is_empty() || key.len() > 1024 || key.chars().any(|c| c.is_control()) {
                return None;
            }
            Some(AiRequest::SaveKey(key.to_string()))
        }
        "clearKey" => Some(AiRequest::ClearKey),
        "send" => {
            let prompt = valid_ai_text(value.get("prompt")?.as_str()?, MAX_AI_PROMPT_CHARS, true)?;
            let with_context = match value.get("withContext") {
                None | Some(Value::Null) => false,
                Some(Value::Bool(flag)) => *flag,
                Some(_) => return None,
            };
            Some(AiRequest::Send {
                prompt,
                with_context,
            })
        }
        "sendContext" => {
            // O botão "Enviar contexto atual para a IA" funciona sem instrução:
            // o prompt vazio é válido e o contexto vira a mensagem.
            let raw = value.get("prompt")?.as_str()?;
            let prompt = if raw.trim().is_empty() {
                String::new()
            } else {
                valid_ai_text(raw, MAX_AI_PROMPT_CHARS, true)?
            };
            Some(AiRequest::SendContext { prompt })
        }
        "confirmOnion" => Some(AiRequest::ConfirmOnion),
        "cancelOnion" => Some(AiRequest::CancelOnion),
        "confirmTool" => Some(AiRequest::ConfirmTool),
        "rejectTool" => Some(AiRequest::RejectTool),
        "cancel" => Some(AiRequest::Cancel),
        "clearHistory" => Some(AiRequest::ClearHistory),
        "closePanel" => Some(AiRequest::ClosePanel),
        _ => None,
    }
}

/// Texto do painel: aparado nas pontas, não vazio, dentro do teto de
/// caracteres e sem caracteres de controle (quebras de linha só quando
/// `allow_newlines`).
fn valid_ai_text(raw: &str, max_chars: usize, allow_newlines: bool) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > max_chars {
        return None;
    }
    let bad = trimmed.chars().any(|c| {
        if allow_newlines && matches!(c, '\n' | '\r' | '\t') {
            false
        } else {
            c.is_control()
        }
    });
    if bad {
        return None;
    }
    Some(trimmed.to_string())
}

/// Mensagem de log do console capturada pelo script injetado nas abas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleLog {
    pub level: String,
    pub message: String,
}

/// Parse de `{"type":"log","source":"console","level":"warn","message":"..."}`
/// vindo do webview de conteúdo. Mensagem longa é truncada; controle vira
/// espaço para não quebrar o prompt.
pub fn parse_console_log(body: &str) -> Option<ConsoleLog> {
    if body.len() > MAX_CONTENT_IPC_BYTES {
        return None;
    }
    let value: Value = serde_json::from_str(body).ok()?;
    if value.get("type")?.as_str()? != "log" {
        return None;
    }
    if value.get("source").and_then(Value::as_str) != Some("console") {
        return None;
    }
    let level = match value.get("level").and_then(Value::as_str).unwrap_or("info") {
        "debug" => "debug",
        "warn" | "warning" => "warn",
        "error" => "error",
        _ => "info",
    };
    let raw = value.get("message").and_then(Value::as_str).unwrap_or("");
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let normalized = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    let message = truncate_chars(&normalized, MAX_CONSOLE_MESSAGE_CHARS);
    if message.is_empty() {
        return None;
    }
    Some(ConsoleLog {
        level: level.to_string(),
        message,
    })
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Decisão do usuário no diálogo do motor Tor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialogRequest {
    /// `[Carregar]` no prompt; `dont_ask` reflete "não perguntar nesta sessão".
    Load { dont_ask: bool },
    /// `[Cancelar]` no prompt ou no progresso.
    Cancel,
    /// `[Tentar novamente]` na tela de erro.
    Retry,
    /// `[Fechar]` na tela de erro.
    Close,
}

/// Parse de `{"type":"torDialog","action":"...","dontAsk":bool}`.
pub fn parse_dialog_request(body: &str) -> Option<DialogRequest> {
    if body.len() > MAX_DIALOG_IPC_BYTES {
        return None;
    }
    let value: Value = serde_json::from_str(body).ok()?;
    if value.get("type")?.as_str()? != "torDialog" {
        return None;
    }
    match value.get("action")?.as_str()? {
        "load" => Some(DialogRequest::Load {
            dont_ask: value.get("dontAsk").and_then(Value::as_bool).unwrap_or(false),
        }),
        "cancel" => Some(DialogRequest::Cancel),
        "retry" => Some(DialogRequest::Retry),
        "close" => Some(DialogRequest::Close),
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
    ZoomIn,
    ZoomOut,
    ZoomReset,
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
        "zoomIn" => Some(ContentAction::ZoomIn),
        "zoomOut" => Some(ContentAction::ZoomOut),
        "zoomReset" => Some(ContentAction::ZoomReset),
        _ => None,
    }
}

/// Pedido vindo de uma página interna (`oni://...`) via
/// `{"type":"internal","action":"..."}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InternalRequest {
    /// Navegação para outra página interna (`oni://...` ou alias `about:`).
    Navigate(String),
    /// Busca no motor padrão (texto digitado no formulário da aba inicial).
    Search(String),
    TorStart,
    TorStop,
    SetRouteAll(bool),
    HistoryClear,
    PermissionSet {
        host: String,
        kind: String,
        allowed: bool,
    },
    PermissionClear {
        host: String,
        kind: String,
    },
    AdblockToggle(bool),
    AdblockAllow(String),
    AdblockRemove(String),
    AdblockSourceToggle {
        id: String,
        enabled: bool,
    },
    AdblockUpdate,
    AdblockReset,
    SetDisableQuic(bool),
    SetDisableWebrtc(bool),
    SetDenyDevicePermissions(bool),
    SetHttpsOnly(bool),
    SetBlockThirdPartyCookies(bool),
    SetTrimReferrer(bool),
    /// v2.9 — retenção configurável por tipo (dias; 0 = nunca apaga).
    SetRetention {
        history_days: u32,
        captures_days: u32,
        reports_days: u32,
    },
    /// v2.9 — exporta todos os relatórios (JSON + HTML) para `exports/`.
    ExportReports,
    /// v2.9 — cria backup criptografado do perfil com a senha dada.
    CreateBackup { password: String },
    /// v2.9 — restaura o backup criptografado padrão com a senha dada.
    RestoreBackup { password: String },
    /// v2.9 — wipe manual confirmado do perfil e do vault.
    WipeData,
}

/// Parse de mensagens `type: "internal"` emitidas pelas páginas do `oni-about`.
/// Entrada inválida, ação desconhecida ou acima do teto -> `None`.
pub fn parse_internal_request(body: &str) -> Option<InternalRequest> {
    if body.len() > MAX_CONTENT_IPC_BYTES {
        return None;
    }
    let value: Value = serde_json::from_str(body).ok()?;
    if value.get("type")?.as_str()? != "internal" {
        return None;
    }
    match value.get("action")?.as_str()? {
        "navigate" => {
            let url = value.get("url")?.as_str()?;
            if url.is_empty() || url.len() > 512 || url.chars().any(|c| c.is_ascii_control()) {
                return None;
            }
            Some(InternalRequest::Navigate(url.to_string()))
        }
        "search" => {
            let query = value.get("query")?.as_str()?.trim();
            if query.is_empty()
                || query.chars().count() > 512
                || query.chars().any(|c| c.is_ascii_control())
            {
                return None;
            }
            Some(InternalRequest::Search(query.to_string()))
        }
        "torStart" => Some(InternalRequest::TorStart),
        "torStop" => Some(InternalRequest::TorStop),
        "setRouteAll" => Some(InternalRequest::SetRouteAll(
            value.get("enabled")?.as_bool()?,
        )),
        "historyClear" => Some(InternalRequest::HistoryClear),
        "permissionSet" => {
            let host = valid_permission_field(value.get("host")?.as_str()?, 253)?;
            let kind = valid_permission_field(value.get("kind")?.as_str()?, 64)?;
            let allowed = value.get("allowed")?.as_bool()?;
            Some(InternalRequest::PermissionSet { host, kind, allowed })
        }
        "permissionClear" => {
            let host = valid_permission_field(value.get("host")?.as_str()?, 253)?;
            let kind = valid_permission_field(value.get("kind")?.as_str()?, 64)?;
            Some(InternalRequest::PermissionClear { host, kind })
        }
        "adblockToggle" => Some(InternalRequest::AdblockToggle(
            value.get("enabled")?.as_bool()?,
        )),
        "adblockAllow" => Some(InternalRequest::AdblockAllow(valid_adblock_host(
            value.get("host")?.as_str()?,
        )?)),
        "adblockRemove" => Some(InternalRequest::AdblockRemove(valid_adblock_host(
            value.get("host")?.as_str()?,
        )?)),
        "adblockSourceToggle" => {
            let id = valid_adblock_source_id(value.get("id")?.as_str()?)?;
            let enabled = value.get("enabled")?.as_bool()?;
            Some(InternalRequest::AdblockSourceToggle { id, enabled })
        }
        "adblockUpdate" => Some(InternalRequest::AdblockUpdate),
        "adblockReset" => Some(InternalRequest::AdblockReset),
        "setDisableQuic" => Some(InternalRequest::SetDisableQuic(
            value.get("enabled")?.as_bool()?,
        )),
        "setDisableWebrtc" => Some(InternalRequest::SetDisableWebrtc(
            value.get("enabled")?.as_bool()?,
        )),
        "setDenyDevicePermissions" => Some(InternalRequest::SetDenyDevicePermissions(
            value.get("enabled")?.as_bool()?,
        )),
        "setHttpsOnly" => Some(InternalRequest::SetHttpsOnly(
            value.get("enabled")?.as_bool()?,
        )),
        "setBlockThirdPartyCookies" => Some(InternalRequest::SetBlockThirdPartyCookies(
            value.get("enabled")?.as_bool()?,
        )),
        "setTrimReferrer" => Some(InternalRequest::SetTrimReferrer(
            value.get("enabled")?.as_bool()?,
        )),
        "setRetention" => Some(InternalRequest::SetRetention {
            history_days: valid_retention_days(value.get("historyDays"))?,
            captures_days: valid_retention_days(value.get("capturesDays"))?,
            reports_days: valid_retention_days(value.get("reportsDays"))?,
        }),
        "exportReports" => Some(InternalRequest::ExportReports),
        "createBackup" => Some(InternalRequest::CreateBackup {
            password: valid_backup_password(value.get("password")?.as_str()?)?,
        }),
        "restoreBackup" => Some(InternalRequest::RestoreBackup {
            password: valid_backup_password(value.get("password")?.as_str()?)?,
        }),
        "wipeData" => {
            if !value.get("confirm")?.as_bool()? {
                return None;
            }
            Some(InternalRequest::WipeData)
        }
        _ => None,
    }
}

/// Dias de retenção no IPC: inteiro 0..=`MAX_RETENTION_DAYS` (0 = nunca apaga).
fn valid_retention_days(value: Option<&Value>) -> Option<u32> {
    let days = value?.as_u64()?;
    if days > u64::from(oni_config::MAX_RETENTION_DAYS) {
        return None;
    }
    u32::try_from(days).ok()
}

/// Senha de backup no IPC: 8..=128 caracteres, sem controle.
fn valid_backup_password(raw: &str) -> Option<String> {
    if raw.len() > MAX_CONTENT_IPC_BYTES {
        return None;
    }
    crate::data::validate_backup_password(raw).ok()?;
    Some(raw.to_string())
}

/// Host da allowlist: normalizado (trim, pontos das pontas, minúsculas),
/// limitado a 253 caracteres, só rótulos DNS válidos (sem path, espaço,
/// controle ou `..`).
fn valid_adblock_host(raw: &str) -> Option<String> {
    let host = raw.trim().trim_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 || host.contains("..") {
        return None;
    }
    let valid_labels = host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    });
    if valid_labels {
        Some(host)
    } else {
        None
    }
}

/// Id de fonte de lista: mesmo formato aceito pelo `oni-adblock`
/// (alfanumérico ASCII, `-`, `_`, `.`, até 64 caracteres, sem `..`).
fn valid_adblock_source_id(raw: &str) -> Option<String> {
    let id = raw.trim();
    if id.is_empty()
        || id.len() > 64
        || id == "."
        || id == ".."
        || id.contains("..")
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return None;
    }
    Some(id.to_string())
}

/// Campo textual de permissão (`host`/`kind`): não vazio, limitado e sem
/// caracteres de controle.
fn valid_permission_field(raw: &str, max_len: usize) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > max_len
        || trimmed.chars().any(|c| c.is_ascii_control())
    {
        return None;
    }
    Some(trimmed.to_string())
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

/// Estado do motor Tor como o chrome (chip) e o diálogo desenham.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TorView {
    Off,
    Starting(u8),
    Ready,
    Error(String),
}

impl TorView {
    fn to_json(&self) -> Value {
        match self {
            TorView::Off => json!({ "state": "off", "percent": 0 }),
            TorView::Starting(percent) => json!({ "state": "starting", "percent": percent }),
            TorView::Ready => json!({ "state": "ready", "percent": 100 }),
            TorView::Error(message) => json!({ "state": "error", "percent": 0, "message": message }),
        }
    }
}

/// Serializa um valor JSON para embutir em script, escapando U+2028/U+2029
/// (quebra de linha em parsers JS antigos).
fn js_json(value: &Value) -> String {
    let serialized = serde_json::to_string(value).unwrap_or_else(|_| "null".to_string());
    serialized
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
}

/// Script que entrega o estado atual ao chrome. Sempre emite `event: "state"`.
pub fn state_script(active_tab_id: u64, status: &str, tabs: &[TabView], tor: &TorView) -> String {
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
        "tor": tor.to_json(),
    });
    format!("window.__oni && window.__oni.dispatch({});", js_json(&payload))
}

/// Script que pede foco no omnibox do chrome.
pub const FOCUS_OMNIBOX_SCRIPT: &str =
    "window.__oni && window.__oni.focusOmnibox && window.__oni.focusOmnibox();";

fn dialog_script(payload: Value) -> String {
    format!(
        "window.__oni && window.__oni.dialog && window.__oni.dialog.show({});",
        js_json(&payload)
    )
}

/// Mostra o prompt "Endereço .onion — carregar motor Tor?" para `host`.
pub fn dialog_prompt_script(host: &str) -> String {
    dialog_script(json!({ "mode": "prompt", "host": host }))
}

/// Mostra o progresso do bootstrap do Tor.
pub fn dialog_progress_script(host: &str, percent: u8, message: &str) -> String {
    dialog_script(json!({
        "mode": "progress",
        "host": host,
        "percent": percent,
        "message": message,
    }))
}

/// Atualiza apenas o percentual/mensagem do progresso já visível.
pub fn dialog_progress_update_script(percent: u8, message: &str) -> String {
    let payload = json!({ "percent": percent, "message": message });
    format!(
        "window.__oni && window.__oni.dialog && window.__oni.dialog.progress({});",
        js_json(&payload)
    )
}

/// Mostra a tela de erro do motor Tor.
pub fn dialog_error_script(host: &str, message: &str) -> String {
    dialog_script(json!({ "mode": "error", "host": host, "message": message }))
}

/// Esconde o diálogo.
pub const DIALOG_HIDE_SCRIPT: &str =
    "window.__oni && window.__oni.dialog && window.__oni.dialog.show({mode:'hidden'});";

/// Mensagem padrão de progresso para um percentual.
pub fn tor_progress_message(percent: u8) -> String {
    format!("Conectando ao Tor… {percent}%")
}

// ------------------------------------------------------------------ IA (v2.7)

/// Modelo exibido no seletor do painel de IA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiModelView {
    pub id: String,
    pub label: String,
    pub vision: bool,
}

/// Provedor exibido no seletor do painel de IA (nunca inclui a chave).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiProviderView {
    pub id: String,
    pub label: String,
    pub default_base_url: String,
    pub models: Vec<AiModelView>,
    pub key_saved: bool,
    pub key_masked: String,
}

/// Mensagem da conversa exibida no painel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiMessageView {
    pub role: String,
    pub content: String,
}

/// Aviso pendente de envio de contexto `.onion` para fora.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiOnionWarningView {
    pub url: String,
    pub with_context: bool,
}

/// Ferramenta nativa aguardando confirmação explícita do usuário (v2.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiToolPromptView {
    pub name: String,
    pub summary: String,
    pub detail: String,
}

/// Estado completo entregue ao painel de IA (sem segredos).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiStateView {
    pub providers: Vec<AiProviderView>,
    pub provider: String,
    pub model: String,
    pub base_url: String,
    pub busy: bool,
    pub status: String,
    pub error: String,
    pub store_warning: String,
    pub onion_warning: Option<AiOnionWarningView>,
    pub tool_prompt: Option<AiToolPromptView>,
    pub messages: Vec<AiMessageView>,
    pub streaming: String,
}

impl AiStateView {
    fn to_json(&self) -> Value {
        let providers: Vec<Value> = self
            .providers
            .iter()
            .map(|provider| {
                let models: Vec<Value> = provider
                    .models
                    .iter()
                    .map(|model| {
                        json!({
                            "id": model.id,
                            "label": model.label,
                            "vision": model.vision,
                        })
                    })
                    .collect();
                json!({
                    "id": provider.id,
                    "label": provider.label,
                    "defaultBaseUrl": provider.default_base_url,
                    "models": models,
                    "keySaved": provider.key_saved,
                    "keyMasked": provider.key_masked,
                })
            })
            .collect();
        let messages: Vec<Value> = self
            .messages
            .iter()
            .map(|message| json!({ "role": message.role, "content": message.content }))
            .collect();
        let onion = match &self.onion_warning {
            Some(warning) => json!({ "url": warning.url, "withContext": warning.with_context }),
            None => Value::Null,
        };
        let tool_prompt = match &self.tool_prompt {
            Some(prompt) => json!({
                "name": prompt.name,
                "summary": prompt.summary,
                "detail": prompt.detail,
            }),
            None => Value::Null,
        };
        json!({
            "providers": providers,
            "provider": self.provider,
            "model": self.model,
            "baseUrl": self.base_url,
            "busy": self.busy,
            "status": self.status,
            "error": self.error,
            "storeWarning": self.store_warning,
            "onionWarning": onion,
            "toolPrompt": tool_prompt,
            "messages": messages,
            "streaming": self.streaming,
        })
    }
}

fn ai_script(method: &str, payload: Value) -> String {
    format!(
        "window.__oniAi && window.__oniAi.{method} && window.__oniAi.{method}({});",
        js_json(&payload)
    )
}

/// Entrega o estado completo ao painel de IA.
pub fn ai_state_script(state: &AiStateView) -> String {
    ai_script("state", state.to_json())
}

/// Anexa um pedaço de texto ao streaming em andamento.
pub fn ai_delta_script(text: &str) -> String {
    ai_script("delta", json!({ "text": text }))
}

/// Fecha o streaming com o motivo de término (ou `None`).
pub fn ai_done_script(finish_reason: Option<&str>) -> String {
    ai_script("done", json!({ "finishReason": finish_reason }))
}

/// Informa erro de streaming ao painel.
pub fn ai_error_script(message: &str) -> String {
    ai_script("error", json!({ "message": message }))
}

/// Reflete o estado aberto/fechado do painel no botão do chrome.
pub fn set_ai_open_script(open: bool) -> String {
    format!(
        "window.__oni && window.__oni.setAiOpen && window.__oni.setAiOpen({});",
        if open { "true" } else { "false" }
    )
}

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
        assert_eq!(parse_chrome_request(r#"{"type":"torStart"}"#), Some(ChromeRequest::TorStart));
        assert_eq!(parse_chrome_request(r#"{"type":"torStop"}"#), Some(ChromeRequest::TorStop));
        assert_eq!(parse_chrome_request(r#"{"type":"zoomIn"}"#), Some(ChromeRequest::ZoomIn));
        assert_eq!(parse_chrome_request(r#"{"type":"zoomOut"}"#), Some(ChromeRequest::ZoomOut));
        assert_eq!(
            parse_chrome_request(r#"{"type":"zoomReset"}"#),
            Some(ChromeRequest::ZoomReset)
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
    fn parses_dialog_requests() {
        assert_eq!(
            parse_dialog_request(r#"{"type":"torDialog","action":"load","dontAsk":true}"#),
            Some(DialogRequest::Load { dont_ask: true })
        );
        assert_eq!(
            parse_dialog_request(r#"{"type":"torDialog","action":"load"}"#),
            Some(DialogRequest::Load { dont_ask: false })
        );
        assert_eq!(
            parse_dialog_request(r#"{"type":"torDialog","action":"load","dontAsk":"yes"}"#),
            Some(DialogRequest::Load { dont_ask: false })
        );
        assert_eq!(
            parse_dialog_request(r#"{"type":"torDialog","action":"cancel"}"#),
            Some(DialogRequest::Cancel)
        );
        assert_eq!(
            parse_dialog_request(r#"{"type":"torDialog","action":"retry"}"#),
            Some(DialogRequest::Retry)
        );
        assert_eq!(
            parse_dialog_request(r#"{"type":"torDialog","action":"close"}"#),
            Some(DialogRequest::Close)
        );
        assert_eq!(parse_dialog_request(r#"{"type":"torDialog","action":"eval"}"#), None);
        assert_eq!(parse_dialog_request(r#"{"type":"navigate","action":"load"}"#), None);
        let padded = format!(
            r#"{{"type":"torDialog","action":"cancel"}}{}"#,
            " ".repeat(MAX_DIALOG_IPC_BYTES)
        );
        assert_eq!(parse_dialog_request(&padded), None);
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
        assert_eq!(
            parse_content_action(r#"{"type":"shortcut","action":"zoomIn"}"#),
            Some(ContentAction::ZoomIn)
        );
        assert_eq!(
            parse_content_action(r#"{"type":"shortcut","action":"zoomOut"}"#),
            Some(ContentAction::ZoomOut)
        );
        assert_eq!(
            parse_content_action(r#"{"type":"shortcut","action":"zoomReset"}"#),
            Some(ContentAction::ZoomReset)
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
    fn parses_internal_requests() {
        assert_eq!(
            parse_internal_request(r#"{"type":"internal","action":"navigate","url":"oni://version"}"#),
            Some(InternalRequest::Navigate("oni://version".into()))
        );
        assert_eq!(
            parse_internal_request(r#"{"type":"internal","action":"search","query":"  oni tor  "}"#),
            Some(InternalRequest::Search("oni tor".into()))
        );
        assert_eq!(
            parse_internal_request(r#"{"type":"internal","action":"torStart"}"#),
            Some(InternalRequest::TorStart)
        );
        assert_eq!(
            parse_internal_request(r#"{"type":"internal","action":"torStop"}"#),
            Some(InternalRequest::TorStop)
        );
        assert_eq!(
            parse_internal_request(r#"{"type":"internal","action":"setRouteAll","enabled":true}"#),
            Some(InternalRequest::SetRouteAll(true))
        );
        assert_eq!(
            parse_internal_request(r#"{"type":"internal","action":"setRouteAll","enabled":false}"#),
            Some(InternalRequest::SetRouteAll(false))
        );
        assert_eq!(
            parse_internal_request(r#"{"type":"internal","action":"historyClear"}"#),
            Some(InternalRequest::HistoryClear)
        );
        assert_eq!(
            parse_internal_request(
                r#"{"type":"internal","action":"permissionSet","host":"example.com","kind":"microfone","allowed":true}"#
            ),
            Some(InternalRequest::PermissionSet {
                host: "example.com".into(),
                kind: "microfone".into(),
                allowed: true,
            })
        );
        assert_eq!(
            parse_internal_request(
                r#"{"type":"internal","action":"permissionSet","host":" example.com ","kind":"camera","allowed":false}"#
            ),
            Some(InternalRequest::PermissionSet {
                host: "example.com".into(),
                kind: "camera".into(),
                allowed: false,
            })
        );
        assert_eq!(
            parse_internal_request(
                r#"{"type":"internal","action":"permissionClear","host":"example.com","kind":"microfone"}"#
            ),
            Some(InternalRequest::PermissionClear {
                host: "example.com".into(),
                kind: "microfone".into(),
            })
        );
        assert_eq!(
            parse_internal_request(r#"{"type":"internal","action":"adblockToggle","enabled":false}"#),
            Some(InternalRequest::AdblockToggle(false))
        );
        assert_eq!(
            parse_internal_request(r#"{"type":"internal","action":"adblockAllow","host":" Example.COM. "}"#),
            Some(InternalRequest::AdblockAllow("example.com".into()))
        );
        assert_eq!(
            parse_internal_request(r#"{"type":"internal","action":"adblockRemove","host":"ads.example.com"}"#),
            Some(InternalRequest::AdblockRemove("ads.example.com".into()))
        );
        assert_eq!(
            parse_internal_request(
                r#"{"type":"internal","action":"adblockSourceToggle","id":"easylist","enabled":true}"#
            ),
            Some(InternalRequest::AdblockSourceToggle {
                id: "easylist".into(),
                enabled: true,
            })
        );
        assert_eq!(
            parse_internal_request(r#"{"type":"internal","action":"adblockUpdate"}"#),
            Some(InternalRequest::AdblockUpdate)
        );
        assert_eq!(
            parse_internal_request(r#"{"type":"internal","action":"adblockReset"}"#),
            Some(InternalRequest::AdblockReset)
        );
        for (action, expected) in [
            ("setDisableQuic", InternalRequest::SetDisableQuic(false)),
            ("setDisableWebrtc", InternalRequest::SetDisableWebrtc(false)),
            (
                "setDenyDevicePermissions",
                InternalRequest::SetDenyDevicePermissions(false),
            ),
            ("setHttpsOnly", InternalRequest::SetHttpsOnly(false)),
            (
                "setBlockThirdPartyCookies",
                InternalRequest::SetBlockThirdPartyCookies(false),
            ),
            ("setTrimReferrer", InternalRequest::SetTrimReferrer(false)),
        ] {
            let msg = format!(r#"{{"type":"internal","action":"{action}","enabled":false}}"#);
            assert_eq!(parse_internal_request(&msg), Some(expected));
        }
        assert_eq!(
            parse_internal_request(
                r#"{"type":"internal","action":"setRetention","historyDays":30,"capturesDays":0,"reportsDays":36500}"#
            ),
            Some(InternalRequest::SetRetention {
                history_days: 30,
                captures_days: 0,
                reports_days: 36_500,
            })
        );
        assert_eq!(
            parse_internal_request(r#"{"type":"internal","action":"exportReports"}"#),
            Some(InternalRequest::ExportReports)
        );
        assert_eq!(
            parse_internal_request(
                r#"{"type":"internal","action":"createBackup","password":"senha-forte-123"}"#
            ),
            Some(InternalRequest::CreateBackup {
                password: "senha-forte-123".into(),
            })
        );
        assert_eq!(
            parse_internal_request(
                r#"{"type":"internal","action":"restoreBackup","password":"senha-forte-123"}"#
            ),
            Some(InternalRequest::RestoreBackup {
                password: "senha-forte-123".into(),
            })
        );
        assert_eq!(
            parse_internal_request(r#"{"type":"internal","action":"wipeData","confirm":true}"#),
            Some(InternalRequest::WipeData)
        );
        for (action, expected) in [
            ("setDisableQuic", InternalRequest::SetDisableQuic(true)),
            ("setDisableWebrtc", InternalRequest::SetDisableWebrtc(true)),
            (
                "setDenyDevicePermissions",
                InternalRequest::SetDenyDevicePermissions(true),
            ),
            ("setHttpsOnly", InternalRequest::SetHttpsOnly(true)),
            (
                "setBlockThirdPartyCookies",
                InternalRequest::SetBlockThirdPartyCookies(true),
            ),
            ("setTrimReferrer", InternalRequest::SetTrimReferrer(true)),
        ] {
            let msg = format!(r#"{{"type":"internal","action":"{action}","enabled":true}}"#);
            assert_eq!(parse_internal_request(&msg), Some(expected));
        }
    }

    #[test]
    fn rejects_bad_internal_requests() {
        assert_eq!(parse_internal_request(r#"{"type":"shortcut","action":"navigate","url":"oni://start"}"#), None);
        assert_eq!(parse_internal_request(r#"{"type":"internal","action":"eval"}"#), None);
        assert_eq!(parse_internal_request(r#"{"type":"internal","action":"navigate"}"#), None);
        assert_eq!(parse_internal_request(r#"{"type":"internal","action":"navigate","url":""}"#), None);
        assert_eq!(
            parse_internal_request(r#"{"type":"internal","action":"navigate","url":"oni://x\u0000y"}"#),
            None
        );
        assert_eq!(parse_internal_request(r#"{"type":"internal","action":"search","query":"   "}"#), None);
        assert_eq!(
            parse_internal_request(r#"{"type":"internal","action":"search","query":"a\u000ab"}"#),
            None
        );
        assert_eq!(
            parse_internal_request(r#"{"type":"internal","action":"setRouteAll","enabled":"yes"}"#),
            None
        );
        assert_eq!(
            parse_internal_request(r#"{"type":"internal","action":"setRouteAll"}"#),
            None
        );
        let long = format!(
            r#"{{"type":"internal","action":"search","query":"{}"}}"#,
            "a".repeat(520)
        );
        assert_eq!(parse_internal_request(&long), None);
        let padded = format!(
            r#"{{"type":"internal","action":"historyClear"}}{}"#,
            " ".repeat(MAX_CONTENT_IPC_BYTES)
        );
        assert_eq!(parse_internal_request(&padded), None);
        assert_eq!(
            parse_internal_request(
                r#"{"type":"internal","action":"permissionSet","host":"","kind":"camera","allowed":true}"#
            ),
            None
        );
        assert_eq!(
            parse_internal_request(
                r#"{"type":"internal","action":"permissionSet","host":"example.com","kind":"camera","allowed":"yes"}"#
            ),
            None
        );
        assert_eq!(
            parse_internal_request(
                r#"{"type":"internal","action":"permissionSet","host":"example.com","kind":"camera"}"#
            ),
            None
        );
        assert_eq!(
            parse_internal_request(
                r#"{"type":"internal","action":"permissionClear","host":"exa\u0000mple.com","kind":"camera"}"#
            ),
            None
        );
        assert_eq!(
            parse_internal_request(
                r#"{"type":"internal","action":"permissionClear","host":"example.com"}"#
            ),
            None
        );
        for action in [
            "setDisableQuic",
            "setDisableWebrtc",
            "setDenyDevicePermissions",
            "setHttpsOnly",
            "setBlockThirdPartyCookies",
            "setTrimReferrer",
        ] {
            assert_eq!(
                parse_internal_request(&format!(
                    r#"{{"type":"internal","action":"{action}"}}"#
                )),
                None
            );
            assert_eq!(
                parse_internal_request(&format!(
                    r#"{{"type":"internal","action":"{action}","enabled":"yes"}}"#
                )),
                None
            );
            assert_eq!(
                parse_internal_request(&format!(
                    r#"{{"type":"internal","action":"{action}","enabled":1}}"#
                )),
                None
            );
        }
        assert_eq!(
            parse_internal_request(r#"{"type":"internal","action":"adblockToggle"}"#),
            None
        );
        assert_eq!(
            parse_internal_request(r#"{"type":"internal","action":"adblockToggle","enabled":"no"}"#),
            None
        );
        for host in [
            "",
            "   ",
            "exa mple.com",
            "example.com/path",
            "https://example.com",
            "a..b",
            "-bad.example.com",
            "bad-.example.com",
            "exa\u{0}mple.com",
            &format!("{}.com", "a".repeat(64)),
        ] {
            let msg = format!(
                r#"{{"type":"internal","action":"adblockAllow","host":"{}"}}"#,
                host.replace('\\', "\\\\").replace('"', "\\\"")
            );
            assert_eq!(parse_internal_request(&msg), None, "host aceito: {host:?}");
            let msg = format!(
                r#"{{"type":"internal","action":"adblockRemove","host":"{}"}}"#,
                host.replace('\\', "\\\\").replace('"', "\\\"")
            );
            assert_eq!(parse_internal_request(&msg), None, "host aceito: {host:?}");
        }
        assert_eq!(
            parse_internal_request(r#"{"type":"internal","action":"adblockAllow"}"#),
            None
        );
        for id in ["", "  ", "a b", "a/b", "a..b", "..", "a\u{7f}"] {
            let msg = format!(
                r#"{{"type":"internal","action":"adblockSourceToggle","id":"{}","enabled":true}}"#,
                id
            );
            assert_eq!(parse_internal_request(&msg), None, "id aceito: {id:?}");
        }
        assert_eq!(
            parse_internal_request(
                r#"{"type":"internal","action":"adblockSourceToggle","id":"easylist"}"#
            ),
            None
        );
        assert_eq!(
            parse_internal_request(&format!(
                r#"{{"type":"internal","action":"adblockSourceToggle","id":"{}","enabled":true}}"#,
                "a".repeat(65)
            )),
            None
        );
    }

    #[test]
    fn rejects_bad_data_management_requests() {
        for msg in [
            r#"{"type":"internal","action":"setRetention"}"#,
            r#"{"type":"internal","action":"setRetention","historyDays":1,"capturesDays":2}"#,
            r#"{"type":"internal","action":"setRetention","historyDays":36501,"capturesDays":2,"reportsDays":3}"#,
            r#"{"type":"internal","action":"setRetention","historyDays":-1,"capturesDays":2,"reportsDays":3}"#,
            r#"{"type":"internal","action":"setRetention","historyDays":"30","capturesDays":2,"reportsDays":3}"#,
            r#"{"type":"internal","action":"createBackup"}"#,
            r#"{"type":"internal","action":"createBackup","password":"curta"}"#,
            r#"{"type":"internal","action":"createBackup","password":"1234567\u0000"}"#,
            r#"{"type":"internal","action":"restoreBackup"}"#,
            r#"{"type":"internal","action":"restoreBackup","password":12345678}"#,
            r#"{"type":"internal","action":"restoreBackup","password":"curta"}"#,
            r#"{"type":"internal","action":"wipeData"}"#,
            r#"{"type":"internal","action":"wipeData","confirm":false}"#,
            r#"{"type":"internal","action":"wipeData","confirm":"yes"}"#,
        ] {
            assert_eq!(parse_internal_request(msg), None, "aceitou: {msg}");
        }
        let long = format!(
            r#"{{"type":"internal","action":"createBackup","password":"{}"}}"#,
            "a".repeat(129)
        );
        assert_eq!(parse_internal_request(&long), None);
        let longest_ok = format!(
            r#"{{"type":"internal","action":"createBackup","password":"{}"}}"#,
            "a".repeat(128)
        );
        assert!(parse_internal_request(&longest_ok).is_some());
        let padded = format!(
            r#"{{"type":"internal","action":"exportReports"}}{}"#,
            " ".repeat(MAX_CONTENT_IPC_BYTES)
        );
        assert_eq!(parse_internal_request(&padded), None);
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
        let script = state_script(1, "", &tabs, &TorView::Starting(42));
        assert!(script.starts_with("window.__oni && window.__oni.dispatch("));
        assert!(script.contains("\"activeTabId\":1"));
        assert!(script.contains("\"event\":\"state\""));
        assert!(script.contains("\"canGoBack\":true"));
        assert!(script.contains("Test \\\"quoted\\\""));
        assert!(script.contains("\"state\":\"starting\""));
        assert!(script.contains("\"percent\":42"));
    }

    #[test]
    fn state_script_encodes_tor_states() {
        let off = state_script(1, "", &[], &TorView::Off);
        assert!(off.contains("\"tor\":{"));
        assert!(off.contains("\"state\":\"off\""));
        assert!(off.contains("\"percent\":0"));
        let ready = state_script(1, "", &[], &TorView::Ready);
        assert!(ready.contains("\"state\":\"ready\""));
        assert!(ready.contains("\"percent\":100"));
        let err = state_script(1, "", &[], &TorView::Error("sem rede \"x\"".into()));
        assert!(err.contains("\"state\":\"error\""));
        assert!(err.contains("sem rede \\\"x\\\""));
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
        let script = state_script(1, "", &tabs, &TorView::Off);
        assert!(!script.contains('\u{2028}'));
        assert!(script.contains("\\u2028"));
    }

    #[test]
    fn dialog_scripts_escape_payloads() {
        let prompt = dialog_prompt_script("abc.onion");
        assert!(prompt.starts_with("window.__oni && window.__oni.dialog && window.__oni.dialog.show("));
        assert!(prompt.contains("\"mode\":\"prompt\""));
        assert!(prompt.contains("\"host\":\"abc.onion\""));

        let evil = dialog_error_script("h", "</script>\u{2028}\"x");
        assert!(!evil.contains('\u{2028}'));
        assert!(evil.contains("\\u2028"));
        assert!(!evil.contains("</script>"));
        assert!(evil.contains("\\u003c/script\\u003e"));

        let progress = dialog_progress_script("abc.onion", 25, "Conectando ao Tor… 25%");
        assert!(progress.contains("\"mode\":\"progress\""));
        assert!(progress.contains("\"percent\":25"));
        let update = dialog_progress_update_script(70, "Conectando ao Tor… 70%");
        assert!(update.contains("dialog.progress("));
        assert!(update.contains("\"percent\":70"));
        assert!(DIALOG_HIDE_SCRIPT.contains("mode:'hidden'"));
        assert_eq!(tor_progress_message(25), "Conectando ao Tor… 25%");
    }

    #[test]
    fn parses_ai_panel_requests() {
        assert_eq!(
            parse_chrome_request(r#"{"type":"aiTogglePanel"}"#),
            Some(ChromeRequest::AiTogglePanel)
        );
        assert_eq!(
            parse_ai_request(r#"{"type":"ai","action":"ready"}"#),
            Some(AiRequest::Ready)
        );
        assert_eq!(
            parse_ai_request(r#"{"type":"ai","action":"setProvider","provider":"anthropic"}"#),
            Some(AiRequest::SetProvider("anthropic".into()))
        );
        assert_eq!(
            parse_ai_request(r#"{"type":"ai","action":"setProvider","provider":"evil"}"#),
            None
        );
        assert_eq!(
            parse_ai_request(r#"{"type":"ai","action":"setModel","model":"  claude-sonnet-4-5  "}"#),
            Some(AiRequest::SetModel("claude-sonnet-4-5".into()))
        );
        assert_eq!(
            parse_ai_request(r#"{"type":"ai","action":"setModel","model":"bad\nmodel"}"#),
            None
        );
        assert_eq!(
            parse_ai_request(r#"{"type":"ai","action":"setBaseUrl","url":""}"#),
            Some(AiRequest::SetBaseUrl(String::new()))
        );
        assert_eq!(
            parse_ai_request(
                r#"{"type":"ai","action":"setBaseUrl","url":"http://127.0.0.1:11434/v1"}"#
            ),
            Some(AiRequest::SetBaseUrl("http://127.0.0.1:11434/v1".into()))
        );
        assert_eq!(
            parse_ai_request(
                r#"{"type":"ai","action":"setBaseUrl","url":"http://a b/v1"}"#
            ),
            None
        );
        assert_eq!(
            parse_ai_request(r#"{"type":"ai","action":"saveKey","key":"sk-abc123"}"#),
            Some(AiRequest::SaveKey("sk-abc123".into()))
        );
        assert_eq!(
            parse_ai_request(r#"{"type":"ai","action":"saveKey","key":""}"#),
            None
        );
        assert_eq!(
            parse_ai_request(r#"{"type":"ai","action":"send","prompt":"oi"}"#),
            Some(AiRequest::Send {
                prompt: "oi".into(),
                with_context: false
            })
        );
        assert_eq!(
            parse_ai_request(
                r#"{"type":"ai","action":"send","prompt":"resume\nisso","withContext":true}"#
            ),
            Some(AiRequest::Send {
                prompt: "resume\nisso".into(),
                with_context: true
            })
        );
        assert_eq!(
            parse_ai_request(r#"{"type":"ai","action":"send","prompt":"x","withContext":"yes"}"#),
            None
        );
        assert_eq!(
            parse_ai_request(r#"{"type":"ai","action":"send","prompt":"   ","withContext":false}"#),
            None
        );
        assert_eq!(
            parse_ai_request(r#"{"type":"ai","action":"sendContext","prompt":""}"#),
            Some(AiRequest::SendContext {
                prompt: String::new()
            })
        );
        assert_eq!(
            parse_ai_request(r#"{"type":"ai","action":"clearKey"}"#),
            Some(AiRequest::ClearKey)
        );
        assert_eq!(
            parse_ai_request(r#"{"type":"ai","action":"confirmOnion"}"#),
            Some(AiRequest::ConfirmOnion)
        );
        assert_eq!(
            parse_ai_request(r#"{"type":"ai","action":"cancelOnion"}"#),
            Some(AiRequest::CancelOnion)
        );
        assert_eq!(
            parse_ai_request(r#"{"type":"ai","action":"confirmTool"}"#),
            Some(AiRequest::ConfirmTool)
        );
        assert_eq!(
            parse_ai_request(r#"{"type":"ai","action":"rejectTool"}"#),
            Some(AiRequest::RejectTool)
        );
        assert_eq!(
            parse_ai_request(r#"{"type":"ai","action":"closePanel"}"#),
            Some(AiRequest::ClosePanel)
        );
        assert_eq!(
            parse_ai_request(r#"{"type":"ai","action":"rm -rf"}"#),
            None
        );
        assert_eq!(parse_ai_request(r#"{"type":"chrome","action":"ready"}"#), None);
        let oversize = format!(
            r#"{{"type":"ai","action":"send","prompt":"{}"}}"#,
            "a".repeat(MAX_AI_IPC_BYTES)
        );
        assert_eq!(parse_ai_request(&oversize), None);
    }

    #[test]
    fn console_log_parser_truncates_and_sanitizes() {
        let log = parse_console_log(
            r#"{"type":"log","source":"console","level":"warning","message":"  ola\u0007 mundo  "}"#,
        )
        .expect("log");
        assert_eq!(log.level, "warn");
        assert_eq!(log.message, "ola mundo");
        assert_eq!(
            parse_console_log(r#"{"type":"log","source":"console","level":"error","message":"boom"}"#),
            Some(ConsoleLog {
                level: "error".into(),
                message: "boom".into()
            })
        );
        assert_eq!(
            parse_console_log(r#"{"type":"log","source":"console","level":"other","message":"x"}"#)
                .map(|l| l.level),
            Some("info".into())
        );
        assert_eq!(
            parse_console_log(r#"{"type":"log","source":"console","level":"info","message":"   "}"#),
            None
        );
        assert_eq!(
            parse_console_log(r#"{"type":"log","source":"network","level":"info","message":"x"}"#),
            None
        );
        let long = format!(
            r#"{{"type":"log","source":"console","level":"info","message":"{}"}}"#,
            "x".repeat(2000)
        );
        assert_eq!(parse_console_log(&long), None);
        let capped = format!(
            r#"{{"type":"log","source":"console","level":"info","message":"{}"}}"#,
            "x".repeat(MAX_CONSOLE_MESSAGE_CHARS)
        );
        let parsed = parse_console_log(&capped).expect("capped log");
        assert_eq!(parsed.message.chars().count(), MAX_CONSOLE_MESSAGE_CHARS);
        assert_eq!(parsed.message, "x".repeat(MAX_CONSOLE_MESSAGE_CHARS));
        let over = format!(
            r#"{{"type":"log","source":"console","level":"info","message":"{}"}}"#,
            "y".repeat(MAX_CONSOLE_MESSAGE_CHARS + 40)
        );
        let parsed = parse_console_log(&over).expect("over log");
        assert_eq!(parsed.message.chars().count(), MAX_CONSOLE_MESSAGE_CHARS);
        assert!(parsed.message.ends_with('…'));
    }

    #[test]
    fn ai_scripts_escape_payloads_and_never_leak_keys() {
        let state = AiStateView {
            providers: vec![AiProviderView {
                id: "deepseek".into(),
                label: "DeepSeek".into(),
                default_base_url: "https://api.deepseek.com".into(),
                models: vec![AiModelView {
                    id: "deepseek-chat".into(),
                    label: "DeepSeek Chat".into(),
                    vision: false,
                }],
                key_saved: true,
                key_masked: "••••abcd".into(),
            }],
            provider: "deepseek".into(),
            model: "deepseek-chat".into(),
            base_url: String::new(),
            busy: false,
            status: "pronto".into(),
            error: String::new(),
            store_warning: String::new(),
            onion_warning: Some(AiOnionWarningView {
                url: "http://abc.onion/\"x".into(),
                with_context: true,
            }),
            tool_prompt: Some(AiToolPromptView {
                name: "click".into(),
                summary: "Clicar em #go".into(),
                detail: "{\"selector\":\"#go\"}".into(),
            }),
            messages: vec![AiMessageView {
                role: "user".into(),
                content: "a\u{2028}</script>".into(),
            }],
            streaming: "parcial".into(),
        };
        let script = ai_state_script(&state);
        assert!(script.starts_with("window.__oniAi && window.__oniAi.state && window.__oniAi.state("));
        assert!(script.contains("\"keySaved\":true"));
        assert!(script.contains("\"keyMasked\":\"••••abcd\""));
        assert!(script.contains("\\u2028"));
        assert!(!script.contains("</script>"));
        assert!(script.contains("\"onionWarning\":{"));
        assert!(script.contains("\"withContext\":true"));
        assert!(script.contains("\"toolPrompt\":{"));
        assert!(script.contains("\"name\":\"click\""));
        assert!(script.contains("\"streaming\":\"parcial\""));

        let delta = ai_delta_script("linha </script>\u{2029}");
        assert!(delta.starts_with("window.__oniAi && window.__oniAi.delta && window.__oniAi.delta("));
        assert!(!delta.contains('\u{2029}'));
        assert!(!delta.contains("</script>"));

        let done = ai_done_script(Some("stop"));
        assert!(done.contains("\"finishReason\":\"stop\""));
        let done_none = ai_done_script(None);
        assert!(done_none.contains("\"finishReason\":null"));

        let err = ai_error_script("falhou \"x\"");
        assert!(err.starts_with("window.__oniAi && window.__oniAi.error && window.__oniAi.error("));
        assert!(err.contains("falhou \\\"x\\\""));

        assert_eq!(
            set_ai_open_script(true),
            "window.__oni && window.__oni.setAiOpen && window.__oni.setAiOpen(true);"
        );
        assert_eq!(
            set_ai_open_script(false),
            "window.__oni && window.__oni.setAiOpen && window.__oni.setAiOpen(false);"
        );
    }
}
