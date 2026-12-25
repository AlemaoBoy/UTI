//! Estado do navegador v2 (v2.4 — essenciais de navegador): abas, chrome,
//! layout, proxy local do `oni-netd`, `oni-about` no workaround
//! `http://oni.<page>`, motor Tor sob demanda, downloads, achar na página,
//! zoom, páginas de erro de navegação e permissões de site.

use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tao::dpi::{LogicalPosition, LogicalSize};
use tao::event_loop::EventLoopProxy;
#[cfg(windows)]
use tao::platform::windows::WindowExtWindows;
use tao::window::Window;
use url::Url;
use wry::http::Request;
#[cfg(windows)]
use wry::{WebViewBuilderExtWindows, WebViewExtWindows};
use wry::{
    NewWindowResponse, PageLoadEvent, PermissionKind, PermissionResponse, Rect, WebContext, WebView,
    WebViewBuilder,
};

#[cfg(windows)]
use webview2_com::Microsoft::Web::WebView2::Win32::{
    ICoreWebView2_2, COREWEBVIEW2_PERMISSION_KIND, COREWEBVIEW2_PERMISSION_STATE_ALLOW,
    COREWEBVIEW2_PERMISSION_STATE_DEFAULT, COREWEBVIEW2_PERMISSION_STATE_DENY,
    COREWEBVIEW2_WEB_ERROR_STATUS, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL,
};
#[cfg(windows)]
use webview2_com::{
    take_pwstr, DevToolsProtocolEventReceivedEventHandler, NavigationCompletedEventHandler,
    PermissionRequestedEventHandler, WebResourceRequestedEventHandler,
    WebResourceResponseReceivedEventHandler,
};
#[cfg(windows)]
use windows_core::{Interface, BOOL, PCWSTR, PWSTR};

use oni_about::{
    AdblockBlockedView, AdblockHostRow, AdblockSourceRow, AdblockStatsView, Data as AboutData,
    DownloadRow, HistoryRow, PermissionRow, TorStateView,
};
use oni_ai::{
    browser_tools, build_user_message, create_provider, is_onion_url as ai_is_onion_url,
    is_sensitive_selector, requires_confirmation, ChatRequest, LogEntry, LogLevel, Message,
    PageContext, ProviderConfig, ProviderKind, StreamEvent, ToolCall, MAX_CONTEXT_TEXT_CHARS,
};
use oni_config::{ConfigStore, Settings};
use oni_netd::{ListsUpdateReport, Netd, NetdBuilder, NetdEvent, NetdHandle, TorState};
use oni_policy::{is_navigation_allowed, is_onion_v3_host, normalize_input, NavDecision};
use oni_store::HistoryStore;

use crate::ai::{AiMessage as StoredAiMessage, AiStore};
use crate::data;
use crate::{screenshot, win_input};
use oni_vault::KdfParams;
use crate::ipc::{
    self, ai_delta_script, ai_done_script, ai_error_script, ai_state_script, parse_ai_request,
    parse_console_log, set_ai_open_script, AiMessageView, AiModelView, AiOnionWarningView,
    AiProviderView, AiRequest, AiStateView, AiToolPromptView, ChromeRequest, ContentAction,
    DialogRequest, InternalRequest, TabView, TorView, MAX_AI_IPC_BYTES, MAX_CHROME_IPC_BYTES,
    MAX_CONTENT_IPC_BYTES, MAX_DIALOG_IPC_BYTES,
};
use crate::permissions::{normalize_host, PermissionStore};

/// Altura lógica do webview de chrome (abas + barra de endereço).
pub const CHROME_HEIGHT: f64 = 84.0;
/// Versão exibida nas páginas internas (`oni://version`, rodapé).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Página inicial da v2 a partir da v2.3 (página interna local, sem rede).
pub const START_URL: &str = "oni://start";
/// Motor de busca padrão usado pelo formulário da aba inicial.
pub const SEARCH_ENDPOINT: &str = "https://duckduckgo.com/";
/// Máximo de entradas de histórico injetadas nas páginas internas.
const ABOUT_HISTORY_CAP: usize = 200;
/// Largura lógica do painel lateral de IA.
pub const AI_PANEL_WIDTH: f64 = 420.0;
/// Máximo de entradas de log (rede + console) guardadas por aba.
const MAX_TAB_LOGS: usize = 200;
/// Máximo de mensagens anteriores do histórico enviadas ao provedor.
const MAX_AI_HISTORY_MESSAGES: usize = 40;
/// Teto de caracteres de uma mensagem de erro de streaming exibida no painel.
const MAX_AI_ERROR_DISPLAY_CHARS: usize = 4000;
/// Máximo de rodadas de tool calling numa mesma mensagem do usuário.
const MAX_AI_TOOL_ROUNDS: u32 = 8;
/// Teto de caracteres de um resultado de ferramenta devolvido ao modelo.
const MAX_AI_TOOL_RESULT_CHARS: usize = 20_000;
/// Teto de caracteres exibidos num prompt de confirmação de ferramenta.
const MAX_AI_TOOL_DETAIL_CHARS: usize = 600;
/// Instrução de sistema enviada ao provedor de IA.
const AI_SYSTEM_PROMPT: &str = "Você é o assistente de IA integrado ao navegador oni. \
Responda de forma objetiva em português do Brasil. Quando receber o contexto de uma página \
(URL, título, texto, seleção, logs de rede/console), baseie a resposta apenas nesse contexto \
e diga quando a informação não estiver nele. Você pode usar as ferramentas nativas do \
navegador (navigate, open_tab, read_page, scroll, fill, click, screenshot) quando o usuário \
pedir uma ação; ferramentas sensíveis exigem confirmação explícita do usuário e o resultado \
real chega como mensagem de ferramenta. Só diga que executou uma ação depois de receber o \
resultado da ferramenta correspondente. Nunca invente dados e nunca peça chaves de API.";
/// Script avaliado na aba ativa para coletar URL, título, texto visível e seleção.
const AI_CONTEXT_JS: &str = r#"JSON.stringify({url: String(location.href || ''), title: String(document.title || ''), text: document.body ? String(document.body.innerText || '') : '', selection: String((window.getSelection && window.getSelection()) || '')})"#;
/// Script da ferramenta `read_page`: título, URL e texto limpo da aba ativa.
const AI_READ_PAGE_JS: &str = r#"JSON.stringify({url: String(location.href || ''), title: String(document.title || ''), text: document.body ? String(document.body.innerText || '') : ''})"#;

/// Script da ferramenta `fill`/`click`: localiza o seletor, rola até ele e
/// devolve o centro em pixels CSS da viewport.
fn ai_tool_rect_js(selector: &str) -> String {
    let selector = serde_json::to_string(selector).unwrap_or_else(|_| "\"\"".to_string());
    format!(
        r#"JSON.stringify((function(){{try{{var el=document.querySelector({selector});if(!el)return{{ok:false,error:"elemento nao encontrado"}};el.scrollIntoView({{block:"center",inline:"center"}});var r=el.getBoundingClientRect();return{{ok:true,x:r.left+r.width/2,y:r.top+r.height/2,width:r.width,height:r.height}};}}catch(err){{return{{ok:false,error:String(err&&err.message||err)}};}}}})())"#
    )
}

/// Script da ferramenta `scroll`.
fn ai_tool_scroll_js(direction: &str, amount: u32) -> String {
    let sign = if direction == "up" { -1 } else { 1 };
    format!(
        "(function(){{window.scrollBy(0, {sign} * {amount} * (window.innerHeight || 800)); return true;}})();"
    )
}

/// Corta `text` em `max` caracteres, marcando o corte quando ocorre.
fn clip_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max).collect();
    out.push('…');
    out
}

/// Monta o prompt de confirmação exibido no painel antes de uma ferramenta
/// sensível (`fill`, `click`, navegação para `.onion`/esquema inválido, etc.).
fn ai_tool_prompt_view(call: &ToolCall, args: &serde_json::Value) -> AiToolPromptView {
    let arg_str = |key: &str| {
        args.get(key)
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
    };
    let summary = match call.name.as_str() {
        "navigate" => format!("Navegar a aba ativa para {}", clip_chars(arg_str("url"), 160)),
        "open_tab" => format!("Abrir uma nova aba em {}", clip_chars(arg_str("url"), 160)),
        "fill" => {
            let selector = clip_chars(arg_str("selector"), 120);
            let sensitive = if is_sensitive_selector(arg_str("selector")) {
                " (campo sensível: senha/pagamento/identidade)"
            } else {
                ""
            };
            format!(
                "Preencher o campo {selector}{sensitive} com {} caractere(s)",
                arg_str("value").chars().count()
            )
        }
        "click" => {
            let selector = clip_chars(arg_str("selector"), 120);
            let sensitive = if is_sensitive_selector(arg_str("selector")) {
                " (elemento sensível)"
            } else {
                ""
            };
            format!("Clicar no elemento {selector}{sensitive}")
        }
        other => format!("Executar a ferramenta {other}"),
    };
    let detail = clip_chars(
        &serde_json::json!({ "name": call.name, "arguments": args }).to_string(),
        MAX_AI_TOOL_DETAIL_CHARS,
    );
    AiToolPromptView {
        name: call.name.clone(),
        summary,
        detail,
    }
}

/// Status depois de cancelar o prompt do Tor.
pub const STATUS_TOR_CANCELLED_ONION: &str = "Acesso .onion cancelado — motor Tor não carregado";
/// Status depois de cancelar o carregamento do motor.
pub const STATUS_TOR_CANCELLED_LOAD: &str = "Carregamento do motor Tor cancelado";
/// Status quando o motor é desligado.
pub const STATUS_TOR_OFF: &str = "Motor Tor desligado";
/// Status quando o bootstrap termina.
pub const STATUS_TOR_READY: &str = "Motor Tor pronto";

/// `.onion` v3 usado no `--smoke` (56 caracteres base32 + `.onion`).
pub const SMOKE_ONION_HOST: &str = concat!(
    "aaaaaaaa", "aaaaaaaa", "aaaaaaaa", "aaaaaaaa", "aaaaaaaa", "aaaaaaaa", "aaaaaaaa", ".onion"
);

/// v2: hosts `.onion` (ou o host literal `onion`) são reconhecidos antes de qualquer DNS.
pub fn is_onion_url(url: &str) -> bool {
    let Ok(parsed) = Url::parse(url) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    is_onion_v3_host(&host) || host == "onion" || host.ends_with(".onion")
}

/// URL http(s) "clearnet" (qualquer http/https com host; `.onion` é tratado à parte).
pub fn is_clearnet_http(url: &str) -> bool {
    match Url::parse(url) {
        Ok(parsed) => {
            matches!(parsed.scheme(), "http" | "https")
                && parsed.host_str().is_some_and(|h| !h.is_empty())
        }
        Err(_) => false,
    }
}

/// Converte a entrada do omnibox em resposta de política, aceitando `oni://` e
/// os aliases `about:` antes da `oni-policy`.
fn internal_input(raw: &str) -> Option<String> {
    oni_about::parse_internal_input(raw)
}

/// URL carregável pelo WebView2 para um destino lógico: páginas internas
/// viram o workaround `http://oni.<page>`; o resto segue como está.
pub fn loadable_url(url: &str) -> String {
    if let Some(canonical) = oni_about::canonicalize(url) {
        if let Some(workaround) = oni_about::to_workaround_url(&canonical) {
            return workaround;
        }
    }
    url.to_string()
}

/// URL canônica guardada na aba: `oni://start` para páginas internas,
/// `http://oni.<page>` também é normalizado para `oni://...`.
pub fn canonical_tab_url(url: &str) -> String {
    oni_about::canonicalize(url).unwrap_or_else(|| url.to_string())
}

/// URL de busca no motor padrão (DuckDuckGo) para o texto digitado.
pub fn search_url(query: &str) -> String {
    match Url::parse(SEARCH_ENDPOINT) {
        Ok(mut url) => {
            url.query_pairs_mut().append_pair("q", query.trim());
            url.to_string()
        }
        Err(_) => format!("{SEARCH_ENDPOINT}?q={}", query.trim()),
    }
}

// ------------------------------------------------------------------ zoom

/// Zoom padrão de uma aba nova.
pub const DEFAULT_ZOOM: f64 = 1.0;
/// Níveis de zoom oferecidos pelos atalhos (25% a 500%).
pub const ZOOM_LEVELS: [f64; 17] = [
    0.25, 0.33, 0.5, 0.67, 0.75, 0.8, 0.9, 1.0, 1.1, 1.25, 1.5, 1.75, 2.0, 2.5, 3.0, 4.0, 5.0,
];

/// Percentual inteiro exibido no status (`Zoom: 110%`).
pub fn zoom_percent(zoom: f64) -> i64 {
    (zoom * 100.0).round() as i64
}

/// Próximo nível de zoom a partir de `current` (`delta` +1/-1), limitado ao
/// primeiro/último nível. Valores fora da tabela caem no nível mais próximo.
pub fn step_zoom(current: f64, delta: i32) -> f64 {
    let mut idx = 0usize;
    let mut best = f64::MAX;
    for (i, level) in ZOOM_LEVELS.iter().enumerate() {
        let dist = (level - current).abs();
        if dist < best {
            best = dist;
            idx = i;
        }
    }
    let next = (idx as i32 + delta).clamp(0, ZOOM_LEVELS.len() as i32 - 1) as usize;
    ZOOM_LEVELS[next]
}

// ------------------------------------------------------------- downloads

/// Subpasta de `data_dir` onde os downloads são salvos.
pub const DOWNLOADS_DIR_NAME: &str = "downloads";
/// Teto de caracteres do nome de arquivo sanitizado.
const MAX_FILENAME_CHARS: usize = 120;

fn is_windows_reserved_name(stem: &str) -> bool {
    let upper = stem.to_ascii_uppercase();
    matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ((upper.starts_with("COM") || upper.starts_with("LPT"))
            && upper.len() == 4
            && upper.as_bytes()[3].is_ascii_digit()
            && upper.as_bytes()[3] != b'0')
}

/// Sanitiza o nome de arquivo sugerido pelo download: descarta diretórios,
/// caracteres proibidos no Windows, nomes reservados e excesso de tamanho.
pub fn sanitize_filename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("").trim();
    let mut cleaned: String = base
        .chars()
        .filter(|c| !c.is_control())
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '|' | '?' | '*' => '_',
            other => other,
        })
        .collect();
    cleaned = cleaned.trim_matches(|c: char| c == '.' || c.is_whitespace()).to_string();
    if cleaned.is_empty() {
        return "download".to_string();
    }
    if cleaned.chars().count() > MAX_FILENAME_CHARS {
        let (stem, ext) = split_ext(&cleaned);
        let ext_len = ext.chars().count();
        let keep = MAX_FILENAME_CHARS.saturating_sub(ext_len);
        let stem: String = stem.chars().take(keep).collect();
        cleaned = format!("{stem}{ext}");
    }
    let (stem, ext) = split_ext(&cleaned);
    if is_windows_reserved_name(stem) {
        cleaned = format!("_{stem}{ext}");
    }
    if cleaned.is_empty() {
        "download".to_string()
    } else {
        cleaned
    }
}

fn split_ext(name: &str) -> (&str, &str) {
    match name.rfind('.') {
        Some(pos) if pos > 0 => (&name[..pos], &name[pos..]),
        _ => (name, ""),
    }
}

/// Escolhe um nome livre dentro de `dir` para `filename`, acrescentando
/// ` (1)`, ` (2)`… antes da extensão quando o arquivo já existe.
pub fn unique_download_name(filename: &str, exists: impl Fn(&str) -> bool) -> String {
    if !exists(filename) {
        return filename.to_string();
    }
    let (stem, ext) = split_ext(filename);
    for n in 1..=9999u32 {
        let candidate = format!("{stem} ({n}){ext}");
        if !exists(&candidate) {
            return candidate;
        }
    }
    format!("{stem}-{}{ext}", now_ms())
}

/// Caminho final dentro de `dir` para o download sugerido `filename`.
fn download_destination(dir: &Path, filename: &str) -> (String, PathBuf) {
    let clean = sanitize_filename(filename);
    let name = unique_download_name(&clean, |candidate| dir.join(candidate).exists());
    let path = dir.join(&name);
    (name, path)
}

// ------------------------------------------------------------ error page

/// Mapeia `COREWEBVIEW2_WEB_ERROR_STATUS` (valor numérico estável) para o
/// slug de motivo aceito por `oni://error`.
pub fn error_reason_slug(status: i32) -> &'static str {
    match status {
        // CERTIFICATE_COMMON_NAME_IS_INCORRECT(1), CERTIFICATE_EXPIRED(2),
        // CLIENT_CERTIFICATE_CONTAINS_ERRORS(3), CERTIFICATE_REVOKED(4),
        // CERTIFICATE_IS_INVALID(5)
        1..=5 => "cert",
        // SERVER_UNREACHABLE(6), CANNOT_CONNECT(12)
        6 | 12 => "connect",
        // TIMEOUT(7)
        7 => "timeout",
        // CONNECTION_ABORTED(9), CONNECTION_RESET(10)
        9 | 10 => "reset",
        // DISCONNECTED(11)
        11 => "offline",
        // HOST_NAME_NOT_RESOLVED(13)
        13 => "dns",
        _ => "other",
    }
}

/// Monta `oni://error?url=…&reason=…&code=…` com a URL original codificada.
pub fn error_page_url(target: &str, reason: &str, code: u32) -> String {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query.append_pair("url", target);
    query.append_pair("reason", reason);
    query.append_pair("code", &code.to_string());
    format!("oni://error?{}", query.finish())
}

// ---------------------------------------------------------- permissions

/// Mapeia `COREWEBVIEW2_PERMISSION_KIND` (valor numérico estável) para a
/// chave exibida em `oni://permissoes`.
pub fn permission_kind_key(kind: i32) -> &'static str {
    match kind {
        // MICROPHONE(1)
        1 => "microfone",
        // CAMERA(2)
        2 => "camera",
        // GEOLOCATION(3)
        3 => "localizacao",
        // NOTIFICATIONS(4)
        4 => "notificacoes",
        // CLIPBOARD_READ(6)
        6 => "area_de_transferencia",
        // MULTIPLE_AUTOMATIC_DOWNLOADS(7)
        7 => "downloads_automaticos",
        // FILE_READ_WRITE(8)
        8 => "arquivos",
        _ => "outros",
    }
}

/// Reduz o `Referer` à origem (`esquema://host[:porta]/`), como o
/// `strict-origin` do Referrer-Policy. `None` para valores que não são
/// http(s) (ex.: vazio, `about:client`).
pub fn trim_referrer_value(referrer: &str) -> Option<String> {
    let parsed = Url::parse(referrer.trim()).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    parsed.host_str()?;
    let origin = parsed.origin();
    if origin.is_tuple() {
        Some(format!("{}/", origin.ascii_serialization()))
    } else {
        None
    }
}

/// Plugados depois do build da aba (COM WebView2):
/// - `NavigationCompleted`: histórico só em sucesso; falha em navegação
///   externa redireciona a aba para `oni://error`.
/// - `PermissionRequested`: aplica as regras de `PermissionStore` por host;
///   sem regra, vale `deny_default`.
/// - `WebResourceRequested`: com `trim_referrer` ligado em runtime, reduz o
///   cabeçalho `Referer` à origem antes da requisição sair.
#[cfg(windows)]
fn attach_tab_hooks(
    webview: &WebView,
    id: u64,
    proxy: EventLoopProxy<UserEvent>,
    permissions: Arc<Mutex<PermissionStore>>,
    deny_default: Arc<AtomicBool>,
    trim_referrer: Arc<AtomicBool>,
) {
    let core = webview.webview();
    let mut token: i64 = 0;

    let p_nav = proxy.clone();
    let nav_handler = NavigationCompletedEventHandler::create(Box::new(move |sender, args| {
        let Some(args) = args else {
            return Ok(());
        };
        let mut ok = BOOL(0);
        let _ = unsafe { args.IsSuccess(&mut ok) };
        let mut status = COREWEBVIEW2_WEB_ERROR_STATUS(0);
        let _ = unsafe { args.WebErrorStatus(&mut status) };
        let mut source = String::new();
        if let Some(wv) = sender.as_ref() {
            let mut raw = PWSTR::null();
            if unsafe { wv.Source(&mut raw) }.is_ok() {
                source = take_pwstr(raw);
            }
        }
        let _ = p_nav.send_event(UserEvent::NavigationDone {
            tab_id: id,
            success: ok.as_bool(),
            error_status: status.0,
            url: source,
        });
        Ok(())
    }));
    if let Err(err) = unsafe { core.add_NavigationCompleted(&nav_handler, &mut token) } {
        eprintln!("[oni] add_NavigationCompleted falhou: {err}");
    }

    let mut token: i64 = 0;
    let deny_flag = deny_default.clone();
    let perm_handler = PermissionRequestedEventHandler::create(Box::new(move |_sender, args| {
        let Some(args) = args else {
            return Ok(());
        };
        let deny_default = deny_flag.load(Ordering::Relaxed);
        let mut raw_uri = PWSTR::null();
        let uri = if unsafe { args.Uri(&mut raw_uri) }.is_ok() {
            take_pwstr(raw_uri)
        } else {
            String::new()
        };
        let mut kind = COREWEBVIEW2_PERMISSION_KIND(0);
        let _ = unsafe { args.PermissionKind(&mut kind) };
        let key = permission_kind_key(kind.0);
        let host = normalize_host(&uri).unwrap_or_default();
        let rule = if host.is_empty() {
            None
        } else {
            permissions
                .lock()
                .ok()
                .and_then(|store| store.decide(&host, key))
        };
        let state = match rule {
            Some(true) => COREWEBVIEW2_PERMISSION_STATE_ALLOW,
            Some(false) => COREWEBVIEW2_PERMISSION_STATE_DENY,
            None if deny_default => COREWEBVIEW2_PERMISSION_STATE_DENY,
            None => COREWEBVIEW2_PERMISSION_STATE_DEFAULT,
        };
        let _ = unsafe { args.SetState(state) };
        Ok(())
    }));
    if let Err(err) = unsafe { core.add_PermissionRequested(&perm_handler, &mut token) } {
        eprintln!("[oni] add_PermissionRequested falhou: {err}");
    }

    let referrer_flag = trim_referrer.clone();
    let referrer_handler =
        WebResourceRequestedEventHandler::create(Box::new(move |_sender, args| {
            let Some(args) = args else {
                return Ok(());
            };
            if !referrer_flag.load(Ordering::Relaxed) {
                return Ok(());
            }
            let Ok(request) = (unsafe { args.Request() }) else {
                return Ok(());
            };
            let Ok(headers) = (unsafe { request.Headers() }) else {
                return Ok(());
            };
            let name: Vec<u16> = "Referer\0".encode_utf16().collect();
            let mut raw = PWSTR::null();
            if unsafe { headers.GetHeader(PCWSTR(name.as_ptr()), &mut raw) }.is_ok() {
                let current = take_pwstr(raw);
                if let Some(trimmed) = trim_referrer_value(&current) {
                    if trimmed != current {
                        let value: Vec<u16> =
                            trimmed.encode_utf16().chain(std::iter::once(0)).collect();
                        let _ = unsafe {
                            headers.SetHeader(PCWSTR(name.as_ptr()), PCWSTR(value.as_ptr()))
                        };
                    }
                }
            }
            Ok(())
        }));
    let mut token: i64 = 0;
    if let Err(err) = unsafe { core.add_WebResourceRequested(&referrer_handler, &mut token) } {
        eprintln!("[oni] add_WebResourceRequested falhou: {err}");
    }
    let filter: Vec<u16> = "*\0".encode_utf16().collect();
    if let Err(err) = unsafe {
        core.AddWebResourceRequestedFilter(
            PCWSTR(filter.as_ptr()),
            COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL,
        )
    } {
        eprintln!("[oni] AddWebResourceRequestedFilter falhou: {err}");
    }

    // Log de rede (RF-13): cada resposta recebida vira `UserEvent::NetLog`
    // para o contexto da aba. Tudo é observado; nada é bloqueado aqui.
    match core.cast::<ICoreWebView2_2>() {
        Ok(core2) => {
            let p_net = proxy.clone();
            let net_handler = WebResourceResponseReceivedEventHandler::create(Box::new(
                move |_sender, args| {
                    let Some(args) = args else {
                        return Ok(());
                    };
                    let Ok(request) = (unsafe { args.Request() }) else {
                        return Ok(());
                    };
                    let mut method_raw = PWSTR::null();
                    let method = if unsafe { request.Method(&mut method_raw) }.is_ok() {
                        take_pwstr(method_raw)
                    } else {
                        String::new()
                    };
                    let mut uri_raw = PWSTR::null();
                    let uri = if unsafe { request.Uri(&mut uri_raw) }.is_ok() {
                        take_pwstr(uri_raw)
                    } else {
                        String::new()
                    };
                    let mut status: i32 = 0;
                    if let Ok(response) = unsafe { args.Response() } {
                        let _ = unsafe { response.StatusCode(&mut status) };
                    }
                    let _ = p_net.send_event(UserEvent::NetLog {
                        tab_id: id,
                        method,
                        uri,
                        status,
                    });
                    Ok(())
                },
            ));
            let mut net_token: i64 = 0;
            if let Err(err) =
                unsafe { core2.add_WebResourceResponseReceived(&net_handler, &mut net_token) }
            {
                eprintln!("[oni] add_WebResourceResponseReceived falhou: {err}");
            }
        }
        Err(err) => eprintln!("[oni] ICoreWebView2_2 indisponível para log de rede: {err}"),
    }

    // v2.8 spike de vídeo: `Network.responseReceived` via CDP alimenta os
    // candidatos mp4/webm/HLS nos logs da aba. O download completo de HLS
    // (mux de segmentos) fica adiado para o motor Gecko (v3).
    let p_video = proxy.clone();
    let video_handler = DevToolsProtocolEventReceivedEventHandler::create(Box::new(
        move |_sender, args| {
            let Some(args) = args else {
                return Ok(());
            };
            let mut raw = PWSTR::null();
            if unsafe { args.ParameterObjectAsJson(&mut raw) }.is_err() {
                return Ok(());
            }
            let json = take_pwstr(raw);
            if let Some(candidate) = crate::video::parse_response_event(&json) {
                let _ = p_video.send_event(UserEvent::VideoCandidate {
                    tab_id: id,
                    url: candidate.url,
                    kind: candidate.kind.label().to_string(),
                });
            }
            Ok(())
        },
    ));
    let event_name: Vec<u16> = "Network.responseReceived\0".encode_utf16().collect();
    match unsafe { core.GetDevToolsProtocolEventReceiver(PCWSTR(event_name.as_ptr())) } {
        Ok(receiver) => {
            let mut video_token: i64 = 0;
            if let Err(err) = unsafe {
                receiver.add_DevToolsProtocolEventReceived(&video_handler, &mut video_token)
            } {
                eprintln!("[oni] CDP Network.responseReceived falhou: {err}");
            }
            let method: Vec<u16> = "Network.enable\0".encode_utf16().collect();
            let params: Vec<u16> = "{}\0".encode_utf16().collect();
            if let Err(err) = unsafe {
                core.CallDevToolsProtocolMethod(
                    PCWSTR(method.as_ptr()),
                    PCWSTR(params.as_ptr()),
                    None,
                )
            } {
                eprintln!("[oni] CDP Network.enable falhou: {err}");
            }
        }
        Err(err) => eprintln!("[oni] CDP receiver de vídeo indisponível: {err}"),
    }
}

/// Instantâneo compartilhado entre o app e o handler do protocolo `oni`
/// (o handler roda em callback `'static`; o app atualiza o snapshot).
#[derive(Debug, Clone)]
pub struct AboutState {
    pub version: String,
    pub tor: TorStateView,
    pub proxy_port: Option<u16>,
    pub route_all: bool,
    pub disable_quic: bool,
    pub disable_webrtc: bool,
    pub deny_device_permissions: bool,
    pub https_only: bool,
    pub block_third_party_cookies: bool,
    pub trim_referrer: bool,
    pub history: Vec<HistoryRow>,
    pub downloads: Vec<DownloadRow>,
    pub permissions: Vec<PermissionRow>,
    pub adblock_enabled: bool,
    pub adblock_stats: AdblockStatsView,
    pub adblock_allowlist: Vec<String>,
    pub adblock_sources: Vec<AdblockSourceRow>,
    pub adblock_update_status: Option<String>,
    pub adblock_update_ok: Option<bool>,
    pub adblock_last_error: Option<String>,
    pub retention_history_days: u32,
    pub retention_captures_days: u32,
    pub retention_reports_days: u32,
    pub findings_total: usize,
    pub findings_critico: usize,
    pub backup_exists: bool,
    pub backup_size_bytes: u64,
    pub data_status: Option<String>,
    pub data_ok: Option<bool>,
}

impl AboutState {
    pub fn to_data(&self) -> AboutData {
        AboutData {
            version: self.version.clone(),
            tor_state: self.tor.clone(),
            proxy_port: self.proxy_port,
            route_clearnet_via_tor: self.route_all,
            disable_quic: self.disable_quic,
            disable_webrtc: self.disable_webrtc,
            deny_device_permissions: self.deny_device_permissions,
            https_only: self.https_only,
            block_third_party_cookies: self.block_third_party_cookies,
            trim_referrer: self.trim_referrer,
            history: self.history.clone(),
            downloads: self.downloads.clone(),
            permissions: self.permissions.clone(),
            adblock_enabled: self.adblock_enabled,
            adblock_stats: self.adblock_stats.clone(),
            adblock_allowlist: self.adblock_allowlist.clone(),
            adblock_sources: self.adblock_sources.clone(),
            adblock_update_status: self.adblock_update_status.clone(),
            adblock_update_ok: self.adblock_update_ok,
            adblock_last_error: self.adblock_last_error.clone(),
            retention_history_days: self.retention_history_days,
            retention_captures_days: self.retention_captures_days,
            retention_reports_days: self.retention_reports_days,
            findings_total: self.findings_total,
            findings_critico: self.findings_critico,
            backup_exists: self.backup_exists,
            backup_size_bytes: self.backup_size_bytes,
            data_status: self.data_status.clone(),
            data_ok: self.data_ok,
        }
    }
}

/// Converte os contadores do engine (`oni-adblock`) para a view pura do `oni-about`.
fn adblock_stats_view(stats: oni_adblock::Stats) -> AdblockStatsView {
    AdblockStatsView {
        blocked_total: stats.blocked_total,
        allowed_exceptions: stats.allowed_exceptions,
        rules_total: stats.rules_total,
        cosmetic_skipped: stats.cosmetic_skipped,
        invalid_skipped: stats.invalid_skipped,
        by_host: stats
            .by_host
            .into_iter()
            .map(|(host, blocked)| AdblockHostRow { host, blocked })
            .collect(),
        last_blocked: stats.last_blocked.map(|log| AdblockBlockedView {
            url: log.url,
            rule: log.rule,
            at_ms: log.at_ms,
        }),
    }
}

/// Converte as fontes de lista (`oni-adblock`) para a view pura do `oni-about`.
fn adblock_source_rows(sources: Vec<oni_adblock::ListSource>) -> Vec<AdblockSourceRow> {
    sources
        .into_iter()
        .map(|src| AdblockSourceRow {
            id: src.id,
            name: src.name,
            url: src.url,
            enabled: src.enabled,
            last_updated_ms: src.last_updated_ms,
            last_status: src.last_status,
        })
        .collect()
}

/// Resposta HTTP do protocolo `oni` para uma requisição do WebView.
/// Recebe a URI já revertida (`oni://<page>`) ou o workaround, renderiza via
/// `oni_about` com o snapshot atual e devolve HTML com CSP estrita e no-store.
pub fn internal_protocol_response(
    uri: &str,
    state: &Arc<Mutex<AboutState>>,
) -> wry::http::Response<Cow<'static, [u8]>> {
    let canonical = oni_about::canonicalize(uri).unwrap_or_else(|| "oni://notfound".to_string());
    let data = state
        .lock()
        .map(|guard| guard.to_data())
        .unwrap_or_default();
    let body = oni_about::render_for_url(&canonical, &data);
    wry::http::Response::builder()
        .status(200)
        .header("Content-Type", "text/html; charset=utf-8")
        .header("Cache-Control", "no-store")
        .header("Content-Security-Policy", oni_about::CSP)
        .body(Cow::Owned(body.into_bytes()))
        .unwrap_or_else(|_| {
            wry::http::Response::builder()
                .status(500)
                .body(Cow::Borrowed(&b"erro interno"[..]))
                .unwrap_or_else(|_| wry::http::Response::new(Cow::Borrowed(&b""[..])))
        })
}

/// Decide se a navegação precisa do motor Tor pronto antes de sair.
pub fn needs_tor(is_onion: bool, route_all_clearnet_via_tor: bool, is_clearnet_http: bool) -> bool {
    is_onion || (route_all_clearnet_via_tor && is_clearnet_http)
}

/// Host de uma URL para exibição (sem porta; fallback = URL truncada).
pub fn host_of(url: &str) -> String {
    if let Ok(parsed) = Url::parse(url) {
        if let Some(host) = parsed.host_str() {
            let host = host.trim_end_matches('.').to_ascii_lowercase();
            if !host.is_empty() {
                return host;
            }
        }
    }
    url.chars().take(120).collect()
}

/// Normaliza a entrada do omnibox para o navegador v2: `.onion` digitado sem
/// esquema vira `http://<host>.onion/` (serviços onion costumam falar HTTP;
/// `https://` explícito é preservado).
pub fn normalize_browser_input(raw: &str) -> NavDecision {
    if let Some(canonical) = internal_input(raw) {
        return NavDecision::Navigate(canonical);
    }
    match normalize_input(raw) {
        NavDecision::Navigate(url) if is_onion_url(&url) => {
            let trimmed = raw.trim();
            if trimmed.to_ascii_lowercase().starts_with("https://") {
                return NavDecision::Navigate(url);
            }
            if let Ok(mut parsed) = Url::parse(&url) {
                if parsed.set_scheme("http").is_ok() {
                    return NavDecision::Navigate(parsed.to_string());
                }
            }
            NavDecision::Navigate(url)
        }
        other => other,
    }
}

/// Argumentos do Chromium/WebView2 aplicados a TODOS os webviews.
///
/// O wry ignora `with_proxy_config` e os defaults quando
/// `with_additional_browser_args` está presente, então o proxy, os defaults e
/// as travas anti-vazamento são montados aqui e passados manualmente.
pub fn browser_args(proxy_port: u16, settings: &Settings) -> String {
    let mut features = vec![
        "msWebOOUI",
        "msPdfOOUI",
        "msSmartScreenProtection",
        "Translate",
        "OptimizationHints",
        "MediaRouter",
        "DialMediaRouteProvider",
        "PreconnectToSearch",
        "InterestFeedContentSuggestions",
        "AutofillServerCommunication",
        "PrivacySandboxSettings4",
    ];
    // Mantém a lista sem duplicatas caso novas travas entrem condicionalmente.
    features.sort_unstable();
    features.dedup();

    let mut args = String::new();
    args.push_str(&format!("--proxy-server=socks5://127.0.0.1:{proxy_port}"));
    // Sem bypass implícito de loopback: até `localhost` passa pelo proxy local,
    // que decide a rota (e recusa em modo "tudo pelo Tor" sem motor pronto).
    args.push_str(" --proxy-bypass-list=<-loopback>");
    args.push_str(&format!(" --disable-features={}", features.join(",")));
    args.push_str(" --dns-prefetch-disable");
    args.push_str(" --disable-background-networking");
    args.push_str(" --disable-component-update");
    args.push_str(" --disable-domain-reliability");
    args.push_str(" --disable-sync");
    args.push_str(" --no-pings");
    args.push_str(" --disable-breakpad");
    args.push_str(" --disable-client-side-phishing-detection");
    args.push_str(" --disable-default-apps");
    if settings.privacy.disable_quic {
        args.push_str(" --disable-quic");
    }
    if settings.privacy.disable_webrtc {
        // WebRTC não pode usar UDP fora do proxy (vazamento de IP real).
        args.push_str(" --force-webrtc-ip-handling-policy=disable_non_proxied_udp");
        args.push_str(" --webrtc-ip-handling-policy=disable_non_proxied_udp");
    }
    if settings.privacy.block_third_party_cookies {
        // Fase de bloqueio de cookies de terceiros do Chromium (WebView2 lab).
        args.push_str(" --test-third-party-cookie-phaseout");
    }
    args
}

/// Resposta de permissão do webview. Por padrão tudo é negado.
pub fn permission_response(deny_device_permissions: bool, _kind: PermissionKind) -> PermissionResponse {
    if deny_device_permissions {
        PermissionResponse::Deny
    } else {
        PermissionResponse::Default
    }
}

/// O chrome e o diálogo são servidos por `NavigateToString` (`about:blank`).
/// Qualquer outra origem nesses canais IPC é ruído e deve ser descartada.
pub fn chrome_ipc_source_ok(uri: &str) -> bool {
    let lower = uri.trim().to_ascii_lowercase();
    lower.is_empty() || lower == "about:blank" || lower.starts_with("data:text/html")
}

/// O diálogo nativo do Tor segue a mesma regra do chrome (HTML embutido).
pub fn dialog_ipc_source_ok(uri: &str) -> bool {
    chrome_ipc_source_ok(uri)
}

/// O painel de IA também é HTML embutido servido por `about:blank`.
pub fn ai_ipc_source_ok(uri: &str) -> bool {
    chrome_ipc_source_ok(uri)
}

/// Remove a chave de API de qualquer texto exibido no painel e limita o
/// tamanho do erro. O `AiError` do `oni-ai` já redige a chave; isto é a
/// segunda barreira (ex.: erro de configuração que ecoe a URL/chave).
fn redact_key(message: &str, key: &str) -> String {
    let trimmed = key.trim();
    let mut out = if trimmed.is_empty() {
        message.to_string()
    } else {
        message.replace(trimmed, "••••")
    };
    if out.chars().count() > MAX_AI_ERROR_DISPLAY_CHARS {
        out = out
            .chars()
            .take(MAX_AI_ERROR_DISPLAY_CHARS.saturating_sub(1))
            .collect::<String>();
        out.push('…');
    }
    out
}

/// O conteúdo só pode falar por IPC a partir de páginas http(s)/oni válidas.
pub fn content_ipc_source_ok(uri: &str) -> bool {
    let trimmed = uri.trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.to_ascii_lowercase().starts_with("http://oni.") {
        return true;
    }
    match Url::parse(trimmed) {
        Ok(parsed) => {
            matches!(parsed.scheme(), "http" | "https" | "oni")
                && parsed.host_str().is_some_and(|h| !h.is_empty())
        }
        Err(_) => false,
    }
}

/// Eventos entregues ao event loop pelo host (callbacks do wry, IPC, etc.).
#[derive(Debug, Clone)]
pub enum UserEvent {
    ChromeMsg(String),
    ContentMsg { tab_id: u64, body: String },
    DialogMsg(String),
    PageLoad { tab_id: u64, phase: LoadPhase, url: String },
    Title { tab_id: u64, title: String },
    Navigating { tab_id: u64, url: String },
    NewWindow { url: String },
    /// Navegação dentro da aba que precisa do motor Tor (ex.: link `.onion`).
    TorRequired { tab_id: u64, url: String },
    /// URL inicial vinda da linha de comando que precisa do Tor.
    StartupTor { url: String },
    /// Resultado de `evaluate_script_with_callback`, marcado por tag.
    Eval { tag: String, value: String },
    /// Estado do motor Tor emitido pelo `oni-netd`.
    TorState(TorState),
    /// Atualização das listas do adblock iniciada no `oni-netd`.
    AdblockUpdateStarted,
    /// Atualização das listas do adblock concluída (sucesso ou falha).
    AdblockUpdateFinished(ListsUpdateReport),
    /// Resultado final de uma navegação da aba (COM `NavigationCompleted`).
    NavigationDone {
        tab_id: u64,
        success: bool,
        error_status: i32,
        url: String,
    },
    /// Download iniciado (já com nome/caminho finais em `data_dir/downloads`).
    DownloadStarted {
        url: String,
        filename: String,
        path: String,
    },
    /// Download terminou (sucesso ou falha).
    DownloadCompleted {
        url: String,
        filename: String,
        success: bool,
    },
    /// Mensagem do painel lateral de IA (`{"type":"ai",...}`).
    AiMsg(String),
    /// Pedaço de texto recebido do provedor durante o streaming.
    AiDelta { gen: u64, text: String },
    /// Fim do streaming: motivo de término e ferramentas pedidas pelo modelo.
    AiDone {
        gen: u64,
        finish_reason: Option<String>,
        tool_calls: Vec<ToolCall>,
    },
    /// Falha do streaming, já com a chave redigida.
    AiError { gen: u64, message: String },
    /// Captura da viewport para o contexto multimodal (PNG ou erro).
    AiContextShot {
        token: u64,
        result: Result<Vec<u8>, String>,
    },
    /// Captura da viewport pedida pela ferramenta `screenshot`.
    AiToolShot {
        gen: u64,
        result: Result<Vec<u8>, String>,
    },
    /// Candidato de vídeo detectado via CDP `Network.responseReceived`.
    VideoCandidate {
        tab_id: u64,
        url: String,
        kind: String,
    },
    /// Resposta HTTP observada numa aba (log de rede para o contexto da IA).
    NetLog {
        tab_id: u64,
        method: String,
        uri: String,
        status: i32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadPhase {
    Started,
    Finished,
}

/// Onde a navegação pendente (à espera do Tor) vai cair quando o motor ficar pronto.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NavTarget {
    Active,
    Tab(u64),
    NewTab,
}

#[derive(Debug, Clone)]
struct PendingNav {
    target: NavTarget,
    url: String,
}

/// Qual tela o diálogo nativo do Tor está mostrando.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialogMode {
    Hidden,
    Prompt,
    Progress,
    Error,
}

/// Script injetado no início de cada documento das abas (só a janela principal).
/// Reporta atalhos (Ctrl+L/T/W/R/Tab/+/−/0, Ctrl+F) via IPC e mantém a barra
/// "achar na página" em shadow DOM + CSS Custom Highlight API, imune ao CSP
/// da página.
const CONTENT_INIT_SCRIPT: &str = r#"
(function () {
  if (window.top !== window) return;

  function post(msg) {
    try {
      if (window.ipc && window.ipc.postMessage) {
        window.ipc.postMessage(JSON.stringify(msg));
      }
    } catch (_) {}
  }

  /* ---------- console da página (contexto da IA, v2.7) ---------- */
  (function () {
    try {
      if (!window.console) return;
      var cap = 300;
      var levels = ['debug', 'info', 'log', 'warn', 'error'];
      function flatten(args) {
        var parts = [];
        for (var i = 0; i < args.length; i++) {
          var a = args[i];
          var s;
          try {
            if (typeof a === 'string') s = a;
            else if (a && typeof a === 'object' && typeof a.message === 'string') s = a.message;
            else s = String(a);
          } catch (_) { s = '[objeto]'; }
          parts.push(s);
        }
        var joined = parts.join(' ').replace(/\s+/g, ' ').trim();
        if (joined.length > cap) joined = joined.slice(0, cap - 1) + '\u2026';
        return joined;
      }
      function wrap(name, level) {
        var orig = window.console[name];
        if (typeof orig !== 'function') return;
        window.console[name] = function () {
          try {
            var msg = flatten(arguments);
            if (msg) post({ type: 'log', source: 'console', level: level, message: msg });
          } catch (_) {}
          return orig.apply(this, arguments);
        };
      }
      for (var i = 0; i < levels.length; i++) {
        wrap(levels[i], levels[i] === 'log' ? 'info' : levels[i]);
      }
    } catch (_) {}
  })();

  /* ---------- achar na página ---------- */
  var findHost = null, findShadow = null, findBar = null, findInput = null, findCount = null;
  var findOpen = false, findRanges = [], findIndex = 0, findQuery = '';
  var highlightSheetAdded = false;

  function ensureHighlightStyle() {
    if (highlightSheetAdded) return;
    highlightSheetAdded = true;
    try {
      var sheet = new CSSStyleSheet();
      sheet.replaceSync(
        '::highlight(oni-find) { background-color: #fde047; color: #111827; }' +
        '::highlight(oni-find-current) { background-color: #fb923c; color: #111827; }'
      );
      var existing = document.adoptedStyleSheets || [];
      document.adoptedStyleSheets = existing.concat([sheet]);
    } catch (_) {}
  }

  function ensureFindBar() {
    if (findHost) return true;
    var root = document.documentElement;
    if (!root || !root.attachShadow) return false;
    var host = document.createElement('div');
    host.id = '__oni_find_host';
    var shadow = null;
    try { shadow = host.attachShadow({ mode: 'open' }); } catch (_) { shadow = null; }
    if (!shadow) return false;
    try {
      var sheet = new CSSStyleSheet();
      sheet.replaceSync(
        ':host { all: initial; position: fixed; top: 10px; right: 14px; z-index: 2147483647; }' +
        '.bar { display: flex; align-items: center; gap: 6px; background: #171c24; color: #e9eff6; border: 1px solid #3a4658; border-radius: 10px; padding: 6px 8px; box-shadow: 0 8px 24px rgba(0,0,0,.45); font: 13px/1.2 system-ui, sans-serif; }' +
        '.bar[hidden] { display: none; }' +
        'input { width: 190px; background: #0f141a; color: #e9eff6; border: 1px solid #3a4658; border-radius: 6px; padding: 4px 8px; font: inherit; outline: none; }' +
        'input:focus { border-color: #5eead4; }' +
        '.count { min-width: 44px; text-align: center; color: #a3b0c2; font-variant-numeric: tabular-nums; }' +
        'button { background: transparent; color: #e9eff6; border: 1px solid transparent; border-radius: 6px; padding: 3px 7px; cursor: pointer; font: inherit; }' +
        'button:hover { background: rgba(255,255,255,.08); }'
      );
      shadow.adoptedStyleSheets = [sheet];
    } catch (_) {}
    var bar = document.createElement('div');
    bar.className = 'bar';
    bar.hidden = true;
    var input = document.createElement('input');
    input.type = 'text';
    input.placeholder = 'Achar na página';
    input.setAttribute('aria-label', 'Achar na página');
    input.spellcheck = false;
    var count = document.createElement('span');
    count.className = 'count';
    count.textContent = '0/0';
    var prev = document.createElement('button');
    prev.type = 'button'; prev.textContent = '\u2191'; prev.title = 'Anterior (Shift+Enter)';
    var next = document.createElement('button');
    next.type = 'button'; next.textContent = '\u2193'; next.title = 'Próximo (Enter)';
    var close = document.createElement('button');
    close.type = 'button'; close.textContent = '\u00d7'; close.title = 'Fechar (Esc)';
    bar.appendChild(input); bar.appendChild(count); bar.appendChild(prev);
    bar.appendChild(next); bar.appendChild(close);
    shadow.appendChild(bar);
    root.appendChild(host);
    findHost = host; findShadow = shadow; findBar = bar; findInput = input; findCount = count;
    input.addEventListener('input', function () { runFind(input.value); });
    prev.addEventListener('click', function () { stepFind(-1); });
    next.addEventListener('click', function () { stepFind(1); });
    close.addEventListener('click', function () { closeFind(); });
    return true;
  }

  function findMatches(query) {
    var out = [];
    var q = String(query || '').toLowerCase();
    if (!q) return out;
    var body = document.body || document.documentElement;
    if (!body) return out;
    var nodes = [], full = '', starts = [];
    var walker = document.createTreeWalker(body, NodeFilter.SHOW_TEXT, null);
    var n;
    while ((n = walker.nextNode())) {
      var p = n.parentNode;
      if (!p) continue;
      var tag = p.nodeName ? p.nodeName.toLowerCase() : '';
      if (tag === 'script' || tag === 'style' || tag === 'noscript' || tag === 'textarea' || tag === 'title') continue;
      if (findHost && (p === findHost || findHost.contains(p))) continue;
      var v = n.nodeValue || '';
      if (!v) continue;
      starts.push(full.length);
      nodes.push(n);
      full += v;
    }
    var hay = full.toLowerCase();
    var from = 0, idx;
    while (out.length < 500 && (idx = hay.indexOf(q, from)) !== -1) {
      var end = idx + q.length;
      var a = 0, b = starts.length - 1, sa = 0;
      while (a <= b) { var m = (a + b) >> 1; if (starts[m] <= idx) { sa = m; a = m + 1; } else { b = m - 1; } }
      var ea = sa, a2 = sa, b2 = starts.length - 1;
      while (a2 <= b2) { var m2 = (a2 + b2) >> 1; if (starts[m2] < end) { ea = m2; a2 = m2 + 1; } else { b2 = m2 - 1; } }
      try {
        var range = document.createRange();
        range.setStart(nodes[sa], idx - starts[sa]);
        range.setEnd(nodes[ea], end - starts[ea]);
        out.push(range);
      } catch (_) {}
      from = idx + Math.max(1, q.length);
    }
    return out;
  }

  function applyFindHighlights() {
    if (typeof CSS === 'undefined' || !CSS.highlights || typeof Highlight === 'undefined') return;
    try {
      CSS.highlights.delete('oni-find');
      CSS.highlights.delete('oni-find-current');
      if (!findRanges.length) return;
      var all = new Highlight();
      for (var i = 0; i < findRanges.length; i++) all.add(findRanges[i]);
      CSS.highlights.set('oni-find', all);
      if (findRanges[findIndex]) {
        var cur = new Highlight();
        cur.add(findRanges[findIndex]);
        CSS.highlights.set('oni-find-current', cur);
      }
    } catch (_) {}
  }

  function scrollToCurrentMatch() {
    var r = findRanges[findIndex];
    if (!r) return;
    var node = r.startContainer;
    var el = node && node.nodeType === 1 ? node : (node ? node.parentElement : null);
    if (el && el.scrollIntoView) {
      try { el.scrollIntoView({ block: 'center', inline: 'nearest' }); } catch (_) {}
    }
  }

  function updateFindCount() {
    if (!findCount) return;
    findCount.textContent = findRanges.length ? (findIndex + 1) + '/' + findRanges.length : '0/0';
  }

  function getFindState() {
    return { open: findOpen, query: findQuery, count: findRanges.length, index: findIndex };
  }

  function runFind(query) {
    findQuery = String(query || '');
    findRanges = findMatches(findQuery);
    findIndex = 0;
    applyFindHighlights();
    scrollToCurrentMatch();
    updateFindCount();
    return getFindState();
  }

  function stepFind(delta) {
    if (!findRanges.length) return getFindState();
    var len = findRanges.length;
    findIndex = ((findIndex + delta) % len + len) % len;
    applyFindHighlights();
    scrollToCurrentMatch();
    updateFindCount();
    return getFindState();
  }

  function openFind(initial) {
    ensureHighlightStyle();
    if (!ensureFindBar()) return getFindState();
    findOpen = true;
    findBar.hidden = false;
    if (initial !== undefined && initial !== null) findInput.value = String(initial);
    runFind(findInput.value);
    try { findInput.focus(); findInput.select(); } catch (_) {}
    return getFindState();
  }

  function closeFind() {
    findOpen = false;
    if (findBar) findBar.hidden = true;
    findRanges = [];
    findIndex = 0;
    findQuery = '';
    applyFindHighlights();
    if (findInput) { try { findInput.blur(); } catch (_) {} }
    return getFindState();
  }

  window.__oniFind = {
    open: function (q) { return openFind(q); },
    close: function () { return closeFind(); },
    next: function () { return stepFind(1); },
    prev: function () { return stepFind(-1); },
    state: function () { return getFindState(); }
  };

  /* ---------- atalhos ---------- */
  window.addEventListener('keydown', function (e) {
    var k = (e.key || '').toLowerCase();
    if (e.ctrlKey && !e.altKey && !e.metaKey) {
      if (k === 'f') {
        e.preventDefault(); e.stopPropagation();
        openFind();
        return;
      }
      var action = null;
      if (k === 'l') action = 'focusOmnibox';
      else if (k === 't') action = 'newTab';
      else if (k === 'w') action = 'closeTab';
      else if (k === 'r') action = 'reload';
      else if (k === 'tab') action = e.shiftKey ? 'prevTab' : 'nextTab';
      else if (k === '+' || k === '=' || e.code === 'NumpadAdd') action = 'zoomIn';
      else if (k === '-' || k === '_' || e.code === 'NumpadSubtract') action = 'zoomOut';
      else if (k === '0' || e.code === 'Numpad0') action = 'zoomReset';
      if (!action) return;
      e.preventDefault();
      e.stopPropagation();
      post({ type: 'shortcut', action: action });
      return;
    }
    if (findOpen) {
      if (k === 'escape' || k === 'esc') {
        e.preventDefault(); e.stopPropagation();
        closeFind();
        return;
      }
      if (k === 'enter') {
        e.preventDefault(); e.stopPropagation();
        stepFind(e.shiftKey ? -1 : 1);
        return;
      }
      if (k === 'f3') {
        e.preventDefault(); e.stopPropagation();
        stepFind(e.shiftKey ? -1 : 1);
      }
    }
  }, true);
})();
"#;

struct Tab {
    id: u64,
    title: String,
    url: String,
    loading: bool,
    zoom: f64,
    webview: WebView,
}

/// Contexto de aba `.onion` que só sai depois de confirmação explícita do
/// usuário no painel ("Enviar mesmo assim"). Guarda o retrato da aba no
/// momento em que o aviso apareceu, não o que estiver ativo depois.
struct PendingOnionSend {
    url: String,
    with_context: bool,
    prompt: String,
    context: PageContext,
}

/// Estado do laço de tool calling de uma resposta em andamento.
struct AiToolLoop {
    /// Conversa completa enviada ao provedor (system + histórico + usuário +
    /// mensagens assistant/tool desta rodada).
    messages: Vec<Message>,
    /// Rodadas de ferramentas já concluídas nesta resposta.
    rounds: u32,
    /// Chamadas pedidas pelo modelo ainda não processadas.
    queue: VecDeque<ToolCall>,
    /// Chamada aguardando confirmação explícita do usuário.
    awaiting_confirm: Option<ToolCall>,
    /// Chamada assíncrona em execução (eval da página ou captura de tela).
    executing: Option<ToolCall>,
}

/// Captura de tela pendente para o contexto multimodal.
struct AiContextCapture {
    token: u64,
    prompt: String,
    context: PageContext,
}

/// Erro exibido quando falta chave de API para o provedor ativo.
const AI_ERR_NO_KEY: &str = "Salve a chave de API do provedor no cofre antes de enviar.";

/// Roteiro do modo `--smoke`: chrome IPC -> example.com carrega -> nova aba ->
/// fecha aba -> URL `javascript:` bloqueada pela policy -> `.onion` abre o
/// prompt do Tor -> cancelar não navega -> carregar mostra progresso -> cancelar
/// para o motor.
pub struct Smoke {
    pub started: Instant,
    pub phase: u8,
    pub phase_since: Instant,
    pub saw_chrome_ipc: bool,
    pub saw_load_finished: bool,
    pub saw_version_load: bool,
    pub saw_tor_page_load: bool,
    pub saw_history_load: bool,
    pub saw_downloads_load: bool,
    pub saw_permissions_load: bool,
    pub saw_adblock_load: bool,
    pub saw_settings_load: bool,
    pub saw_error_load: bool,
    pub last_eval: Option<(String, String)>,
}

impl Smoke {
    pub fn new() -> Self {
        let now = Instant::now();
        Self {
            started: now,
            phase: 0,
            phase_since: now,
            saw_chrome_ipc: false,
            saw_load_finished: false,
            saw_version_load: false,
            saw_tor_page_load: false,
            saw_history_load: false,
            saw_downloads_load: false,
            saw_permissions_load: false,
            saw_adblock_load: false,
            saw_settings_load: false,
            saw_error_load: false,
            last_eval: None,
        }
    }
}

/// Servidor SSE falso em `127.0.0.1` usado só pelo `--smoke` para exercitar o
/// streaming do painel de IA (OpenAI/DeepSeek compatível) sem sair da máquina.
struct SmokeAiMock {
    port: u16,
    requests: Arc<Mutex<Vec<String>>>,
}

impl SmokeAiMock {
    fn start() -> Option<Self> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").ok()?;
        let port = listener.local_addr().ok()?.port();
        let requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = requests.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else {
                    continue;
                };
                let sink = sink.clone();
                std::thread::spawn(move || {
                    use std::io::{Read, Write};
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut buf: Vec<u8> = Vec::new();
                    let mut chunk = [0u8; 2048];
                    let mut header_end = None;
                    while header_end.is_none() && buf.len() < 128 * 1024 {
                        match stream.read(&mut chunk) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                        header_end = buf.windows(4).position(|w| w == b"\r\n\r\n");
                    }
                    let Some(end) = header_end else {
                        return;
                    };
                    let header_text = String::from_utf8_lossy(&buf[..end]).to_string();
                    let content_length = header_text
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            if name.trim().eq_ignore_ascii_case("content-length") {
                                value.trim().parse::<usize>().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    let body_start = end + 4;
                    while buf.len() < body_start + content_length && buf.len() < 1024 * 1024 {
                        match stream.read(&mut chunk) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let body_end = (body_start + content_length).min(buf.len());
                    let body =
                        String::from_utf8_lossy(&buf[body_start..body_end]).to_string();
                    if let Ok(mut guard) = sink.lock() {
                        guard.push(body.clone());
                    }
                    let sse = |value: serde_json::Value| format!("data: {value}\n\n");
                    let done_stop = format!(
                        "{}{}",
                        sse(serde_json::json!({"choices":[{"delta":{},"finish_reason":"stop"}]})),
                        "data: [DONE]\n\n"
                    );
                    let sse_body = if body.contains("tool-test") {
                        let has_result = body.contains("\"role\":\"tool\"");
                        if !has_result {
                            format!(
                                "{}{}data: [DONE]\n\n",
                                sse(serde_json::json!({"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_read","type":"function","function":{"name":"read_page","arguments":"{}"}}]}}]})),
                                sse(serde_json::json!({"choices":[{"delta":{},"finish_reason":"tool_calls"}]})),
                            )
                        } else if body.contains("call_confirm2") {
                            format!(
                                "{}{}{}",
                                sse(serde_json::json!({"choices":[{"delta":{"content":"Ferramentas"}}]})),
                                sse(serde_json::json!({"choices":[{"delta":{"content":" ok"}}]})),
                                done_stop,
                            )
                        } else if body.contains("call_confirm") {
                            format!(
                                "{}{}data: [DONE]\n\n",
                                sse(serde_json::json!({"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_confirm2","type":"function","function":{"name":"navigate","arguments":"{\"url\":\"ftp://blocked.example/\"}"}}]}}]})),
                                sse(serde_json::json!({"choices":[{"delta":{},"finish_reason":"tool_calls"}]})),
                            )
                        } else {
                            format!(
                                "{}{}data: [DONE]\n\n",
                                sse(serde_json::json!({"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_confirm","type":"function","function":{"name":"click","arguments":"{\"selector\":\"#https-only\"}"}}]}}]})),
                                sse(serde_json::json!({"choices":[{"delta":{},"finish_reason":"tool_calls"}]})),
                            )
                        }
                    } else {
                        format!(
                            "{}{}{}",
                            sse(serde_json::json!({"choices":[{"delta":{"content":"Ola"}}]})),
                            sse(serde_json::json!({"choices":[{"delta":{"content":" do oni"}}]})),
                            done_stop,
                        )
                    };
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n{sse_body}"
                    );
                    let _ = stream.write_all(response.as_bytes());
                    let _ = stream.flush();
                });
            }
        });
        Some(Self { port, requests })
    }

    fn request_count(&self) -> usize {
        self.requests.lock().map(|guard| guard.len()).unwrap_or(0)
    }

    fn last_request(&self) -> Option<String> {
        self.requests.lock().ok().and_then(|guard| guard.last().cloned())
    }
}

/// O callback do `evaluate_script_with_callback` entrega o resultado como JSON;
/// quando o script faz `JSON.stringify(x)`, vem uma string JSON dentro de outra.
fn eval_json(raw: &str) -> Result<serde_json::Value, String> {
    let outer: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| format!("resultado inválido ({e}): {raw}"))?;
    match outer {
        serde_json::Value::String(inner) => serde_json::from_str(&inner)
            .map_err(|e| format!("estado inválido ({e}): {inner}")),
        other => Ok(other),
    }
}

/// Confere `{tabs, activeTabId}` do estado do chrome serializado pelo `getState()`.
fn check_state(
    raw: &str,
    expected_tabs: usize,
    expected_active: u64,
    url_prefix: Option<&str>,
) -> Result<(), String> {
    let value = eval_json(raw)?;
    let tabs = value
        .get("tabs")
        .and_then(|t| t.as_array())
        .ok_or_else(|| format!("estado sem tabs: {raw}"))?;
    if tabs.len() != expected_tabs {
        return Err(format!(
            "esperava {expected_tabs} abas, veio {}: {raw}",
            tabs.len()
        ));
    }
    let active = value.get("activeTabId").and_then(|v| v.as_u64());
    if active != Some(expected_active) {
        return Err(format!(
            "esperava aba ativa {expected_active}, veio {active:?}: {raw}"
        ));
    }
    if let Some(prefix) = url_prefix {
        let active_tab = tabs
            .iter()
            .find(|t| t.get("id").and_then(|v| v.as_u64()) == Some(expected_active))
            .ok_or_else(|| format!("aba ativa {expected_active} não encontrada: {raw}"))?;
        let url = active_tab.get("url").and_then(|v| v.as_str()).unwrap_or("");
        if !url.starts_with(prefix) {
            return Err(format!("esperava URL {prefix}* na aba ativa, veio {url:?}"));
        }
    }
    Ok(())
}

/// Handshake SOCKS5 mínimo (sem auth, CONNECT por domínio) usado pelo `--smoke`
/// para conferir o bloqueio do adblock direto no proxy local, sem tocar a rede.
fn smoke_socks_connect(port: u16, host: &str, target_port: u16) -> std::io::Result<u8> {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    stream.write_all(&[0x05, 0x01, 0x00])?;
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting)?;
    if greeting != [0x05, 0x00] {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("saudação SOCKS5 inesperada: {greeting:?}"),
        ));
    }
    let host_bytes = host.as_bytes();
    if host_bytes.is_empty() || host_bytes.len() > 255 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "host inválido para CONNECT",
        ));
    }
    let mut request = Vec::with_capacity(7 + host_bytes.len());
    request.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8]);
    request.extend_from_slice(host_bytes);
    request.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&request)?;
    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply)?;
    if reply[0] != 0x05 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("resposta SOCKS5 inesperada: {reply:?}"),
        ));
    }
    Ok(reply[1])
}

pub struct App {
    window: Window,
    data_dir: PathBuf,
    chrome: WebView,
    web_context: WebContext,
    tabs: Vec<Tab>,
    active: Option<u64>,
    next_id: u64,
    history: Option<HistoryStore>,
    status: String,
    proxy: EventLoopProxy<UserEvent>,
    width: f64,
    height: f64,
    smoke: Option<Smoke>,
    config: ConfigStore,
    netd: Option<Netd>,
    netd_handle: NetdHandle,
    proxy_port: u16,
    tor_state: TorState,
    pending_nav: Option<PendingNav>,
    dialog: Option<WebView>,
    dialog_mode: DialogMode,
    dialog_host: String,
    tor_dont_ask: bool,
    tor_ready_flag: Arc<AtomicBool>,
    route_all_flag: Arc<AtomicBool>,
    trim_referrer_flag: Arc<AtomicBool>,
    deny_permissions_flag: Arc<AtomicBool>,
    about_state: Arc<Mutex<AboutState>>,
    about_history: Vec<HistoryRow>,
    downloads: Vec<DownloadRow>,
    downloads_dir: PathBuf,
    permissions: Arc<Mutex<PermissionStore>>,
    ai_panel: Option<WebView>,
    ai_open: bool,
    ai_store: AiStore,
    ai_messages: Vec<StoredAiMessage>,
    ai_history_loaded: bool,
    ai_busy: bool,
    ai_gen: u64,
    ai_cancel: Arc<AtomicBool>,
    ai_stream_text: String,
    ai_error: String,
    ai_status: String,
    ai_pending_onion: Option<PendingOnionSend>,
    ai_pending_send: Option<(String, bool)>,
    ai_tool_loop: Option<AiToolLoop>,
    ai_tool_prompt: Option<AiToolPromptView>,
    ai_context_capture: Option<AiContextCapture>,
    ai_shot_token: u64,
    ai_ready: bool,
    ai_mock: Option<SmokeAiMock>,
    tab_logs: HashMap<u64, VecDeque<LogEntry>>,
}

fn rect(x: f64, y: f64, width: f64, height: f64) -> Rect {
    Rect {
        position: LogicalPosition::new(x, y).into(),
        size: LogicalSize::new(width.max(1.0), height.max(1.0)).into(),
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Título exibido na aba: título do documento ou, enquanto não chega, o host da URL.
fn tab_title(tab: &Tab) -> String {
    let title = tab.title.trim();
    if !title.is_empty() {
        return title.to_string();
    }
    if tab.url.is_empty() || tab.url == "about:blank" {
        return "Nova aba".to_string();
    }
    Url::parse(&tab.url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.trim_start_matches("www.").to_string()))
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| tab.url.clone())
}

impl App {
    pub fn new(
        window: Window,
        proxy: EventLoopProxy<UserEvent>,
        data_dir: PathBuf,
        initial_url: String,
        smoke: Option<Smoke>,
    ) -> Result<Self, String> {
        let scale = window.scale_factor();
        let logical = window.inner_size().to_logical::<f64>(scale);
        let width = logical.width.max(1.0);
        let height = logical.height.max(1.0);

        std::fs::create_dir_all(&data_dir).map_err(|e| format!("data dir: {e}"))?;
        let config = ConfigStore::open(data_dir.join("config.json"))
            .map_err(|e| format!("configurações: {e}"))?;
        let settings = config.settings().clone();

        let route_all = settings.tor.route_clearnet_via_tor;
        let (start_url, startup_tor_url) = match normalize_browser_input(&initial_url) {
            NavDecision::Navigate(url) => {
                let needs = needs_tor(is_onion_url(&url), route_all, is_clearnet_http(&url));
                if needs {
                    (START_URL.to_string(), Some(url))
                } else {
                    (url, None)
                }
            }
            NavDecision::Blocked(_) => (START_URL.to_string(), None),
        };

        // Proxy local sempre primeiro: sem `oni-netd` o navegador não inicia (fail-closed).
        let event_proxy = proxy.clone();
        let netd = Netd::start(
            NetdBuilder::new(&data_dir)
                .route_clearnet_via_tor(route_all)
                .https_only(settings.privacy.https_only)
                .adblock_enabled(settings.adblock.enabled)
                .adblock_allowlist(settings.adblock.allowlist.clone())
                .on_event(move |ev| {
                    let event = match ev {
                        NetdEvent::TorState(state) => UserEvent::TorState(state),
                        NetdEvent::AdblockUpdateStarted => UserEvent::AdblockUpdateStarted,
                        NetdEvent::AdblockUpdateFinished(report) => {
                            UserEvent::AdblockUpdateFinished(report)
                        }
                    };
                    let _ = event_proxy.send_event(event);
                }),
        )
        .map_err(|e| format!("oni-netd: {e}"))?;
        let netd_handle = netd.handle();
        let proxy_port = netd.socks_port();

        let profile_dir = data_dir.join("profile");
        std::fs::create_dir_all(&profile_dir).map_err(|e| format!("profile dir: {e}"))?;
        let mut web_context = WebContext::new(Some(profile_dir));

        let chrome_args = browser_args(proxy_port, &settings);
        let deny_permissions = settings.privacy.deny_device_permissions;
        let chrome_proxy = proxy.clone();
        let chrome = WebViewBuilder::new_with_web_context(&mut web_context)
            .with_html(include_str!("../ui/chrome.html"))
            .with_additional_browser_args(chrome_args)
            .with_permission_handler(move |kind| permission_response(deny_permissions, kind))
            .with_new_window_req_handler(|_url, _features| NewWindowResponse::Deny)
            .with_devtools(cfg!(debug_assertions))
            .with_ipc_handler(move |req: Request<String>| {
                let source = req.uri().to_string();
                if req.body().len() <= MAX_CHROME_IPC_BYTES && chrome_ipc_source_ok(&source) {
                    let _ = chrome_proxy.send_event(UserEvent::ChromeMsg(req.body().clone()));
                } else {
                    eprintln!("[oni] ipc do chrome rejeitado (origem {source} ou tamanho)");
                }
            })
            .with_bounds(rect(0.0, 0.0, width, CHROME_HEIGHT))
            .build_as_child(&window)
            .map_err(|e| format!("chrome webview: {e}"))?;

        let history = HistoryStore::open(data_dir.join("history.jsonl")).ok();
        let about_history: Vec<HistoryRow> = history
            .as_ref()
            .and_then(|store| store.entries().ok())
            .map(|entries| {
                entries
                    .into_iter()
                    .rev()
                    .take(ABOUT_HISTORY_CAP)
                    .map(|entry| HistoryRow {
                        title: entry.title,
                        url: entry.url,
                        visited_at_ms: entry.visited_at_ms,
                    })
                    .collect()
            })
            .unwrap_or_default();
        let downloads_dir = data_dir.join(DOWNLOADS_DIR_NAME);
        if let Err(err) = std::fs::create_dir_all(&downloads_dir) {
            eprintln!("[oni] falha ao criar pasta de downloads: {err}");
        }
        let permissions_store = PermissionStore::open(data_dir.join("permissions.json"))
            .unwrap_or_else(|err| {
                eprintln!("[oni] permissões: {err}");
                PermissionStore::new(data_dir.join("permissions.json"))
            });
        let about_permissions: Vec<PermissionRow> = permissions_store
            .rules()
            .into_iter()
            .map(|rule| PermissionRow {
                host: rule.host,
                kind: rule.kind,
                allowed: rule.allowed,
            })
            .collect();
        let profile_summary = data::profile_summary(&data_dir);
        let about_state = Arc::new(Mutex::new(AboutState {
            version: VERSION.to_string(),
            tor: TorStateView::Off,
            proxy_port: Some(proxy_port),
            route_all,
            disable_quic: settings.privacy.disable_quic,
            disable_webrtc: settings.privacy.disable_webrtc,
            deny_device_permissions: settings.privacy.deny_device_permissions,
            https_only: settings.privacy.https_only,
            block_third_party_cookies: settings.privacy.block_third_party_cookies,
            trim_referrer: settings.privacy.trim_referrer,
            history: about_history.clone(),
            downloads: Vec::new(),
            permissions: about_permissions,
            adblock_enabled: settings.adblock.enabled,
            adblock_stats: AdblockStatsView::default(),
            adblock_allowlist: settings.adblock.allowlist.clone(),
            adblock_sources: Vec::new(),
            adblock_update_status: None,
            adblock_update_ok: None,
            adblock_last_error: None,
            retention_history_days: settings.data.history_days,
            retention_captures_days: settings.data.captures_days,
            retention_reports_days: settings.data.reports_days,
            findings_total: profile_summary.findings_total,
            findings_critico: profile_summary.findings_critico,
            backup_exists: profile_summary.backup_exists,
            backup_size_bytes: profile_summary.backup_size_bytes,
            data_status: None,
            data_ok: None,
        }));

        let ai_mock = if smoke.is_some() {
            SmokeAiMock::start()
        } else {
            None
        };

        let mut app = Self {
            window,
            data_dir: data_dir.clone(),
            chrome,
            web_context,
            tabs: Vec::new(),
            active: None,
            next_id: 1,
            history,
            status: String::new(),
            proxy: proxy.clone(),
            width,
            height,
            smoke,
            config,
            netd: Some(netd),
            netd_handle,
            proxy_port,
            tor_state: TorState::Off,
            pending_nav: None,
            dialog: None,
            dialog_mode: DialogMode::Hidden,
            dialog_host: String::new(),
            tor_dont_ask: false,
            tor_ready_flag: Arc::new(AtomicBool::new(false)),
            route_all_flag: Arc::new(AtomicBool::new(route_all)),
            trim_referrer_flag: Arc::new(AtomicBool::new(settings.privacy.trim_referrer)),
            deny_permissions_flag: Arc::new(AtomicBool::new(
                settings.privacy.deny_device_permissions,
            )),
            about_state,
            about_history,
            downloads: Vec::new(),
            downloads_dir,
            permissions: Arc::new(Mutex::new(permissions_store)),
            ai_panel: None,
            ai_open: false,
            ai_store: AiStore::new(data_dir.join("vault")),
            ai_messages: Vec::new(),
            ai_history_loaded: false,
            ai_busy: false,
            ai_gen: 0,
            ai_cancel: Arc::new(AtomicBool::new(false)),
            ai_stream_text: String::new(),
            ai_error: String::new(),
            ai_status: String::new(),
            ai_pending_onion: None,
            ai_pending_send: None,
            ai_tool_loop: None,
            ai_tool_prompt: None,
            ai_context_capture: None,
            ai_shot_token: 0,
            ai_ready: false,
            ai_mock,
            tab_logs: HashMap::new(),
        };
        app.sync_about();
        app.open_tab(&start_url, true);
        if let Some(url) = startup_tor_url {
            let _ = proxy.send_event(UserEvent::StartupTor { url });
        }
        Ok(app)
    }

    // ---------------------------------------------------------------- layout

    fn content_rect(&self) -> Rect {
        rect(
            0.0,
            CHROME_HEIGHT,
            self.width,
            (self.height - CHROME_HEIGHT).max(1.0),
        )
    }

    /// O painel de IA fica ancorado à direita, abaixo da barra do chrome.
    fn ai_panel_rect(&self) -> Rect {
        let width = AI_PANEL_WIDTH.min(self.width);
        rect(
            (self.width - width).max(0.0),
            CHROME_HEIGHT,
            width,
            (self.height - CHROME_HEIGHT).max(1.0),
        )
    }

    pub fn on_resized(&mut self) {
        let scale = self.window.scale_factor();
        let logical = self.window.inner_size().to_logical::<f64>(scale);
        self.width = logical.width.max(1.0);
        self.height = logical.height.max(1.0);
        let _ = self
            .chrome
            .set_bounds(rect(0.0, 0.0, self.width, CHROME_HEIGHT.min(self.height)));
        for tab in &self.tabs {
            let _ = tab.webview.set_bounds(self.content_rect());
        }
        if let Some(dialog) = &self.dialog {
            let _ = dialog.set_bounds(self.content_rect());
        }
        if let Some(panel) = &self.ai_panel {
            let _ = panel.set_bounds(self.ai_panel_rect());
        }
    }

    // -------------------------------------------------------------- diálogo

    /// Cria o webview do diálogo nativo do Tor na primeira necessidade.
    fn ensure_dialog(&mut self) -> bool {
        if self.dialog.is_some() {
            return true;
        }
        let proxy = self.proxy.clone();
        let args = browser_args(self.proxy_port, self.config.settings());
        let bounds = self.content_rect();
        let builder = WebViewBuilder::new_with_web_context(&mut self.web_context)
            .with_html(include_str!("../ui/dialog.html"))
            .with_visible(false)
            .with_additional_browser_args(args)
            .with_permission_handler(|kind| permission_response(true, kind))
            .with_new_window_req_handler(|_url, _features| NewWindowResponse::Deny)
            .with_devtools(cfg!(debug_assertions))
            .with_ipc_handler(move |req: Request<String>| {
                let source = req.uri().to_string();
                if req.body().len() <= MAX_DIALOG_IPC_BYTES && dialog_ipc_source_ok(&source) {
                    let _ = proxy.send_event(UserEvent::DialogMsg(req.body().clone()));
                } else {
                    eprintln!("[oni] ipc do diálogo rejeitado (origem {source} ou tamanho)");
                }
            })
            .with_bounds(bounds);
        match builder.build_as_child(&self.window) {
            Ok(webview) => {
                self.dialog = Some(webview);
                true
            }
            Err(err) => {
                eprintln!("[oni] falha ao criar o diálogo do Tor: {err}");
                false
            }
        }
    }

    fn show_tor_prompt(&mut self, host: &str) {
        if !self.ensure_dialog() {
            return;
        }
        self.dialog_mode = DialogMode::Prompt;
        self.dialog_host = host.to_string();
        if let Some(dialog) = &self.dialog {
            let _ = dialog.set_bounds(self.content_rect());
            let _ = dialog.set_visible(true);
            let _ = dialog.evaluate_script(&ipc::dialog_prompt_script(host));
            let _ = dialog.focus();
        }
    }

    fn show_tor_progress(&mut self, host: &str, percent: u8, message: &str) {
        if !self.ensure_dialog() {
            return;
        }
        self.dialog_mode = DialogMode::Progress;
        self.dialog_host = host.to_string();
        if let Some(dialog) = &self.dialog {
            let _ = dialog.set_bounds(self.content_rect());
            let _ = dialog.set_visible(true);
            let _ = dialog.evaluate_script(&ipc::dialog_progress_script(host, percent, message));
            let _ = dialog.focus();
        }
    }

    fn update_tor_progress(&mut self, percent: u8) {
        if self.dialog_mode != DialogMode::Progress {
            return;
        }
        let message = ipc::tor_progress_message(percent);
        if let Some(dialog) = &self.dialog {
            let _ = dialog.evaluate_script(&ipc::dialog_progress_update_script(percent, &message));
        }
    }

    fn show_tor_error(&mut self, host: &str, message: &str) {
        if !self.ensure_dialog() {
            return;
        }
        self.dialog_mode = DialogMode::Error;
        self.dialog_host = host.to_string();
        if let Some(dialog) = &self.dialog {
            let _ = dialog.set_bounds(self.content_rect());
            let _ = dialog.set_visible(true);
            let _ = dialog.evaluate_script(&ipc::dialog_error_script(host, message));
            let _ = dialog.focus();
        }
    }

    fn hide_dialog(&mut self) {
        self.dialog_mode = DialogMode::Hidden;
        if let Some(dialog) = &self.dialog {
            let _ = dialog.evaluate_script(ipc::DIALOG_HIDE_SCRIPT);
            let _ = dialog.set_visible(false);
        }
        if let Some(tab) = self.tabs.iter().find(|t| Some(t.id) == self.active) {
            let _ = tab.webview.focus();
        }
    }

    // ------------------------------------------------------------ painel IA

    /// Cria o webview do painel lateral de IA na primeira necessidade.
    /// HTML embutido com CSP restritiva; o IPC do painel só fala com o host.
    fn ensure_ai_panel(&mut self) -> bool {
        if self.ai_panel.is_some() {
            return true;
        }
        let proxy = self.proxy.clone();
        let args = browser_args(self.proxy_port, self.config.settings());
        let bounds = self.ai_panel_rect();
        let builder = WebViewBuilder::new_with_web_context(&mut self.web_context)
            .with_html(include_str!("../ui/ai.html"))
            .with_visible(false)
            .with_additional_browser_args(args)
            .with_permission_handler(|kind| permission_response(true, kind))
            .with_new_window_req_handler(|_url, _features| NewWindowResponse::Deny)
            .with_devtools(cfg!(debug_assertions))
            .with_ipc_handler(move |req: Request<String>| {
                let source = req.uri().to_string();
                if req.body().len() <= MAX_AI_IPC_BYTES && ai_ipc_source_ok(&source) {
                    let _ = proxy.send_event(UserEvent::AiMsg(req.body().clone()));
                } else {
                    eprintln!("[oni] ipc da IA rejeitado (origem {source} ou tamanho)");
                }
            })
            .with_bounds(bounds);
        match builder.build_as_child(&self.window) {
            Ok(webview) => {
                self.ai_panel = Some(webview);
                true
            }
            Err(err) => {
                eprintln!("[oni] falha ao criar o painel de IA: {err}");
                false
            }
        }
    }

    fn open_ai_panel(&mut self) {
        if !self.ensure_ai_panel() {
            self.ai_error = "Não foi possível abrir o painel de IA.".to_string();
            self.push_state();
            return;
        }
        self.ai_open = true;
        if let Some(panel) = &self.ai_panel {
            let _ = panel.set_bounds(self.ai_panel_rect());
            let _ = panel.set_visible(true);
            let _ = panel.focus();
        }
        let _ = self.chrome.evaluate_script(&set_ai_open_script(true));
        self.push_ai_state();
        self.push_state();
    }

    fn close_ai_panel(&mut self) {
        self.ai_open = false;
        if let Some(panel) = &self.ai_panel {
            let _ = panel.set_visible(false);
        }
        let _ = self.chrome.evaluate_script(&set_ai_open_script(false));
        if let Some(tab) = self.tabs.iter().find(|t| Some(t.id) == self.active) {
            let _ = tab.webview.focus();
        }
        self.push_state();
    }

    fn toggle_ai_panel(&mut self) {
        if self.ai_open {
            self.close_ai_panel();
        } else {
            self.open_ai_panel();
        }
    }

    // ------------------------------------------------------------ motor Tor

    fn tor_view(&self) -> TorView {
        match &self.tor_state {
            TorState::Off => TorView::Off,
            TorState::Starting { percent } => TorView::Starting(*percent),
            TorState::Ready => TorView::Ready,
            TorState::Error(message) => TorView::Error(message.clone()),
        }
    }

    fn tor_about_view(&self) -> TorStateView {
        match &self.tor_state {
            TorState::Off => TorStateView::Off,
            TorState::Starting { percent } => TorStateView::Starting { percent: *percent },
            TorState::Ready => TorStateView::Ready,
            TorState::Error(message) => TorStateView::Error(message.clone()),
        }
    }

    /// Atualiza o snapshot usado pelo protocolo `oni` (config, Tor, histórico).
    fn sync_about(&mut self) {
        let settings = self.config.settings().clone();
        self.trim_referrer_flag
            .store(settings.privacy.trim_referrer, Ordering::Relaxed);
        self.deny_permissions_flag
            .store(settings.privacy.deny_device_permissions, Ordering::Relaxed);
        let tor = self.tor_about_view();
        let Ok(mut guard) = self.about_state.lock() else {
            return;
        };
        guard.version = VERSION.to_string();
        guard.tor = tor;
        guard.proxy_port = Some(self.proxy_port);
        guard.route_all = settings.tor.route_clearnet_via_tor;
        guard.disable_quic = settings.privacy.disable_quic;
        guard.disable_webrtc = settings.privacy.disable_webrtc;
        guard.deny_device_permissions = settings.privacy.deny_device_permissions;
        guard.https_only = settings.privacy.https_only;
        guard.block_third_party_cookies = settings.privacy.block_third_party_cookies;
        guard.trim_referrer = settings.privacy.trim_referrer;
        guard.history = self.about_history.clone();
        guard.downloads = self.downloads.clone();
        guard.permissions = self
            .permissions
            .lock()
            .map(|store| {
                store
                    .rules()
                    .into_iter()
                    .map(|rule| PermissionRow {
                        host: rule.host,
                        kind: rule.kind,
                        allowed: rule.allowed,
                    })
                    .collect()
            })
            .unwrap_or_default();
        guard.adblock_enabled = self.netd_handle.adblock_enabled();
        guard.adblock_stats = adblock_stats_view(self.netd_handle.adblock_stats());
        guard.adblock_allowlist = self.netd_handle.adblock_allowlist();
        guard.adblock_sources = adblock_source_rows(self.netd_handle.adblock_sources());
        guard.adblock_last_error = self.netd_handle.adblock_last_error();
        if self.netd_handle.adblock_updating() {
            guard.adblock_update_status = Some("Atualizando listas via Tor…".to_string());
            guard.adblock_update_ok = None;
        } else if let Some(report) = self.netd_handle.adblock_last_update() {
            guard.adblock_update_status = Some(report.message);
            guard.adblock_update_ok = Some(report.ok);
        } else {
            guard.adblock_update_status = None;
            guard.adblock_update_ok = None;
        }
        guard.retention_history_days = settings.data.history_days;
        guard.retention_captures_days = settings.data.captures_days;
        guard.retention_reports_days = settings.data.reports_days;
        let summary = data::profile_summary(&self.data_dir);
        guard.findings_total = summary.findings_total;
        guard.findings_critico = summary.findings_critico;
        guard.backup_exists = summary.backup_exists;
        guard.backup_size_bytes = summary.backup_size_bytes;
    }

    /// Reconstrói o instantâneo do histórico exibido nas páginas internas
    /// (mais recente primeiro, limitado a `ABOUT_HISTORY_CAP`).
    fn refresh_about_history(&mut self) {
        self.about_history = self
            .history
            .as_ref()
            .and_then(|store| store.entries().ok())
            .map(|entries| {
                entries
                    .into_iter()
                    .rev()
                    .take(ABOUT_HISTORY_CAP)
                    .map(|entry| HistoryRow {
                        title: entry.title,
                        url: entry.url,
                        visited_at_ms: entry.visited_at_ms,
                    })
                    .collect()
            })
            .unwrap_or_default();
        self.sync_about();
    }

    /// Recarrega a aba ativa se ela for uma página interna (para refletir
    /// mudanças de estado feitas por IPC: Tor, tudo pelo Tor, histórico).
    fn refresh_active_internal(&mut self) {
        let Some(idx) = self.active_index() else {
            return;
        };
        let tab = &self.tabs[idx];
        if !tab.url.starts_with("oni://") {
            return;
        }
        let id = tab.id;
        let url = tab.url.clone();
        self.load_in_tab(id, &url);
    }

    /// Sobe o motor Tor (se ainda não estiver pronto/subindo) e mostra o progresso.
    fn start_tor(&mut self) {
        if matches!(self.tor_state, TorState::Ready | TorState::Starting { .. }) {
            return;
        }
        self.tor_state = TorState::Starting { percent: 0 };
        self.tor_ready_flag.store(false, Ordering::Relaxed);
        self.netd_handle.start_tor();
        let host = self
            .pending_nav
            .as_ref()
            .map(|p| host_of(&p.url))
            .unwrap_or_default();
        let message = ipc::tor_progress_message(0);
        self.sync_about();
        self.refresh_active_internal();
        self.show_tor_progress(&host, 0, &message);
        self.status = message;
        self.push_state();
    }

    fn stop_tor(&mut self) {
        self.netd_handle.stop_tor();
        self.pending_nav = None;
        self.tor_ready_flag.store(false, Ordering::Relaxed);
        self.tor_state = TorState::Off;
        if matches!(self.dialog_mode, DialogMode::Progress | DialogMode::Error) {
            self.hide_dialog();
        }
        self.sync_about();
        self.refresh_active_internal();
        self.status = STATUS_TOR_OFF.to_string();
        self.push_state();
    }

    fn handle_tor_state(&mut self, state: TorState) {
        self.tor_ready_flag.store(matches!(state, TorState::Ready), Ordering::Relaxed);
        self.tor_state = state.clone();
        self.sync_about();
        let pending_host = self.pending_nav.as_ref().map(|p| host_of(&p.url));
        match state {
            TorState::Starting { percent } => {
                let message = ipc::tor_progress_message(percent);
                match &pending_host {
                    Some(host) => {
                        if self.dialog_mode == DialogMode::Progress && self.dialog_host == *host {
                            self.update_tor_progress(percent);
                        } else {
                            self.show_tor_progress(host, percent, &message);
                        }
                    }
                    None => {
                        if self.dialog_mode == DialogMode::Progress {
                            self.update_tor_progress(percent);
                        }
                    }
                }
                self.status = message;
            }
            TorState::Ready => {
                self.status = STATUS_TOR_READY.to_string();
                if let Some(pending) = self.pending_nav.take() {
                    self.hide_dialog();
                    self.dispatch_navigation(pending.target, &pending.url);
                    return;
                }
                if self.dialog_mode == DialogMode::Progress {
                    self.hide_dialog();
                }
                self.refresh_active_internal();
            }
            TorState::Error(message) => {
                let host = match &pending_host {
                    Some(host) => host.clone(),
                    None => self.dialog_host.clone(),
                };
                if pending_host.is_some() || self.dialog_mode == DialogMode::Progress {
                    self.show_tor_error(&host, &message);
                }
                self.status = format!("Falha no motor Tor: {message}");
                self.refresh_active_internal();
            }
            TorState::Off => {
                self.pending_nav = None;
                if matches!(self.dialog_mode, DialogMode::Progress | DialogMode::Error) {
                    self.hide_dialog();
                }
                self.status = STATUS_TOR_OFF.to_string();
                self.refresh_active_internal();
            }
        }
        self.push_state();
    }

    // ----------------------------------------------------------- tab creation

    fn build_tab(&mut self, id: u64, url: &str) -> Option<WebView> {
        let proxy = self.proxy.clone();
        let p_ipc = proxy.clone();
        let p_nav = proxy.clone();
        let p_new = proxy.clone();
        let p_title = proxy.clone();
        let p_load = proxy.clone();
        let p_dl_start = proxy.clone();
        let p_dl_done = proxy.clone();
        let bounds = self.content_rect();
        let args = browser_args(self.proxy_port, self.config.settings());
        let tor_ready_flag = self.tor_ready_flag.clone();
        let route_all_flag = self.route_all_flag.clone();
        let trim_referrer_flag = self.trim_referrer_flag.clone();
        let deny_permissions_flag = self.deny_permissions_flag.clone();
        let about_protocol = self.about_state.clone();
        let downloads_dir = self.downloads_dir.clone();
        let load_url = loadable_url(url);

        let builder = WebViewBuilder::new_with_web_context(&mut self.web_context)
            .with_url(load_url.as_str())
            .with_visible(false)
            .with_additional_browser_args(args)
            .with_custom_protocol("oni".to_string(), move |_id, request| {
                let uri = request.uri().to_string();
                internal_protocol_response(&uri, &about_protocol)
            })
            .with_download_started_handler(move |target_url, path| {
                let suggested = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "download".to_string());
                let (filename, final_path) = download_destination(&downloads_dir, &suggested);
                *path = final_path.clone();
                let _ = p_dl_start.send_event(UserEvent::DownloadStarted {
                    url: target_url,
                    filename,
                    path: final_path.to_string_lossy().into_owned(),
                });
                true
            })
            .with_download_completed_handler(move |target_url, path, success| {
                let filename = path
                    .as_ref()
                    .and_then(|p| p.file_name())
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let _ = p_dl_done.send_event(UserEvent::DownloadCompleted {
                    url: target_url,
                    filename,
                    success,
                });
            })
            .with_initialization_script(CONTENT_INIT_SCRIPT)
            .with_ipc_handler(move |req: Request<String>| {
                let source = req.uri().to_string();
                if req.body().len() <= MAX_CONTENT_IPC_BYTES && content_ipc_source_ok(&source) {
                    let _ = p_ipc.send_event(UserEvent::ContentMsg {
                        tab_id: id,
                        body: req.body().clone(),
                    });
                }
            })
            .with_navigation_handler(move |target: String| {
                // Páginas internas (`oni://` ou workaround `http://oni.*`) são
                // locais: nunca exigem Tor nem passam pela rede.
                if let Some(canonical) = oni_about::canonicalize(&target) {
                    let _ = p_nav.send_event(UserEvent::Navigating {
                        tab_id: id,
                        url: canonical,
                    });
                    return true;
                }
                let onion = is_onion_url(&target);
                let http = is_clearnet_http(&target);
                let route_all = route_all_flag.load(Ordering::Relaxed);
                let tor_ready = tor_ready_flag.load(Ordering::Relaxed);
                let needs = needs_tor(onion, route_all, http);
                if needs {
                    if tor_ready && is_navigation_allowed(&target) {
                        let _ = p_nav.send_event(UserEvent::Navigating {
                            tab_id: id,
                            url: target,
                        });
                        true
                    } else {
                        // Nada sai para a rede: a navegação é cancelada e o
                        // host decide entre prompt, progresso ou recusa.
                        let _ = p_nav.send_event(UserEvent::TorRequired {
                            tab_id: id,
                            url: target,
                        });
                        false
                    }
                } else if is_navigation_allowed(&target) {
                    let _ = p_nav.send_event(UserEvent::Navigating {
                        tab_id: id,
                        url: target,
                    });
                    true
                } else {
                    eprintln!("[oni] navegação bloqueada: {target}");
                    false
                }
            })
            .with_new_window_req_handler(move |target: String, _features| {
                let _ = p_new.send_event(UserEvent::NewWindow { url: target });
                NewWindowResponse::Deny
            })
            .with_document_title_changed_handler(move |title: String| {
                let _ = p_title.send_event(UserEvent::Title {
                    tab_id: id,
                    title,
                });
            })
            .with_on_page_load_handler(move |event: PageLoadEvent, target: String| {
                let phase = match event {
                    PageLoadEvent::Started => LoadPhase::Started,
                    PageLoadEvent::Finished => LoadPhase::Finished,
                };
                let _ = p_load.send_event(UserEvent::PageLoad {
                    tab_id: id,
                    phase,
                    url: target,
                });
            })
            .with_bounds(bounds);

        match builder.build_as_child(&self.window) {
            Ok(webview) => {
                attach_tab_hooks(
                    &webview,
                    id,
                    self.proxy.clone(),
                    self.permissions.clone(),
                    deny_permissions_flag,
                    trim_referrer_flag,
                );
                Some(webview)
            }
            Err(err) => {
                eprintln!("[oni] falha ao criar webview da aba: {err}");
                None
            }
        }
    }

    fn open_tab(&mut self, url: &str, activate: bool) {
        let id = self.next_id;
        self.next_id += 1;
        let Some(webview) = self.build_tab(id, url) else {
            self.status = "Falha ao abrir aba".to_string();
            self.push_state();
            return;
        };
        self.tabs.push(Tab {
            id,
            title: String::new(),
            url: canonical_tab_url(url),
            loading: true,
            zoom: DEFAULT_ZOOM,
            webview,
        });
        if activate {
            self.activate_internal(id, false);
        }
        self.push_state();
    }

    fn activate_internal(&mut self, id: u64, push: bool) {
        if Some(id) == self.active {
            if let Some(tab) = self.tabs.iter().find(|t| t.id == id) {
                let _ = tab.webview.focus();
            }
            if push {
                self.push_state();
            }
            return;
        }
        if let Some(prev) = self.active {
            if let Some(tab) = self.tabs.iter().find(|t| t.id == prev) {
                let _ = tab.webview.set_visible(false);
            }
        }
        self.active = Some(id);
        self.status.clear();
        let bounds = self.content_rect();
        if let Some(tab) = self.tabs.iter().find(|t| t.id == id) {
            let _ = tab.webview.set_bounds(bounds);
            let _ = tab.webview.set_visible(true);
            let _ = tab.webview.focus();
        }
        if push {
            self.push_state();
        }
    }

    fn close_tab(&mut self, id: u64) {
        let Some(pos) = self.tabs.iter().position(|t| t.id == id) else {
            return;
        };
        let was_active = Some(id) == self.active;
        let removed = self.tabs.remove(pos);
        drop(removed);
        self.tab_logs.remove(&id);

        if self.tabs.is_empty() {
            self.active = None;
            self.open_tab(START_URL, true);
            return;
        }
        if was_active {
            let new_pos = pos.min(self.tabs.len() - 1);
            let next_id = self.tabs[new_pos].id;
            self.active = None;
            self.activate_internal(next_id, false);
        }
        self.push_state();
    }

    fn cycle_tab(&mut self, delta: i32) {
        let Some(active) = self.active else { return };
        let Some(pos) = self.tabs.iter().position(|t| t.id == active) else {
            return;
        };
        let len = self.tabs.len() as i32;
        if len < 2 {
            return;
        }
        let next = ((pos as i32 + delta) % len + len) % len;
        let id = self.tabs[next as usize].id;
        self.activate_internal(id, true);
    }

    // -------------------------------------------------------------- navigation

    fn active_index(&self) -> Option<usize> {
        let id = self.active?;
        self.tabs.iter().position(|t| t.id == id)
    }

    /// Ponto único de decisão: clearnet direta segue; `.onion` (ou clearnet
    /// com "tudo pelo Tor") exige motor pronto, senão pergunta ou enfileira.
    fn request_navigation(&mut self, target: NavTarget, url: String) {
        if let Some(canonical) = oni_about::canonicalize(&url) {
            self.dispatch_navigation(target, &canonical);
            return;
        }
        let needs = needs_tor(
            is_onion_url(&url),
            self.route_all_flag.load(Ordering::Relaxed),
            is_clearnet_http(&url),
        );
        if !needs {
            self.dispatch_navigation(target, &url);
            return;
        }
        if matches!(self.tor_state, TorState::Ready) {
            self.status.clear();
            self.dispatch_navigation(target, &url);
            return;
        }
        let host = host_of(&url);
        self.pending_nav = Some(PendingNav { target, url });
        if self.tor_dont_ask {
            self.start_tor();
            return;
        }
        match self.tor_state.clone() {
            TorState::Starting { percent } => {
                let message = ipc::tor_progress_message(percent);
                self.show_tor_progress(&host, percent, &message);
                self.status = message;
            }
            TorState::Error(message) => {
                self.show_tor_error(&host, &message);
                self.status = format!("Falha no motor Tor: {message}");
            }
            _ => {
                self.show_tor_prompt(&host);
                self.status.clear();
            }
        }
        self.push_state();
    }

    fn dispatch_navigation(&mut self, target: NavTarget, url: &str) {
        match target {
            NavTarget::Active => self.navigate_active(url),
            NavTarget::Tab(id) => {
                if self.tabs.iter().any(|t| t.id == id) {
                    self.load_in_tab(id, url);
                } else {
                    self.navigate_active(url);
                }
            }
            NavTarget::NewTab => self.open_tab(url, true),
        }
    }

    fn load_in_tab(&mut self, id: u64, url: &str) {
        if Some(id) != self.active {
            self.activate_internal(id, false);
        }
        self.status.clear();
        // Página interna: sincroniza o snapshot antes do request ao protocolo
        // `oni` (o handler lê `about_state` direto, sem esperar UserEvent).
        if url.starts_with("oni://") {
            self.sync_about();
        }
        if let Some(idx) = self.active_index() {
            let tab = &mut self.tabs[idx];
            let load_target = loadable_url(url);
            tab.loading = true;
            tab.url = canonical_tab_url(url);
            tab.title.clear();
            let _ = tab.webview.load_url(&load_target);
            let _ = tab.webview.focus();
        }
        let _ = self
            .chrome
            .evaluate_script("if (document.activeElement) document.activeElement.blur();");
        self.push_state();
    }

    fn navigate_active(&mut self, url: &str) {
        let Some(idx) = self.active_index() else {
            self.open_tab(url, true);
            return;
        };
        let id = self.tabs[idx].id;
        self.load_in_tab(id, url);
    }

    fn reload_active(&mut self) {
        if let Some(idx) = self.active_index() {
            if self.tabs[idx].url.starts_with("oni://") {
                self.sync_about();
            }
            let tab = &mut self.tabs[idx];
            tab.loading = true;
            let _ = tab.webview.reload();
            self.push_state();
        }
    }

    fn stop_active(&mut self) {
        if let Some(idx) = self.active_index() {
            let tab = &mut self.tabs[idx];
            let _ = tab.webview.evaluate_script("window.stop();");
            tab.loading = false;
            self.push_state();
        }
    }

    // ------------------------------------------------------------------ IPC

    fn handle_chrome_message(&mut self, body: &str) {
        let Some(request) = ipc::parse_chrome_request(body) else {
            return;
        };
        match request {
            ChromeRequest::Navigate(raw) => {
                if let Some(smoke) = self.smoke.as_mut() {
                    smoke.saw_chrome_ipc = true;
                }
                match normalize_browser_input(&raw) {
                    NavDecision::Navigate(url) => {
                        self.request_navigation(NavTarget::Active, url);
                    }
                    NavDecision::Blocked(reason) if reason == "empty address" => {
                        self.push_state();
                    }
                    NavDecision::Blocked(reason) => {
                        self.status = format!("Endereço bloqueado: {reason}");
                        self.push_state();
                    }
                }
            }
            ChromeRequest::Back => {
                if let Some(idx) = self.active_index() {
                    let _ = self.tabs[idx].webview.go_back();
                }
            }
            ChromeRequest::Forward => {
                if let Some(idx) = self.active_index() {
                    let _ = self.tabs[idx].webview.go_forward();
                }
            }
            ChromeRequest::Reload => self.reload_active(),
            ChromeRequest::Stop => self.stop_active(),
            ChromeRequest::NewTab => self.open_tab(START_URL, true),
            ChromeRequest::CloseTab(id) => self.close_tab(id),
            ChromeRequest::SelectTab(id) => {
                if self.tabs.iter().any(|t| t.id == id) {
                    self.activate_internal(id, true);
                } else {
                    self.push_state();
                }
            }
            ChromeRequest::TorStart => match self.tor_state {
                TorState::Off | TorState::Error(_) => self.start_tor(),
                _ => {}
            },
            ChromeRequest::TorStop => self.stop_tor(),
            ChromeRequest::ZoomIn => self.apply_zoom(Some(1)),
            ChromeRequest::ZoomOut => self.apply_zoom(Some(-1)),
            ChromeRequest::ZoomReset => self.apply_zoom(None),
            ChromeRequest::AiTogglePanel => self.toggle_ai_panel(),
        }
    }

    fn handle_dialog_message(&mut self, body: &str) {
        let Some(request) = ipc::parse_dialog_request(body) else {
            return;
        };
        match request {
            DialogRequest::Load { dont_ask } => {
                if dont_ask {
                    self.tor_dont_ask = true;
                }
                self.start_tor();
            }
            DialogRequest::Retry => self.start_tor(),
            DialogRequest::Cancel => match self.dialog_mode {
                DialogMode::Prompt => {
                    self.pending_nav = None;
                    self.hide_dialog();
                    self.status = STATUS_TOR_CANCELLED_ONION.to_string();
                    self.push_state();
                }
                DialogMode::Progress => {
                    self.pending_nav = None;
                    self.netd_handle.stop_tor();
                    self.tor_ready_flag.store(false, Ordering::Relaxed);
                    self.tor_state = TorState::Off;
                    self.hide_dialog();
                    self.status = STATUS_TOR_CANCELLED_LOAD.to_string();
                    self.push_state();
                }
                _ => {}
            },
            DialogRequest::Close => {
                self.pending_nav = None;
                self.hide_dialog();
                self.push_state();
            }
        }
    }

    // ------------------------------------------------------------- IA (v2.7)

    fn ai_provider_kind(id: &str) -> ProviderKind {
        match id {
            "openai" => ProviderKind::OpenAi,
            "anthropic" => ProviderKind::Anthropic,
            _ => ProviderKind::DeepSeek,
        }
    }

    fn push_tab_log(&mut self, tab_id: u64, entry: LogEntry) {
        let queue = self.tab_logs.entry(tab_id).or_default();
        while queue.len() >= MAX_TAB_LOGS {
            queue.pop_front();
        }
        queue.push_back(entry);
    }

    /// Chave do provedor ativo, se o cofre abrir e houver uma salva.
    fn ai_active_key(&mut self) -> Option<String> {
        let provider = self.config.settings().ai.provider.clone();
        match self.ai_store.key(&provider) {
            Ok(key) => key,
            Err(_) => None,
        }
    }

    /// Monta e entrega o estado completo (sem segredos) ao painel de IA.
    fn push_ai_state(&mut self) {
        let settings = self.config.settings().ai.clone();
        let mut providers = Vec::new();
        for kind in [
            ProviderKind::DeepSeek,
            ProviderKind::OpenAi,
            ProviderKind::Anthropic,
        ] {
            let id = kind.id().to_string();
            let status = self.ai_store.key_status(&id);
            let models = kind
                .models()
                .iter()
                .map(|model| AiModelView {
                    id: model.id.to_string(),
                    label: model.label.to_string(),
                    vision: model.vision,
                })
                .collect();
            providers.push(AiProviderView {
                id,
                label: kind.label().to_string(),
                default_base_url: kind.default_base_url().to_string(),
                models,
                key_saved: status.saved,
                key_masked: status.masked,
            });
        }
        let base_url = settings
            .base_urls
            .get(&settings.provider)
            .cloned()
            .unwrap_or_default();
        let onion_warning = self.ai_pending_onion.as_ref().map(|pending| {
            AiOnionWarningView {
                url: pending.url.clone(),
                with_context: pending.with_context,
            }
        });
        let messages = self
            .ai_messages
            .iter()
            .map(|message| AiMessageView {
                role: message.role.clone(),
                content: message.content.clone(),
            })
            .collect();
        let state = AiStateView {
            providers,
            provider: settings.provider.clone(),
            model: settings.model.clone(),
            base_url,
            busy: self.ai_busy,
            status: self.ai_status.clone(),
            error: self.ai_error.clone(),
            store_warning: self.ai_store.warning().unwrap_or("").to_string(),
            onion_warning,
            tool_prompt: self.ai_tool_prompt.clone(),
            messages,
            streaming: self.ai_stream_text.clone(),
        };
        if let Some(panel) = &self.ai_panel {
            if let Err(err) = panel.evaluate_script(&ai_state_script(&state)) {
                eprintln!("[oni] falha ao atualizar o painel de IA: {err}");
            }
        }
    }

    fn handle_ai_message(&mut self, body: &str) {
        let Some(request) = parse_ai_request(body) else {
            return;
        };
        match request {
            AiRequest::Ready => {
                if !self.ai_history_loaded && !self.ai_busy {
                    self.ai_messages = self.ai_store.load_history();
                    self.ai_history_loaded = true;
                }
                self.ai_ready = true;
                self.push_ai_state();
            }
            AiRequest::SetProvider(provider) => {
                if self.ai_busy {
                    return;
                }
                let kind = Self::ai_provider_kind(&provider);
                let current_model = self.config.settings().ai.model.clone();
                let keep = kind.models().iter().any(|m| m.id == current_model);
                let next_model = if keep {
                    current_model
                } else {
                    kind.models()
                        .first()
                        .map(|m| m.id.to_string())
                        .unwrap_or_default()
                };
                match self.config.update(|settings| {
                    settings.ai.provider = provider.clone();
                    settings.ai.model = next_model.clone();
                }) {
                    Ok(()) => {
                        self.ai_error.clear();
                    }
                    Err(err) => {
                        self.ai_error = format!("Falha ao salvar provedor: {err}");
                    }
                }
                self.push_ai_state();
            }
            AiRequest::SetModel(model) => {
                if self.ai_busy {
                    return;
                }
                match self.config.update(|settings| {
                    settings.ai.model = model.clone();
                }) {
                    Ok(()) => {
                        self.ai_error.clear();
                    }
                    Err(err) => {
                        self.ai_error = format!("Modelo inválido: {err}");
                    }
                }
                self.push_ai_state();
            }
            AiRequest::SetBaseUrl(url) => {
                if self.ai_busy {
                    return;
                }
                let provider = self.config.settings().ai.provider.clone();
                let trimmed = url.trim().to_string();
                let next_url = if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed)
                };
                let result = self.config.update(|settings| match &next_url {
                    Some(value) => {
                        settings
                            .ai
                            .base_urls
                            .insert(provider.clone(), value.clone());
                    }
                    None => {
                        settings.ai.base_urls.remove(&provider);
                    }
                });
                match result {
                    Ok(()) => {
                        self.ai_error.clear();
                        self.ai_status = match &next_url {
                            Some(_) => "URL base personalizada salva.".to_string(),
                            None => "URL base padrão do provedor restaurada.".to_string(),
                        };
                    }
                    Err(err) => {
                        self.ai_status.clear();
                        self.ai_error = format!("URL base inválida: {err}");
                    }
                }
                self.push_ai_state();
            }
            AiRequest::SaveKey(key) => {
                let provider = self.config.settings().ai.provider.clone();
                match self.ai_store.set_key(&provider, &key) {
                    Ok(()) => {
                        self.ai_error.clear();
                        self.ai_status = "Chave salva no cofre cifrado.".to_string();
                    }
                    Err(err) => {
                        self.ai_status.clear();
                        self.ai_error = redact_key(&err, &key);
                    }
                }
                self.push_ai_state();
            }
            AiRequest::ClearKey => {
                let provider = self.config.settings().ai.provider.clone();
                match self.ai_store.clear_key(&provider) {
                    Ok(_) => {
                        self.ai_error.clear();
                        self.ai_status = "Chave removida do cofre.".to_string();
                    }
                    Err(err) => {
                        self.ai_status.clear();
                        self.ai_error = err;
                    }
                }
                self.push_ai_state();
            }
            AiRequest::Send {
                prompt,
                with_context,
            } => {
                if self.ai_busy {
                    return;
                }
                self.ai_pending_onion = None;
                if with_context {
                    self.begin_ai_context_send(prompt);
                } else {
                    self.ai_status.clear();
                    self.start_ai_stream(prompt, None);
                }
            }
            AiRequest::SendContext { prompt } => {
                if self.ai_busy {
                    return;
                }
                self.ai_pending_onion = None;
                self.begin_ai_context_send(prompt);
            }
            AiRequest::ConfirmOnion => {
                if self.ai_busy {
                    return;
                }
                let Some(pending) = self.ai_pending_onion.take() else {
                    return;
                };
                self.begin_ai_stream_with_context(pending.prompt, pending.context);
            }
            AiRequest::CancelOnion => {
                if let Some(pending) = self.ai_pending_onion.take() {
                    self.ai_status = format!("Envio do contexto de {} cancelado.", pending.url);
                }
                self.push_ai_state();
            }
            AiRequest::ConfirmTool => {
                if !self.ai_busy {
                    return;
                }
                let Some(call) = self
                    .ai_tool_loop
                    .as_mut()
                    .and_then(|lp| lp.awaiting_confirm.take())
                else {
                    return;
                };
                self.ai_tool_prompt = None;
                self.ai_status = format!("Executando {}…", call.name);
                self.push_ai_state();
                let parsed = call.parsed_arguments();
                self.dispatch_confirmed_ai_tool(call, parsed);
            }
            AiRequest::RejectTool => {
                if !self.ai_busy {
                    return;
                }
                let Some(call) = self
                    .ai_tool_loop
                    .as_mut()
                    .and_then(|lp| lp.awaiting_confirm.take())
                else {
                    return;
                };
                self.ai_tool_prompt = None;
                if let Some(lp) = self.ai_tool_loop.as_mut() {
                    lp.messages.push(Message::tool_result(
                        call.id.clone(),
                        call.name.clone(),
                        "Ação rejeitada pelo usuário; nada foi executado.",
                    ));
                }
                self.ai_status = format!("Ação {} rejeitada pelo usuário.", call.name);
                self.push_ai_state();
                self.advance_ai_tool_queue();
            }
            AiRequest::Cancel => {
                if !self.ai_busy && self.ai_context_capture.is_none() {
                    return;
                }
                self.ai_cancel.store(true, Ordering::Relaxed);
                self.ai_gen = self.ai_gen.wrapping_add(1);
                self.ai_shot_token = self.ai_shot_token.wrapping_add(1);
                self.ai_context_capture = None;
                self.ai_tool_prompt = None;
                self.ai_tool_loop = None;
                let partial = self.ai_stream_text.trim().to_string();
                self.ai_busy = false;
                self.ai_stream_text.clear();
                if !partial.is_empty() {
                    self.ai_messages.push(StoredAiMessage::assistant(partial));
                    if let Err(err) = self.ai_store.save_history(&self.ai_messages) {
                        self.ai_error = err;
                    }
                }
                self.ai_status = "Envio cancelado.".to_string();
                self.push_ai_state();
            }
            AiRequest::ClearHistory => {
                if self.ai_busy {
                    return;
                }
                self.ai_messages.clear();
                match self.ai_store.clear_history() {
                    Ok(()) => {
                        self.ai_error.clear();
                        self.ai_status = "Histórico local limpo.".to_string();
                    }
                    Err(err) => {
                        self.ai_status.clear();
                        self.ai_error = err;
                    }
                }
                self.push_ai_state();
            }
            AiRequest::ClosePanel => self.close_ai_panel(),
        }
    }

    /// Prepara o envio com contexto: exige chave salva e pede o retrato da
    /// aba ativa ao webview de conteúdo (`Eval { tag: "ai-context" }`).
    fn begin_ai_context_send(&mut self, prompt: String) {
        if self.ai_active_key().is_none() {
            self.ai_status.clear();
            self.ai_error = AI_ERR_NO_KEY.to_string();
            self.push_ai_state();
            return;
        }
        self.ai_error.clear();
        self.ai_status = "Coletando contexto da aba…".to_string();
        self.ai_pending_send = Some((prompt, true));
        self.push_ai_state();
        self.eval_tab("ai-context", AI_CONTEXT_JS);
    }

    /// Chegou o retrato da aba ativa para o envio com contexto. Se a aba for
    /// `.onion`, nada é enviado: o painel mostra o aviso e espera confirmação.
    fn handle_ai_context_eval(&mut self, raw: &str) {
        let Some((prompt, with_context)) = self.ai_pending_send.take() else {
            return;
        };
        let parsed = eval_json(raw).ok();
        let (url, title, text, selection) = match parsed.as_ref() {
            Some(value) => (
                value
                    .get("url")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                value
                    .get("title")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                value
                    .get("text")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                value
                    .get("selection")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            ),
            None => {
                let (tab_url, tab_title, _) = self.active_tab_summary();
                (tab_url, tab_title, String::new(), String::new())
            }
        };
        // O wry serve páginas internas como `http://oni.<pagina>/`; o contexto
        // enviado à IA usa a URL lógica `oni://...` da aba ativa.
        let (tab_url, tab_title, _) = self.active_tab_summary();
        let (url, title) = if tab_url.starts_with("oni://") {
            (
                tab_url,
                if title.is_empty() { tab_title } else { title },
            )
        } else {
            (url, title)
        };
        let logs: Vec<LogEntry> = self
            .active
            .and_then(|id| self.tab_logs.get(&id))
            .map(|queue| queue.iter().cloned().collect())
            .unwrap_or_default();
        let selection = if selection.trim().is_empty() {
            None
        } else {
            Some(selection)
        };
        let context = PageContext {
            url,
            title,
            text,
            selection,
            logs,
            screenshot_base64: None,
        };
        if ai_is_onion_url(&context.url) {
            let url = context.url.clone();
            self.ai_pending_onion = Some(PendingOnionSend {
                url,
                with_context,
                prompt,
                context,
            });
            self.ai_status = "Aguardando confirmação para enviar contexto .onion.".to_string();
            self.push_ai_state();
            return;
        }
        self.begin_ai_stream_with_context(prompt, context);
    }

    /// Modelo ativo aceita imagens (screenshot no contexto multimodal)?
    fn ai_model_supports_vision(&self) -> bool {
        let ai = self.config.settings().ai.clone();
        let kind = Self::ai_provider_kind(&ai.provider);
        kind.models()
            .iter()
            .any(|model| model.id == ai.model && model.vision)
    }

    /// Envia contexto; se o modelo ativo for multimodal, captura a viewport
    /// antes e anexa o PNG em base64 (falha na captura segue sem imagem).
    fn begin_ai_stream_with_context(&mut self, prompt: String, context: PageContext) {
        if context.screenshot_base64.is_none()
            && self.ai_model_supports_vision()
            && self.ai_active_key().is_some()
        {
            let token = self.ai_shot_token.wrapping_add(1);
            self.ai_shot_token = token;
            let proxy = self.proxy.clone();
            let started = match self.tabs.iter().find(|t| Some(t.id) == self.active) {
                Some(tab) => screenshot::capture_png_async(&tab.webview, move |result| {
                    let _ = proxy.send_event(UserEvent::AiContextShot { token, result });
                }),
                None => Err("sem aba ativa para captura".to_string()),
            };
            if started.is_ok() {
                self.ai_context_capture = Some(AiContextCapture {
                    token,
                    prompt,
                    context,
                });
                self.ai_error.clear();
                self.ai_status = "Capturando a tela da aba…".to_string();
                self.push_ai_state();
                return;
            }
        }
        self.start_ai_stream(prompt, Some(context));
    }

    /// Abre o laço de tool calling para o provedor ativo. `context` presente =
    /// mensagem com o contexto da página (texto, seleção, logs e screenshot).
    fn start_ai_stream(&mut self, prompt: String, context: Option<PageContext>) {
        if self.ai_active_key().is_none() {
            self.ai_status.clear();
            self.ai_error = AI_ERR_NO_KEY.to_string();
            self.push_ai_state();
            return;
        }
        let mut messages: Vec<Message> = vec![Message::system(AI_SYSTEM_PROMPT)];
        let history_start = self
            .ai_messages
            .len()
            .saturating_sub(MAX_AI_HISTORY_MESSAGES);
        for stored in &self.ai_messages[history_start..] {
            if stored.role == "assistant" {
                messages.push(Message::assistant(stored.content.clone()));
            } else {
                messages.push(Message::user(stored.content.clone()));
            }
        }
        messages.push(match &context {
            Some(ctx) => build_user_message(&prompt, ctx),
            None => Message::user(prompt.clone()),
        });

        let shown = if prompt.trim().is_empty() {
            "[contexto da aba enviado]".to_string()
        } else {
            prompt
        };
        self.ai_messages.push(StoredAiMessage::user(shown));
        if let Err(err) = self.ai_store.save_history(&self.ai_messages) {
            self.ai_error = err;
        }

        self.ai_gen = self.ai_gen.wrapping_add(1);
        let generation = self.ai_gen;
        let cancel = Arc::new(AtomicBool::new(false));
        self.ai_cancel = cancel.clone();
        self.ai_busy = true;
        self.ai_stream_text.clear();
        self.ai_error.clear();
        self.ai_tool_prompt = None;
        self.ai_tool_loop = Some(AiToolLoop {
            messages: messages.clone(),
            rounds: 0,
            queue: VecDeque::new(),
            awaiting_confirm: None,
            executing: None,
        });
        self.ai_status = "Enviando…".to_string();
        self.push_ai_state();
        self.spawn_ai_chat(messages, generation);
    }

    /// Dispara uma requisição de chat com as ferramentas nativas disponíveis.
    /// Reutilizado a cada rodada do laço de tool calling (mesma geração).
    fn spawn_ai_chat(&mut self, messages: Vec<Message>, generation: u64) {
        let settings = self.config.settings().ai.clone();
        let provider_id = settings.provider.clone();
        let model = settings.model.clone();
        let base_url = settings
            .base_urls
            .get(&provider_id)
            .cloned()
            .unwrap_or_default()
            .trim()
            .to_string();
        let key = match self.ai_store.key(&provider_id) {
            Ok(Some(key)) => key,
            Ok(None) => {
                self.fail_ai_chat(generation, AI_ERR_NO_KEY.to_string());
                return;
            }
            Err(err) => {
                self.fail_ai_chat(generation, err);
                return;
            }
        };
        let kind = Self::ai_provider_kind(&provider_id);
        let mut provider_config = ProviderConfig::new(kind, key.clone());
        if !base_url.is_empty() {
            provider_config = provider_config.with_base_url(base_url);
        }
        let provider = match create_provider(&provider_config) {
            Ok(provider) => provider,
            Err(err) => {
                self.fail_ai_chat(
                    generation,
                    redact_key(&format!("Falha ao configurar o provedor: {err}"), &key),
                );
                return;
            }
        };

        let mut request = ChatRequest::new(model, messages);
        request.tools = browser_tools();
        let cancel = self.ai_cancel.clone();
        let proxy = self.proxy.clone();
        let secret = key;
        std::thread::spawn(move || {
            let mut tool_calls: Vec<ToolCall> = Vec::new();
            let result = provider.chat_stream(request, &mut |event| {
                if cancel.load(Ordering::Relaxed) {
                    return;
                }
                match event {
                    StreamEvent::TextDelta(delta) => {
                        let _ = proxy.send_event(UserEvent::AiDelta {
                            gen: generation,
                            text: delta,
                        });
                    }
                    StreamEvent::ToolCall(call) => tool_calls.push(call),
                    StreamEvent::Done { finish_reason, .. } => {
                        let _ = proxy.send_event(UserEvent::AiDone {
                            gen: generation,
                            finish_reason,
                            tool_calls: std::mem::take(&mut tool_calls),
                        });
                    }
                }
            });
            if let Err(err) = result {
                let _ = proxy.send_event(UserEvent::AiError {
                    gen: generation,
                    message: redact_key(&err.to_string(), &secret),
                });
            }
        });
    }

    fn fail_ai_chat(&mut self, generation: u64, message: String) {
        if generation != self.ai_gen {
            return;
        }
        self.ai_busy = false;
        self.ai_tool_loop = None;
        self.ai_tool_prompt = None;
        self.ai_status.clear();
        self.ai_error = message;
        let error = self.ai_error.clone();
        self.push_ai_state();
        if let Some(panel) = &self.ai_panel {
            let _ = panel.evaluate_script(&ai_error_script(&error));
        }
    }

    /// Avança a fila de ferramentas da rodada atual: ferramentas sem
    /// confirmação executam; as sensíveis param e esperam o usuário.
    fn advance_ai_tool_queue(&mut self) {
        loop {
            let Some(lp) = self.ai_tool_loop.as_ref() else {
                return;
            };
            if lp.awaiting_confirm.is_some() || lp.executing.is_some() {
                return;
            }
            let Some(call) = self.ai_tool_loop.as_mut().and_then(|lp| lp.queue.pop_front()) else {
                self.continue_ai_after_tools();
                return;
            };
            let parsed = call.parsed_arguments();
            let args = parsed.as_ref().cloned().unwrap_or(serde_json::Value::Null);
            if requires_confirmation(&call.name, &args) {
                let view = ai_tool_prompt_view(&call, &args);
                if let Some(lp) = self.ai_tool_loop.as_mut() {
                    lp.awaiting_confirm = Some(call);
                }
                self.ai_tool_prompt = Some(view);
                self.ai_status = "Aguardando confirmação do usuário.".to_string();
                self.push_ai_state();
                return;
            }
            match self.try_execute_ai_tool(&call, &parsed) {
                Some(outcome) => {
                    let content = outcome.unwrap_or_else(|err| format!("Erro: {err}"));
                    if let Some(lp) = self.ai_tool_loop.as_mut() {
                        lp.messages
                            .push(Message::tool_result(call.id, call.name, content));
                    }
                }
                None => {
                    if let Some(lp) = self.ai_tool_loop.as_mut() {
                        lp.executing = Some(call);
                    }
                    return;
                }
            }
        }
    }

    /// Executa uma ferramenta que o usuário acabou de confirmar.
    fn dispatch_confirmed_ai_tool(
        &mut self,
        call: ToolCall,
        parsed: Result<serde_json::Value, serde_json::Error>,
    ) {
        match self.try_execute_ai_tool(&call, &parsed) {
            Some(outcome) => {
                let content = outcome.unwrap_or_else(|err| format!("Erro: {err}"));
                if let Some(lp) = self.ai_tool_loop.as_mut() {
                    lp.messages
                        .push(Message::tool_result(call.id, call.name, content));
                }
                self.advance_ai_tool_queue();
            }
            None => {
                if let Some(lp) = self.ai_tool_loop.as_mut() {
                    lp.executing = Some(call);
                }
            }
        }
    }

    /// Executa a ferramenta. `Some(resultado)` = terminou sincronamente;
    /// `None` = aguarda evento assíncrono (eval da página ou captura).
    fn try_execute_ai_tool(
        &mut self,
        call: &ToolCall,
        parsed: &Result<serde_json::Value, serde_json::Error>,
    ) -> Option<Result<String, String>> {
        let args = match parsed {
            Ok(value) => value.clone(),
            Err(err) => return Some(Err(format!("argumentos JSON inválidos: {err}"))),
        };
        match call.name.as_str() {
            "navigate" | "open_tab" => {
                let url = args
                    .get("url")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                if url.is_empty() {
                    return Some(Err("URL ausente".to_string()));
                }
                if !is_navigation_allowed(url) {
                    return Some(Err("URL bloqueada pela política do navegador".to_string()));
                }
                if call.name == "navigate" {
                    self.request_navigation(NavTarget::Active, url.to_string());
                } else {
                    self.request_navigation(NavTarget::NewTab, url.to_string());
                }
                Some(Ok(serde_json::json!({"ok": true, "url": url}).to_string()))
            }
            "read_page" => {
                if self.active.is_none() {
                    return Some(Err("sem aba ativa".to_string()));
                }
                self.eval_tab("ai-tool-read", AI_READ_PAGE_JS);
                None
            }
            "scroll" => {
                let direction = args
                    .get("direction")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                if direction != "up" && direction != "down" {
                    return Some(Err("direction deve ser 'up' ou 'down'".to_string()));
                }
                let amount = args
                    .get("amount")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(1)
                    .clamp(1, 10) as u32;
                let script = ai_tool_scroll_js(direction, amount);
                let Some(tab) = self.tabs.iter().find(|t| Some(t.id) == self.active) else {
                    return Some(Err("sem aba ativa".to_string()));
                };
                if let Err(err) = tab.webview.evaluate_script(&script) {
                    return Some(Err(format!("falha ao rolar: {err}")));
                }
                Some(Ok(
                    serde_json::json!({"ok": true, "direction": direction, "amount": amount})
                        .to_string(),
                ))
            }
            "fill" | "click" => {
                let selector = args
                    .get("selector")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                if selector.is_empty() {
                    return Some(Err("seletor ausente".to_string()));
                }
                if call.name == "fill" && args.get("value").and_then(serde_json::Value::as_str).is_none() {
                    return Some(Err("valor ausente".to_string()));
                }
                if self.active.is_none() {
                    return Some(Err("sem aba ativa".to_string()));
                }
                self.eval_tab("ai-tool-rect", &ai_tool_rect_js(selector));
                None
            }
            "screenshot" => {
                let Some(tab) = self.tabs.iter().find(|t| Some(t.id) == self.active) else {
                    return Some(Err("sem aba ativa".to_string()));
                };
                let proxy = self.proxy.clone();
                let gen = self.ai_gen;
                match screenshot::capture_png_async(&tab.webview, move |result| {
                    let _ = proxy.send_event(UserEvent::AiToolShot { gen, result });
                }) {
                    Ok(()) => None,
                    Err(err) => Some(Err(format!("captura falhou: {err}"))),
                }
            }
            other => Some(Err(format!("ferramenta desconhecida: {other}"))),
        }
    }

    /// Conclui a ferramenta assíncrona em execução e retoma a fila.
    fn finish_ai_tool_async(&mut self, result: Result<String, String>) {
        let Some(call) = self
            .ai_tool_loop
            .as_mut()
            .and_then(|lp| lp.executing.take())
        else {
            return;
        };
        let content = result.unwrap_or_else(|err| format!("Erro: {err}"));
        if let Some(lp) = self.ai_tool_loop.as_mut() {
            lp.messages
                .push(Message::tool_result(call.id, call.name, content));
        }
        self.advance_ai_tool_queue();
    }

    /// Fila vazia: pede ao modelo a próxima resposta com os resultados das
    /// ferramentas (ou encerra ao atingir o limite de rodadas).
    fn continue_ai_after_tools(&mut self) {
        let Some(lp) = self.ai_tool_loop.as_ref() else {
            return;
        };
        if lp.rounds >= MAX_AI_TOOL_ROUNDS {
            self.ai_busy = false;
            self.ai_tool_loop = None;
            self.ai_tool_prompt = None;
            let text = self.ai_stream_text.trim().to_string();
            self.ai_stream_text.clear();
            let content = if text.is_empty() {
                "(limite de ferramentas atingido)".to_string()
            } else {
                text
            };
            self.ai_messages.push(StoredAiMessage::assistant(content));
            if let Err(err) = self.ai_store.save_history(&self.ai_messages) {
                self.ai_error = err;
            }
            self.ai_status = "Limite de ferramentas atingido.".to_string();
            self.push_ai_state();
            if let Some(panel) = &self.ai_panel {
                let _ = panel.evaluate_script(&ai_done_script(Some("tool_limit")));
            }
            return;
        }
        let messages = lp.messages.clone();
        self.ai_stream_text.clear();
        self.ai_status = "Enviando…".to_string();
        self.push_ai_state();
        self.spawn_ai_chat(messages, self.ai_gen);
    }

    /// Retrato da página retornado pela ferramenta `read_page`.
    fn handle_ai_tool_read_eval(&mut self, raw: &str) {
        let is_read = self
            .ai_tool_loop
            .as_ref()
            .and_then(|lp| lp.executing.as_ref())
            .is_some_and(|call| call.name == "read_page");
        if !is_read {
            return;
        }
        let parsed = match eval_json(raw) {
            Ok(value) => value,
            Err(err) => {
                self.finish_ai_tool_async(Err(err));
                return;
            }
        };
        let url = parsed.get("url").and_then(serde_json::Value::as_str).unwrap_or("");
        let title = parsed.get("title").and_then(serde_json::Value::as_str).unwrap_or("");
        let text = parsed.get("text").and_then(serde_json::Value::as_str).unwrap_or("");
        let text = clip_chars(text, MAX_AI_TOOL_RESULT_CHARS.min(MAX_CONTEXT_TEXT_CHARS));
        let result = serde_json::json!({"ok": true, "url": url, "title": title, "text": text});
        self.finish_ai_tool_async(Ok(result.to_string()));
    }

    /// Retângulo do seletor retornado pelo eval de `fill`/`click`: injeta a
    /// entrada nativa via Win32 `SendInput` nas coordenadas físicas da tela.
    fn handle_ai_tool_rect_eval(&mut self, raw: &str) {
        let Some(call) = self
            .ai_tool_loop
            .as_ref()
            .and_then(|lp| lp.executing.clone())
        else {
            return;
        };
        if call.name != "fill" && call.name != "click" {
            return;
        }
        let value = match eval_json(raw) {
            Ok(value) => value,
            Err(err) => {
                self.finish_ai_tool_async(Err(err));
                return;
            }
        };
        let ok = value.get("ok").and_then(serde_json::Value::as_bool).unwrap_or(false);
        if !ok {
            let err = value
                .get("error")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("elemento não encontrado")
                .to_string();
            self.finish_ai_tool_async(Err(err));
            return;
        }
        let x = value.get("x").and_then(serde_json::Value::as_f64).unwrap_or(0.0);
        let y = value.get("y").and_then(serde_json::Value::as_f64).unwrap_or(0.0);
        let args = call.parsed_arguments().unwrap_or(serde_json::Value::Null);
        let selector = args
            .get("selector")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let fill_value = args
            .get("value")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_string();
        #[cfg(windows)]
        let hwnd = self.window.hwnd();
        #[cfg(not(windows))]
        let hwnd: isize = 0;
        win_input::focus_window(hwnd);
        let origin = match win_input::client_origin_screen(hwnd) {
            Ok(origin) => origin,
            Err(err) => {
                self.finish_ai_tool_async(Err(err));
                return;
            }
        };
        let zoom = self
            .tabs
            .iter()
            .find(|t| Some(t.id) == self.active)
            .map(|t| t.zoom)
            .unwrap_or(DEFAULT_ZOOM);
        let scale = self.window.scale_factor();
        let (sx, sy) =
            win_input::css_to_screen(origin, (0.0, CHROME_HEIGHT), (x, y), zoom, scale);
        let outcome = (|| -> Result<String, String> {
            win_input::click_at(sx, sy)?;
            if call.name == "fill" {
                std::thread::sleep(Duration::from_millis(40));
                win_input::select_all()?;
                win_input::type_text(&fill_value)?;
                Ok(serde_json::json!({
                    "ok": true,
                    "action": "fill",
                    "selector": selector,
                    "length": fill_value.chars().count(),
                })
                .to_string())
            } else {
                Ok(serde_json::json!({
                    "ok": true,
                    "action": "click",
                    "selector": selector,
                })
                .to_string())
            }
        })();
        self.finish_ai_tool_async(outcome);
    }

    /// Ações vindas das páginas internas (`oni://...`). Só chegam quando a aba
    /// ativa é interna (validado em `handle_event`), então uma página externa
    /// não consegue desligar o Tor, mudar rota ou limpar histórico.
    fn handle_internal_request(&mut self, request: InternalRequest) {
        match request {
            InternalRequest::Navigate(url) => {
                if let Some(canonical) = oni_about::canonicalize(&url) {
                    self.request_navigation(NavTarget::Active, canonical);
                }
            }
            InternalRequest::Search(query) => {
                let url = search_url(&query);
                self.request_navigation(NavTarget::Active, url);
            }
            InternalRequest::TorStart => match self.tor_state {
                TorState::Off | TorState::Error(_) => self.start_tor(),
                _ => {}
            },
            InternalRequest::TorStop => self.stop_tor(),
            InternalRequest::SetRouteAll(enabled) => {
                match self.config.update(|settings| {
                    settings.tor.route_clearnet_via_tor = enabled;
                }) {
                    Ok(()) => {
                        self.route_all_flag.store(enabled, Ordering::Relaxed);
                        self.netd_handle.set_route_clearnet_via_tor(enabled);
                        self.status.clear();
                    }
                    Err(err) => {
                        self.status = format!("Falha ao salvar configuração: {err}");
                    }
                }
                self.sync_about();
                self.refresh_active_internal();
                self.push_state();
            }
            InternalRequest::HistoryClear => {
                if let Some(history) = self.history.as_mut() {
                    let _ = history.clear();
                }
                self.about_history.clear();
                self.sync_about();
                self.refresh_active_internal();
                self.status.clear();
                self.push_state();
            }
            InternalRequest::PermissionSet {
                host,
                kind,
                allowed,
            } => {
                match self.permissions.lock() {
                    Ok(mut store) => match store.set(&host, &kind, allowed) {
                        Ok(()) => self.status.clear(),
                        Err(err) => self.status = format!("Permissão inválida: {err}"),
                    },
                    Err(_) => self.status = "Falha ao acessar permissões".to_string(),
                }
                self.sync_about();
                self.refresh_active_internal();
                self.push_state();
            }
            InternalRequest::PermissionClear { host, kind } => {
                match self.permissions.lock() {
                    Ok(mut store) => {
                        let _ = store.remove(&host, &kind);
                    }
                    Err(_) => self.status = "Falha ao acessar permissões".to_string(),
                }
                self.sync_about();
                self.refresh_active_internal();
                self.push_state();
            }
            InternalRequest::AdblockToggle(enabled) => {
                match self.config.update(|settings| {
                    settings.adblock.enabled = enabled;
                }) {
                    Ok(()) => {
                        self.netd_handle.set_adblock_enabled(enabled);
                        self.status.clear();
                    }
                    Err(err) => {
                        self.status = format!("Falha ao salvar configuração: {err}");
                    }
                }
                self.sync_about();
                self.refresh_active_internal();
                self.push_state();
            }
            InternalRequest::AdblockAllow(host) => {
                let added = self.netd_handle.adblock_allow_site(&host);
                let allowlist = self.netd_handle.adblock_allowlist();
                match self.config.update(|settings| {
                    settings.adblock.allowlist = allowlist;
                }) {
                    Ok(()) if added => {
                        self.status = format!("Site liberado no adblock: {host}");
                    }
                    Ok(()) => self.status.clear(),
                    Err(err) => {
                        self.status = format!("Falha ao salvar configuração: {err}");
                    }
                }
                self.sync_about();
                self.refresh_active_internal();
                self.push_state();
            }
            InternalRequest::AdblockRemove(host) => {
                let removed = self.netd_handle.adblock_remove_site(&host);
                let allowlist = self.netd_handle.adblock_allowlist();
                match self.config.update(|settings| {
                    settings.adblock.allowlist = allowlist;
                }) {
                    Ok(()) if removed => {
                        self.status = format!("Site removido da allowlist: {host}");
                    }
                    Ok(()) => self.status.clear(),
                    Err(err) => {
                        self.status = format!("Falha ao salvar configuração: {err}");
                    }
                }
                self.sync_about();
                self.refresh_active_internal();
                self.push_state();
            }
            InternalRequest::AdblockSourceToggle { id, enabled } => {
                match self.netd_handle.set_adblock_source_enabled(&id, enabled) {
                    Ok(()) => self.status.clear(),
                    Err(err) => self.status = format!("Lista de filtros inválida: {err}"),
                }
                self.sync_about();
                self.refresh_active_internal();
                self.push_state();
            }
            InternalRequest::AdblockUpdate => {
                self.netd_handle.update_adblock_lists();
                self.sync_about();
                self.refresh_active_internal();
                self.push_state();
            }
            InternalRequest::AdblockReset => {
                self.netd_handle.adblock_reset_stats();
                self.sync_about();
                self.refresh_active_internal();
                self.push_state();
            }
            InternalRequest::SetHttpsOnly(enabled) => {
                match self.config.update(|settings| {
                    settings.privacy.https_only = enabled;
                }) {
                    Ok(()) => {
                        self.netd_handle.set_https_only(enabled);
                        self.status.clear();
                    }
                    Err(err) => {
                        self.status = format!("Falha ao salvar configuração: {err}");
                    }
                }
                self.sync_about();
                self.refresh_active_internal();
                self.push_state();
            }
            InternalRequest::SetDisableQuic(enabled) => {
                self.set_privacy_flag(|privacy| privacy.disable_quic = enabled);
            }
            InternalRequest::SetDisableWebrtc(enabled) => {
                self.set_privacy_flag(|privacy| privacy.disable_webrtc = enabled);
            }
            InternalRequest::SetDenyDevicePermissions(enabled) => {
                self.set_privacy_flag(|privacy| privacy.deny_device_permissions = enabled);
            }
            InternalRequest::SetBlockThirdPartyCookies(enabled) => {
                self.set_privacy_flag(|privacy| privacy.block_third_party_cookies = enabled);
            }
            InternalRequest::SetTrimReferrer(enabled) => {
                self.set_privacy_flag(|privacy| privacy.trim_referrer = enabled);
            }
            InternalRequest::SetRetention {
                history_days,
                captures_days,
                reports_days,
            } => {
                let next = oni_config::DataSettings {
                    history_days,
                    captures_days,
                    reports_days,
                };
                let outcome = (|| -> Result<String, String> {
                    next.validate()
                        .map_err(|err| format!("Retenção inválida: {err}"))?;
                    self.config
                        .update(|settings| settings.data = next.clone())
                        .map_err(|err| format!("Falha ao salvar configuração: {err}"))?;
                    let report = data::apply_retention(&self.data_dir, &next, now_ms())
                        .map_err(|err| format!("Falha ao aplicar retenção: {err}"))?;
                    if report.history_removed > 0 {
                        self.history =
                            HistoryStore::open(data::history_path(&self.data_dir)).ok();
                        self.refresh_about_history();
                    }
                    Ok(format!(
                        "Retenção aplicada: {} histórico, {} capturas, {} relatórios Normal removidos; CRITICO preservados.",
                        report.history_removed, report.captures_removed, report.reports_removed
                    ))
                })();
                self.finish_data_action(outcome);
            }
            InternalRequest::ExportReports => {
                let outcome = (|| -> Result<String, String> {
                    let store = data::findings_store(&self.data_dir);
                    let out_dir = data::exports_dir(&self.data_dir);
                    let files = data::export_all_reports(&store, &out_dir)
                        .map_err(|err| format!("Falha ao exportar relatórios: {err}"))?;
                    if files.is_empty() {
                        Ok("Nenhum relatório para exportar.".to_string())
                    } else {
                        Ok(format!(
                            "Relatórios exportados: {} arquivo(s) em exports/ (JSON e HTML, CRITICO em destaque).",
                            files.len()
                        ))
                    }
                })();
                self.finish_data_action(outcome);
            }
            InternalRequest::CreateBackup { password } => {
                let outcome = data::create_backup_file(
                    &self.data_dir,
                    &password,
                    KdfParams::default(),
                    now_ms(),
                )
                .map(|info| {
                    format!(
                        "Backup criptografado criado: backups/oni-backup.oni ({} bytes, {} achados, {} segredos, {} itens).",
                        info.size_bytes, info.findings, info.secrets, info.items
                    )
                })
                .map_err(|err| format!("Falha ao criar backup: {err}"));
                self.finish_data_action(outcome);
            }
            InternalRequest::RestoreBackup { password } => {
                let outcome = match data::restore_backup_file(
                    &self.data_dir,
                    &password,
                    &data::default_backup_path(&self.data_dir),
                    now_ms(),
                ) {
                    Ok(report) => {
                        self.reload_profile_from_disk();
                        let vault_part = if report.vault_restored {
                            format!(
                                "cofre com {} segredos e {} itens restaurado",
                                report.secrets_restored, report.items_restored
                            )
                        } else {
                            "cofre vazio".to_string()
                        };
                        Ok(format!(
                            "Backup restaurado: {} achados, {} entradas de histórico, {}.",
                            report.findings_restored, report.history_restored, vault_part
                        ))
                    }
                    Err(data::DataError::Vault(oni_vault::VaultError::WrongPassword)) => {
                        Err("Senha incorreta ou backup adulterado.".to_string())
                    }
                    Err(err) => Err(format!("Falha ao restaurar backup: {err}")),
                };
                self.finish_data_action(outcome);
            }
            InternalRequest::WipeData => {
                let outcome = match data::wipe_profile(&self.data_dir, true) {
                    Ok(report) => {
                        self.reload_profile_from_disk();
                        if let Ok(mut store) = self.permissions.lock() {
                            *store = PermissionStore::new(data::permissions_path(&self.data_dir));
                        }
                        self.downloads.clear();
                        let locked_note = if report.locked > 0 {
                            format!(
                                "; {} itens em uso pelo WebView2 serão liberados ao fechar",
                                report.locked
                            )
                        } else {
                            String::new()
                        };
                        Ok(format!(
                            "Wipe concluído: {} arquivos apagados, {} pastas removidas{}.",
                            report.files_wiped, report.dirs_removed, locked_note
                        ))
                    }
                    Err(err) => Err(format!("Falha no wipe: {err}")),
                };
                self.finish_data_action(outcome);
            }
        }
    }

    /// Registra o resultado da última ação de dados na página de configurações.
    fn finish_data_action(&mut self, result: Result<String, String>) {
        if let Ok(mut guard) = self.about_state.lock() {
            match result {
                Ok(message) => {
                    guard.data_status = Some(message);
                    guard.data_ok = Some(true);
                }
                Err(message) => {
                    guard.data_status = Some(message);
                    guard.data_ok = Some(false);
                }
            }
        }
        self.sync_about();
        self.refresh_active_internal();
        self.push_state();
    }

    /// Recarrega configuração, histórico e cofre de IA após restore/wipe.
    fn reload_profile_from_disk(&mut self) {
        match ConfigStore::open(data::settings_path(&self.data_dir)) {
            Ok(store) => self.config = store,
            Err(err) => eprintln!("[oni] configurações após operação de dados: {err}"),
        }
        self.history = HistoryStore::open(data::history_path(&self.data_dir)).ok();
        self.apply_loaded_settings();
        self.refresh_about_history();
        self.reset_ai_after_data_change();
    }

    /// Reaplica as configurações carregadas do disco ao runtime (flags e netd).
    fn apply_loaded_settings(&mut self) {
        let settings = self.config.settings().clone();
        self.route_all_flag
            .store(settings.tor.route_clearnet_via_tor, Ordering::Relaxed);
        self.trim_referrer_flag
            .store(settings.privacy.trim_referrer, Ordering::Relaxed);
        self.deny_permissions_flag
            .store(settings.privacy.deny_device_permissions, Ordering::Relaxed);
        self.netd_handle
            .set_route_clearnet_via_tor(settings.tor.route_clearnet_via_tor);
        self.netd_handle.set_https_only(settings.privacy.https_only);
        self.netd_handle.set_adblock_enabled(settings.adblock.enabled);
        let current = self.netd_handle.adblock_allowlist();
        for host in &current {
            if !settings.adblock.allowlist.contains(host) {
                self.netd_handle.adblock_remove_site(host);
            }
        }
        for host in &settings.adblock.allowlist {
            if !current.contains(host) {
                self.netd_handle.adblock_allow_site(host);
            }
        }
    }

    /// Limpa o estado em memória do painel de IA (cofre restaurado ou apagado).
    fn reset_ai_after_data_change(&mut self) {
        self.ai_gen += 1;
        self.ai_cancel.store(true, Ordering::Relaxed);
        self.ai_busy = false;
        self.ai_stream_text.clear();
        self.ai_error.clear();
        self.ai_status.clear();
        self.ai_pending_onion = None;
        self.ai_pending_send = None;
        self.ai_tool_loop = None;
        self.ai_tool_prompt = None;
        self.ai_context_capture = None;
        self.ai_messages.clear();
        self.ai_history_loaded = false;
        self.ai_store = AiStore::new(data::vault_dir(&self.data_dir));
        self.push_ai_state();
    }

    /// Persiste um ajuste de privacidade e sincroniza o estado exibido.
    fn set_privacy_flag(&mut self, apply: impl FnOnce(&mut oni_config::PrivacySettings)) {
        match self.config.update(|settings| apply(&mut settings.privacy)) {
            Ok(()) => self.status.clear(),
            Err(err) => self.status = format!("Falha ao salvar configuração: {err}"),
        }
        self.sync_about();
        self.refresh_active_internal();
        self.push_state();
    }

    fn handle_content_action(&mut self, action: ContentAction) {
        match action {
            ContentAction::FocusOmnibox => {
                let _ = self.chrome.evaluate_script(ipc::FOCUS_OMNIBOX_SCRIPT);
                let _ = self.chrome.focus();
            }
            ContentAction::NewTab => self.open_tab(START_URL, true),
            ContentAction::CloseTab => {
                if let Some(id) = self.active {
                    self.close_tab(id);
                }
            }
            ContentAction::Reload => self.reload_active(),
            ContentAction::NextTab => self.cycle_tab(1),
            ContentAction::PrevTab => self.cycle_tab(-1),
            ContentAction::ZoomIn => self.apply_zoom(Some(1)),
            ContentAction::ZoomOut => self.apply_zoom(Some(-1)),
            ContentAction::ZoomReset => self.apply_zoom(None),
        }
    }

    /// Aplica zoom na aba ativa (`None` = 100%) e mostra o percentual no status.
    fn apply_zoom(&mut self, delta: Option<i32>) {
        let Some(idx) = self.active_index() else {
            return;
        };
        let tab = &mut self.tabs[idx];
        let next = match delta {
            None => DEFAULT_ZOOM,
            Some(d) => step_zoom(tab.zoom, d),
        };
        tab.zoom = next;
        let _ = tab.webview.zoom(next);
        self.status = format!("Zoom: {}%", zoom_percent(next));
        self.push_state();
    }

    fn handle_page_load(&mut self, tab_id: u64, phase: LoadPhase, url: String) {
        let url = canonical_tab_url(&url);
        let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) else {
            return;
        };
        if !url.is_empty() && url != "about:blank" {
            tab.url = url;
        }
        let tab_url = tab.url.clone();
        match phase {
            LoadPhase::Started => {
                tab.loading = true;
                tab.title.clear();
                // Logs de rede/console são do documento atual: nova navegação
                // começa com a janela limpa para o contexto da IA.
                self.tab_logs.remove(&tab_id);
                // Páginas internas leem o snapshot no request do protocolo
                // `oni`; sincroniza antes para refletir contadores atuais.
                if tab_url.starts_with("oni://") {
                    self.sync_about();
                }
            }
            LoadPhase::Finished => {
                tab.loading = false;
                if let Some(smoke) = self.smoke.as_mut() {
                    if smoke.saw_chrome_ipc && tab_url.starts_with("https://example.com") {
                        smoke.saw_load_finished = true;
                    }
                    if tab_url == "oni://version" {
                        smoke.saw_version_load = true;
                    } else if tab_url == "oni://tor" {
                        smoke.saw_tor_page_load = true;
                    } else if tab_url == "oni://history" {
                        smoke.saw_history_load = true;
                    } else if tab_url == "oni://downloads" {
                        smoke.saw_downloads_load = true;
                    } else if tab_url == "oni://permissoes" {
                        smoke.saw_permissions_load = true;
                    } else if tab_url == "oni://adblock" {
                        smoke.saw_adblock_load = true;
                    } else if tab_url == "oni://configuracoes" {
                        smoke.saw_settings_load = true;
                    } else if tab_url.starts_with("oni://error") {
                        smoke.saw_error_load = true;
                    }
                }
            }
        }
        self.push_state();
    }

    /// Resultado final de navegação (COM `NavigationCompleted`): registra
    /// histórico só em sucesso externo; falha externa vira `oni://error`.
    fn handle_navigation_done(&mut self, tab_id: u64, success: bool, error_status: i32, source: String) {
        let source_canonical = canonical_tab_url(&source);
        let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) else {
            return;
        };
        let display_url = if !source_canonical.is_empty() && source_canonical != "about:blank" {
            source_canonical
        } else {
            tab.url.clone()
        };
        if success {
            let is_internal = display_url.starts_with("oni://");
            if !is_internal && display_url != "about:blank" && !display_url.is_empty() {
                let title = tab_title(tab);
                if let Some(history) = self.history.as_mut() {
                    let _ = history.append(&display_url, &title, now_ms());
                    self.refresh_about_history();
                }
            }
            return;
        }
        if display_url.is_empty()
            || display_url == "about:blank"
            || display_url.starts_with("oni://")
        {
            return;
        }
        let target = if display_url.starts_with("http://") || display_url.starts_with("https://")
        {
            display_url
        } else {
            tab.url.clone()
        };
        let reason = error_reason_slug(error_status);
        let code = if error_status > 0 { error_status as u32 } else { 0 };
        let err_url = error_page_url(&target, reason, code);
        tab.url = err_url.clone();
        tab.title.clear();
        tab.loading = true;
        let _ = tab.webview.load_url(&loadable_url(&err_url));
        self.push_state();
    }

    fn handle_download_started(&mut self, url: String, filename: String, path: String) {
        self.downloads.push(DownloadRow {
            filename,
            url,
            state: "baixando…".to_string(),
            path: Some(path),
        });
        if self.downloads.len() > 200 {
            let overflow = self.downloads.len() - 200;
            self.downloads.drain(0..overflow);
        }
        self.sync_about();
    }

    fn handle_download_completed(&mut self, url: String, filename: String, success: bool) {
        let state = if success { "concluído" } else { "falhou" };
        let idx = self
            .downloads
            .iter()
            .rposition(|r| r.state == "baixando…" && (r.filename == filename || (filename.is_empty() && r.url == url)));
        match idx {
            Some(i) => self.downloads[i].state = state.to_string(),
            None => {
                self.downloads.push(DownloadRow {
                    filename,
                    url,
                    state: state.to_string(),
                    path: None,
                });
                if self.downloads.len() > 200 {
                    let overflow = self.downloads.len() - 200;
                    self.downloads.drain(0..overflow);
                }
            }
        }
        self.sync_about();
    }


    pub fn handle_event(&mut self, event: UserEvent) {
        match event {
            UserEvent::ChromeMsg(body) => self.handle_chrome_message(&body),
            UserEvent::ContentMsg { tab_id, body } => {
                // Logs de console chegam de qualquer aba viva (o script injetado
                // só existe em páginas de conteúdo); alimentam o contexto da IA.
                if let Some(log) = parse_console_log(&body) {
                    if self.tabs.iter().any(|t| t.id == tab_id) {
                        let level = match log.level.as_str() {
                            "debug" => LogLevel::Debug,
                            "warn" => LogLevel::Warn,
                            "error" => LogLevel::Error,
                            _ => LogLevel::Info,
                        };
                        self.push_tab_log(tab_id, LogEntry::console(level, log.message));
                    }
                    return;
                }
                if Some(tab_id) == self.active {
                    let is_internal_tab = self
                        .tabs
                        .iter()
                        .find(|t| t.id == tab_id)
                        .is_some_and(|t| t.url.starts_with("oni://"));
                    if is_internal_tab {
                        if let Some(request) = ipc::parse_internal_request(&body) {
                            self.handle_internal_request(request);
                            return;
                        }
                    }
                    if let Some(action) = ipc::parse_content_action(&body) {
                        self.handle_content_action(action);
                    }
                }
            }
            UserEvent::DialogMsg(body) => self.handle_dialog_message(&body),
            UserEvent::Title { tab_id, title } => {
                let title = title.trim().to_string();
                if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
                    if !title.is_empty() && tab.title != title {
                        tab.title = title;
                    }
                }
                self.push_state();
            }
            UserEvent::Navigating { tab_id, url } => {
                if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
                    if !url.is_empty() && url != "about:blank" {
                        tab.url = url;
                    }
                }
                self.push_state();
            }
            UserEvent::PageLoad {
                tab_id,
                phase,
                url,
            } => self.handle_page_load(tab_id, phase, url),
            UserEvent::NewWindow { url } => {
                if is_navigation_allowed(&url) {
                    self.request_navigation(NavTarget::NewTab, url);
                } else {
                    eprintln!("[oni] nova janela bloqueada: {url}");
                }
            }
            UserEvent::TorRequired { tab_id, url } => {
                self.request_navigation(NavTarget::Tab(tab_id), url);
            }
            UserEvent::StartupTor { url } => {
                self.request_navigation(NavTarget::Active, url);
            }
            UserEvent::Eval { tag, value } => {
                if tag == "ai-context" {
                    self.handle_ai_context_eval(&value);
                    return;
                }
                if tag == "ai-tool-read" {
                    self.handle_ai_tool_read_eval(&value);
                    return;
                }
                if tag == "ai-tool-rect" {
                    self.handle_ai_tool_rect_eval(&value);
                    return;
                }
                if let Some(smoke) = self.smoke.as_mut() {
                    smoke.last_eval = Some((tag, value));
                }
            }
            UserEvent::TorState(state) => self.handle_tor_state(state),
            UserEvent::AdblockUpdateStarted => {
                self.sync_about();
                self.refresh_active_internal();
                self.push_state();
            }
            UserEvent::AdblockUpdateFinished(report) => {
                self.status = format!("Adblock: {}", report.message);
                self.sync_about();
                self.refresh_active_internal();
                self.push_state();
            }
            UserEvent::NavigationDone {
                tab_id,
                success,
                error_status,
                url,
            } => self.handle_navigation_done(tab_id, success, error_status, url),
            UserEvent::DownloadStarted {
                url,
                filename,
                path,
            } => self.handle_download_started(url, filename, path),
            UserEvent::DownloadCompleted {
                url,
                filename,
                success,
            } => self.handle_download_completed(url, filename, success),
            UserEvent::AiMsg(body) => self.handle_ai_message(&body),
            UserEvent::AiDelta { gen, text } => {
                if gen == self.ai_gen && self.ai_busy {
                    self.ai_stream_text.push_str(&text);
                    if let Some(panel) = &self.ai_panel {
                        let _ = panel.evaluate_script(&ai_delta_script(&text));
                    }
                }
            }
            UserEvent::AiDone {
                gen,
                finish_reason,
                tool_calls,
            } => {
                if gen != self.ai_gen || !self.ai_busy {
                    return;
                }
                if !tool_calls.is_empty() {
                    let round_text = self.ai_stream_text.trim().to_string();
                    self.ai_stream_text.clear();
                    let Some(lp) = self.ai_tool_loop.as_mut() else {
                        self.fail_ai_chat(gen, "estado do laço de ferramentas perdido.".to_string());
                        return;
                    };
                    lp.rounds = lp.rounds.saturating_add(1);
                    lp.messages.push(Message::assistant_with_tool_calls(
                        round_text,
                        tool_calls.clone(),
                    ));
                    lp.queue.extend(tool_calls);
                    self.ai_status = "Executando ferramenta…".to_string();
                    self.push_ai_state();
                    self.advance_ai_tool_queue();
                    return;
                }
                self.ai_busy = false;
                self.ai_tool_loop = None;
                self.ai_tool_prompt = None;
                let text = self.ai_stream_text.trim().to_string();
                self.ai_stream_text.clear();
                let content = if text.is_empty() {
                    "(sem resposta)".to_string()
                } else {
                    text
                };
                self.ai_messages.push(StoredAiMessage::assistant(content));
                if let Err(err) = self.ai_store.save_history(&self.ai_messages) {
                    self.ai_error = err;
                }
                self.ai_status = match finish_reason.as_deref() {
                    Some(reason) if !reason.trim().is_empty() => {
                        format!("Resposta concluída ({}).", reason.trim())
                    }
                    _ => "Resposta concluída.".to_string(),
                };
                self.push_ai_state();
                if let Some(panel) = &self.ai_panel {
                    let _ = panel.evaluate_script(&ai_done_script(finish_reason.as_deref()));
                }
            }
            UserEvent::AiContextShot { token, result } => {
                if self
                    .ai_context_capture
                    .as_ref()
                    .is_some_and(|capture| capture.token != token)
                {
                    return;
                }
                let Some(capture) = self.ai_context_capture.take() else {
                    return;
                };
                let mut context = capture.context;
                if let Ok(png) = result {
                    if screenshot::is_png(&png) {
                        context.screenshot_base64 = Some(screenshot::encode_png_base64(&png));
                    }
                }
                self.start_ai_stream(capture.prompt, Some(context));
            }
            UserEvent::AiToolShot { gen, result } => {
                if gen != self.ai_gen || !self.ai_busy {
                    return;
                }
                match result {
                    Ok(png) if screenshot::is_png(&png) => {
                        let b64 = screenshot::encode_png_base64(&png);
                        let bytes = png.len();
                        let truncated = b64.chars().count() > MAX_AI_TOOL_RESULT_CHARS;
                        let payload = serde_json::json!({
                            "ok": true,
                            "format": "png",
                            "bytes": bytes,
                            "base64": clip_chars(&b64, MAX_AI_TOOL_RESULT_CHARS),
                            "truncated": truncated,
                        });
                        self.finish_ai_tool_async(Ok(payload.to_string()));
                    }
                    Ok(_) => self.finish_ai_tool_async(Err("captura da viewport não é PNG".into())),
                    Err(err) => self.finish_ai_tool_async(Err(format!("captura falhou: {err}"))),
                }
            }
            UserEvent::VideoCandidate { tab_id, url, kind } => {
                if self.tabs.iter().any(|t| t.id == tab_id) {
                    self.push_tab_log(
                        tab_id,
                        LogEntry::network(LogLevel::Info, format!("Vídeo ({kind}): {url}")),
                    );
                }
            }
            UserEvent::AiError { gen, message } => {
                if gen == self.ai_gen && self.ai_busy {
                    self.ai_busy = false;
                    self.ai_tool_loop = None;
                    self.ai_tool_prompt = None;
                    let partial = self.ai_stream_text.trim().to_string();
                    self.ai_stream_text.clear();
                    if !partial.is_empty() {
                        self.ai_messages.push(StoredAiMessage::assistant(partial));
                        let _ = self.ai_store.save_history(&self.ai_messages);
                    }
                    self.ai_error = message;
                    self.ai_status = "Erro no envio.".to_string();
                    let error = self.ai_error.clone();
                    self.push_ai_state();
                    if let Some(panel) = &self.ai_panel {
                        let _ = panel.evaluate_script(&ai_error_script(&error));
                    }
                }
            }
            UserEvent::NetLog {
                tab_id,
                method,
                uri,
                status,
            } => {
                if self.tabs.iter().any(|t| t.id == tab_id) {
                    let method = method.trim();
                    let method = if method.is_empty() { "GET" } else { method };
                    let uri = uri.trim();
                    let (level, message) = if status > 0 {
                        let level = if status >= 500 {
                            LogLevel::Error
                        } else if status >= 400 {
                            LogLevel::Warn
                        } else {
                            LogLevel::Info
                        };
                        (level, format!("{method} {uri} → {status}"))
                    } else {
                        (
                            LogLevel::Warn,
                            format!("{method} {uri} → sem status"),
                        )
                    };
                    self.push_tab_log(tab_id, LogEntry::network(level, message));
                }
            }
        }
    }

    // ------------------------------------------------------------- rendering

    pub fn push_state(&mut self) {
        let active_id = self.active.unwrap_or(0);
        let window_title = self
            .tabs
            .iter()
            .find(|t| Some(t.id) == self.active)
            .map(tab_title)
            .unwrap_or_else(|| "oni".to_string());
        self.window.set_title(&format!("{window_title} — oni"));

        let views: Vec<TabView> = self
            .tabs
            .iter()
            .map(|tab| {
                let is_active = Some(tab.id) == self.active;
                TabView {
                    id: tab.id,
                    title: tab_title(tab),
                    url: tab.url.clone(),
                    loading: tab.loading,
                    can_go_back: is_active && tab.webview.can_go_back().unwrap_or(false),
                    can_go_forward: is_active && tab.webview.can_go_forward().unwrap_or(false),
                }
            })
            .collect();

        let tor = self.tor_view();
        let script = ipc::state_script(active_id, &self.status, &views, &tor);
        if let Err(err) = self.chrome.evaluate_script(&script) {
            eprintln!("[oni] falha ao atualizar o chrome: {err}");
        }
    }

    // ----------------------------------------------------------------- smoke

    pub fn smoke_active(&self) -> bool {
        self.smoke.is_some()
    }

    fn set_smoke_phase(&mut self, phase: u8) {
        if let Some(smoke) = self.smoke.as_mut() {
            smoke.phase = phase;
            smoke.phase_since = Instant::now();
            smoke.last_eval = None;
        }
    }

    fn eval_chrome(&mut self, tag: &str, script: &str) {
        let proxy = self.proxy.clone();
        let tag = tag.to_string();
        if let Err(err) = self.chrome.evaluate_script_with_callback(script, move |value| {
            let _ = proxy.send_event(UserEvent::Eval {
                tag: tag.clone(),
                value,
            });
        }) {
            eprintln!("[smoke] evaluate_script_with_callback falhou: {err}");
        }
    }

    fn eval_dialog(&mut self, tag: &str, script: &str) {
        let proxy = self.proxy.clone();
        let tag = tag.to_string();
        let Some(dialog) = &self.dialog else {
            eprintln!("[smoke] diálogo não existe");
            return;
        };
        if let Err(err) = dialog.evaluate_script_with_callback(script, move |value| {
            let _ = proxy.send_event(UserEvent::Eval {
                tag: tag.clone(),
                value,
            });
        }) {
            eprintln!("[smoke] evaluate_script_with_callback (diálogo) falhou: {err}");
        }
    }

    fn eval_ai(&mut self, tag: &str, script: &str) {
        let proxy = self.proxy.clone();
        let tag = tag.to_string();
        let Some(panel) = &self.ai_panel else {
            eprintln!("[smoke] painel de IA não existe");
            return;
        };
        if let Err(err) = panel.evaluate_script_with_callback(script, move |value| {
            let _ = proxy.send_event(UserEvent::Eval {
                tag: tag.clone(),
                value,
            });
        }) {
            eprintln!("[smoke] evaluate_script_with_callback (IA) falhou: {err}");
        }
    }

    fn post_from_ai(&mut self, message: &str) {
        let script = format!(
            "window.ipc && window.ipc.postMessage({});",
            serde_json::to_string(message).unwrap_or_else(|_| "\"\"".to_string())
        );
        let Some(panel) = &self.ai_panel else {
            eprintln!("[smoke] painel de IA não existe para post");
            return;
        };
        if let Err(err) = panel.evaluate_script(&script) {
            eprintln!("[smoke] evaluate_script (IA) falhou: {err}");
        }
    }

    fn post_from_chrome(&mut self, message: &str) {
        let script = format!(
            "window.ipc && window.ipc.postMessage({});",
            serde_json::to_string(message).unwrap_or_else(|_| "\"\"".to_string())
        );
        if let Err(err) = self.chrome.evaluate_script(&script) {
            eprintln!("[smoke] evaluate_script falhou: {err}");
        }
    }

    fn post_from_dialog(&mut self, message: &str) {
        let script = format!(
            "window.ipc && window.ipc.postMessage({});",
            serde_json::to_string(message).unwrap_or_else(|_| "\"\"".to_string())
        );
        let Some(dialog) = &self.dialog else {
            eprintln!("[smoke] diálogo não existe para post");
            return;
        };
        if let Err(err) = dialog.evaluate_script(&script) {
            eprintln!("[smoke] evaluate_script (diálogo) falhou: {err}");
        }
    }

    fn eval_tab(&mut self, tag: &str, script: &str) {
        let proxy = self.proxy.clone();
        let tag = tag.to_string();
        let Some(tab) = self.tabs.iter().find(|t| Some(t.id) == self.active) else {
            eprintln!("[smoke] aba ativa não existe para eval");
            return;
        };
        if let Err(err) = tab.webview.evaluate_script_with_callback(script, move |value| {
            let _ = proxy.send_event(UserEvent::Eval {
                tag: tag.clone(),
                value,
            });
        }) {
            eprintln!("[smoke] evaluate_script_with_callback (aba) falhou: {err}");
        }
    }

    fn post_from_tab(&mut self, message: &str) {
        let script = format!(
            "window.ipc && window.ipc.postMessage({});",
            serde_json::to_string(message).unwrap_or_else(|_| "\"\"".to_string())
        );
        if let Some(tab) = self.tabs.iter().find(|t| Some(t.id) == self.active) {
            if let Err(err) = tab.webview.evaluate_script(&script) {
                eprintln!("[smoke] evaluate_script (aba) falhou: {err}");
            }
        }
    }

    fn active_tab_summary(&self) -> (String, String, bool) {
        self.tabs
            .iter()
            .find(|t| Some(t.id) == self.active)
            .map(|t| (t.url.clone(), tab_title(t), t.loading))
            .unwrap_or_default()
    }

    fn fail_smoke(&mut self, reason: &str, code: i32) -> ! {
        let (phase, ipc, loaded) = self
            .smoke
            .as_ref()
            .map(|s| (s.phase, s.saw_chrome_ipc, s.saw_load_finished))
            .unwrap_or((0, false, false));
        eprintln!(
            "[smoke] FAIL phase={phase} dialog={:?} pending={} tor={:?} chrome_ipc={ipc} load_finished={loaded}: {reason}",
            self.dialog_mode,
            self.pending_nav.is_some(),
            self.tor_state
        );
        std::process::exit(code);
    }

    fn smoke_take_eval(&mut self, tag: &str) -> Option<Result<serde_json::Value, String>> {
        let matched = self
            .smoke
            .as_ref()
            .and_then(|s| s.last_eval.clone())
            .filter(|(t, _)| t == tag)?;
        match eval_json(&matched.1) {
            Ok(value) => Some(Ok(value)),
            Err(err) => Some(Err(err)),
        }
    }

    /// v2.9 — semeia achados/histórico/capturas antigos para testar retenção.
    fn smoke_seed_data_fixtures(&mut self, now: u64) -> Result<(), String> {
        use oni_vault::{FindingMeta, FindingSource, Level};
        let day = 86_400_000u64;
        let old = now.saturating_sub(400 * day);
        let recent = now.saturating_sub(day);
        let store = data::findings_store(&self.data_dir);
        let make = |id: &str, host: &str, level: Level, captured: u64| FindingMeta {
            id: id.to_string(),
            label: String::new(),
            level,
            host: host.to_string(),
            url: format!("https://{host}/"),
            title: format!("Achado {id}"),
            source: FindingSource::ManualClearnet,
            category: "smoke".to_string(),
            rule_id: "smoke-rule".to_string(),
            captured_at_ms: captured,
            evidence_hash: "hash-smoke".to_string(),
            status: "novo".to_string(),
        };
        store
            .save(
                &make("smoke-normal-old", "old-normal.example", Level::Normal, old),
                r#"{"summary":"normal antigo"}"#.as_bytes(),
            )
            .map_err(|err| format!("fixture normal antiga: {err}"))?;
        store
            .save(
                &make("smoke-normal-new", "new-normal.example", Level::Normal, recent),
                r#"{"summary":"normal recente"}"#.as_bytes(),
            )
            .map_err(|err| format!("fixture normal recente: {err}"))?;
        store
            .save(
                &make("smoke-critico-old", "critico.example", Level::Critico, old),
                r#"{"summary":"crítico antigo"}"#.as_bytes(),
            )
            .map_err(|err| format!("fixture critico: {err}"))?;

        let cap = data::captures_dir(&self.data_dir);
        let _ = std::fs::remove_dir_all(&cap);
        std::fs::create_dir_all(&cap).map_err(|err| format!("captures dir: {err}"))?;
        let old_cap = cap.join("old.png");
        let new_cap = cap.join("new.png");
        std::fs::write(&old_cap, b"old").map_err(|err| format!("captura antiga: {err}"))?;
        std::fs::write(&new_cap, b"new").map_err(|err| format!("captura nova: {err}"))?;
        let old_time = SystemTime::now()
            .checked_sub(Duration::from_secs(400 * 86_400))
            .unwrap_or(UNIX_EPOCH);
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&old_cap)
            .map_err(|err| format!("abrir captura antiga: {err}"))?;
        file.set_times(std::fs::FileTimes::new().set_modified(old_time))
            .map_err(|err| format!("mtime captura antiga: {err}"))?;

        let _ = std::fs::remove_dir_all(data::exports_dir(&self.data_dir));

        if let Some(history) = self.history.as_mut() {
            history
                .append("https://old.example/", "Antigo", old)
                .map_err(|err| format!("histórico antigo: {err}"))?;
        } else {
            return Err("history store ausente no smoke".to_string());
        }
        Ok(())
    }

    /// v2.9 — confere os arquivos exportados (JSON/HTML) de cada achado.
    fn smoke_check_exports(&self) -> Result<(), String> {
        let store = data::findings_store(&self.data_dir);
        let list = store.list().map_err(|err| format!("list findings: {err}"))?;
        if list.len() != 2 {
            return Err(format!(
                "esperava 2 achados após retenção, veio {}",
                list.len()
            ));
        }
        if list[0].id != "smoke-critico-old" || data::level_name(list[0].level) != "CRITICO" {
            return Err(format!(
                "CRITICO deveria vir primeiro: {:?}",
                list.iter().map(|meta| meta.id.as_str()).collect::<Vec<_>>()
            ));
        }
        let out_dir = data::exports_dir(&self.data_dir);
        for meta in &list {
            let json_path = out_dir.join(data::report_filename(&meta.label, "json"));
            let html_path = out_dir.join(data::report_filename(&meta.label, "html"));
            let json_text = std::fs::read_to_string(&json_path)
                .map_err(|err| format!("export JSON ausente {}: {err}", json_path.display()))?;
            let value: serde_json::Value = serde_json::from_str(&json_text)
                .map_err(|err| format!("export JSON inválido: {err}"))?;
            let is_critico = meta.id == "smoke-critico-old";
            let expected_level = if is_critico { "CRITICO" } else { "NORMAL" };
            if value.get("level").and_then(|v| v.as_str()) != Some(expected_level) {
                return Err(format!("level errado no JSON de {}: {json_text}", meta.id));
            }
            if value.get("label").and_then(|v| v.as_str()) != Some(meta.label.as_str()) {
                return Err(format!("label errado no JSON de {}", meta.id));
            }
            if value.get("critical").and_then(|v| v.as_bool()) != Some(is_critico) {
                return Err(format!("critical errado no JSON de {}", meta.id));
            }
            let html_text = std::fs::read_to_string(&html_path)
                .map_err(|err| format!("export HTML ausente {}: {err}", html_path.display()))?;
            let json_name = json_path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let html_name = html_path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if is_critico {
                if !json_name.ends_with(" CRITICO.json") || !html_name.ends_with(" CRITICO.html") {
                    return Err(format!(
                        "nome do export não mantém CRITICO: {json_name} / {html_name}"
                    ));
                }
                for needle in [
                    "#b91c1c",
                    "class=\"banner critico\"",
                    "class=\"box critico\"",
                    ">CRITICO<",
                    meta.label.as_str(),
                ] {
                    if !html_text.contains(needle) {
                        return Err(format!("HTML CRITICO sem {needle:?}"));
                    }
                }
            } else {
                for needle in ["badge normal", ">NORMAL<", meta.label.as_str()] {
                    if !html_text.contains(needle) {
                        return Err(format!("HTML Normal sem {needle:?}"));
                    }
                }
                if html_text.contains("class=\"banner critico\"")
                    || html_text.contains("class=\"box critico\"")
                {
                    return Err("HTML Normal recebeu destaque CRITICO".to_string());
                }
            }
        }
        Ok(())
    }

    /// v2.9 — restaura o backup numa instalação nova (outra pasta) e rejeita senha errada.
    fn smoke_check_portable_restore(&self, bytes: &[u8]) -> Result<(), String> {
        let base = std::env::temp_dir().join(format!(
            "oni-smoke-restore-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let fresh = base.join("fresh");
        let wrong = base.join("wrong");
        std::fs::create_dir_all(&fresh).map_err(|err| format!("fresh dir: {err}"))?;
        std::fs::create_dir_all(&wrong).map_err(|err| format!("wrong dir: {err}"))?;
        let result = (|| -> Result<(), String> {
            let report = data::restore_backup_bytes(&fresh, "senha-oni-v2.9", bytes, now_ms())
                .map_err(|err| format!("restore em instalação nova falhou: {err}"))?;
            if report.findings_restored != 2 {
                return Err(format!(
                    "restore novos: esperava 2 achados, veio {}",
                    report.findings_restored
                ));
            }
            if !report.config_restored {
                return Err("restore novos: configuração não restaurada".to_string());
            }
            if report.history_restored == 0 {
                return Err("restore novos: histórico vazio".to_string());
            }
            let store = data::findings_store(&fresh);
            let list = store.list().map_err(|err| format!("restore list: {err}"))?;
            if list.len() != 2
                || list[0].id != "smoke-critico-old"
                || data::level_name(list[0].level) != "CRITICO"
            {
                return Err("restore novos: achados fora de ordem ou CRITICO ausente".to_string());
            }
            let json = data::export_report_json(&store, "smoke-critico-old")
                .map_err(|err| format!("restore export JSON: {err}"))?;
            let value: serde_json::Value = serde_json::from_str(&json.content)
                .map_err(|err| format!("restore export JSON inválido: {err}"))?;
            if value.get("level").and_then(|v| v.as_str()) != Some("CRITICO") {
                return Err("restore novos: export perdeu severidade CRITICO".to_string());
            }
            if !json.filename.ends_with(" CRITICO.json") {
                return Err(format!(
                    "restore novos: nome sem rótulo CRITICO: {}",
                    json.filename
                ));
            }
            let err = data::restore_backup_bytes(&wrong, "senha-errada-123", bytes, now_ms());
            if !matches!(
                err,
                Err(data::DataError::Vault(oni_vault::VaultError::WrongPassword))
            ) {
                return Err(format!(
                    "senha errada deveria falhar com WrongPassword: {err:?}"
                ));
            }
            let leftovers = std::fs::read_dir(&wrong).map(|dir| dir.count()).unwrap_or(1);
            if leftovers != 0 {
                return Err("senha errada gravou arquivos no destino".to_string());
            }
            Ok(())
        })();
        let _ = std::fs::remove_dir_all(&base);
        result
    }

    /// v2.9 — estado atual da última ação de dados (status, sucesso).
    fn smoke_data_status(&self) -> (Option<String>, Option<bool>) {
        self.about_state
            .lock()
            .map(|guard| (guard.data_status.clone(), guard.data_ok))
            .unwrap_or((None, None))
    }

    /// v2.9 — confere retenção aplicada (achados, capturas, histórico e config).
    fn smoke_verify_retention(&self) -> Result<(), String> {
        let store = data::findings_store(&self.data_dir);
        let list = store.list().map_err(|err| format!("list findings: {err}"))?;
        let ids: Vec<&str> = list.iter().map(|meta| meta.id.as_str()).collect();
        if list.len() != 2 || ids != vec!["smoke-critico-old", "smoke-normal-new"] {
            return Err(format!(
                "retenção manteve achados errados (esperava critico-old + normal-new): {ids:?}"
            ));
        }
        if data::level_name(list[0].level) != "CRITICO" {
            return Err("CRITICO deveria vir primeiro após retenção".to_string());
        }
        let cap = data::captures_dir(&self.data_dir);
        if cap.join("old.png").exists() {
            return Err("captura antiga não foi removida".to_string());
        }
        if !cap.join("new.png").exists() {
            return Err("captura recente foi removida".to_string());
        }
        let entries = self
            .history
            .as_ref()
            .ok_or_else(|| "history store ausente".to_string())?
            .entries()
            .map_err(|err| format!("history entries: {err}"))?;
        if entries.iter().any(|entry| entry.url.contains("old.example")) {
            return Err("histórico antigo não foi removido".to_string());
        }
        if entries.is_empty() {
            return Err("retenção apagou histórico recente".to_string());
        }
        let data = self.config.settings().data.clone();
        if (data.history_days, data.captures_days, data.reports_days) != (90, 30, 180) {
            return Err(format!(
                "config de retenção não persistiu: {:?}",
                (data.history_days, data.captures_days, data.reports_days)
            ));
        }
        let (status, ok) = self.smoke_data_status();
        if ok != Some(true) {
            return Err(format!("data_ok esperado true após retenção: {status:?}"));
        }
        let guard = self
            .about_state
            .lock()
            .map_err(|_| "about_state envenenado".to_string())?;
        if guard.findings_total != 2 || guard.findings_critico != 1 {
            return Err(format!(
                "resumo de achados errado: total={} critico={}",
                guard.findings_total, guard.findings_critico
            ));
        }
        if guard.retention_history_days != 90
            || guard.retention_captures_days != 30
            || guard.retention_reports_days != 180
        {
            return Err("AboutState não refletiu a retenção salva".to_string());
        }
        if guard.backup_exists {
            return Err("backup não deveria existir antes da criação".to_string());
        }
        Ok(())
    }

    /// v2.9 — confere o backup criado e o resumo no estado.
    fn smoke_verify_backup_file(&self) -> Result<Vec<u8>, String> {
        let path = data::default_backup_path(&self.data_dir);
        let bytes = std::fs::read(&path)
            .map_err(|err| format!("backup ausente em {}: {err}", path.display()))?;
        if bytes.is_empty() {
            return Err("backup criado vazio".to_string());
        }
        let guard = self
            .about_state
            .lock()
            .map_err(|_| "about_state envenenado".to_string())?;
        if !guard.backup_exists || guard.backup_size_bytes != bytes.len() as u64 {
            return Err(format!(
                "resumo do backup errado: exists={} size={} real={}",
                guard.backup_exists,
                guard.backup_size_bytes,
                bytes.len()
            ));
        }
        Ok(bytes)
    }

    /// v2.9 — confere o profile após o restore in-place.
    fn smoke_verify_restore_in_place(&self) -> Result<(), String> {
        let store = data::findings_store(&self.data_dir);
        let list = store.list().map_err(|err| format!("list findings: {err}"))?;
        if list.len() != 2
            || list[0].id != "smoke-critico-old"
            || data::level_name(list[0].level) != "CRITICO"
        {
            return Err(format!(
                "restore in-place: achados errados: {:?}",
                list.iter().map(|meta| meta.id.as_str()).collect::<Vec<_>>()
            ));
        }
        let entries = self
            .history
            .as_ref()
            .ok_or_else(|| "history store ausente após restore".to_string())?
            .entries()
            .map_err(|err| format!("history entries pós-restore: {err}"))?;
        if entries.is_empty() {
            return Err("restore in-place não recuperou histórico".to_string());
        }
        let settings = self.config.settings();
        settings
            .validate()
            .map_err(|err| format!("config restaurada inválida: {err}"))?;
        if (settings.data.history_days, settings.data.captures_days, settings.data.reports_days)
            != (90, 30, 180)
        {
            return Err("restore in-place perdeu a configuração de retenção".to_string());
        }
        if !self.ai_messages.is_empty() || self.ai_history_loaded || self.ai_tool_prompt.is_some() {
            return Err("restore in-place não limpo o estado em memória da IA".to_string());
        }
        let guard = self
            .about_state
            .lock()
            .map_err(|_| "about_state envenenado".to_string())?;
        if guard.findings_total != 2 || guard.findings_critico != 1 {
            return Err(format!(
                "resumo pós-restore errado: total={} critico={}",
                guard.findings_total, guard.findings_critico
            ));
        }
        if !guard.backup_exists {
            return Err("backup deveria continuar existindo após restore".to_string());
        }
        Ok(())
    }

    /// v2.9 — confere o profile após o wipe manual confirmado.
    fn smoke_verify_wipe(&self) -> Result<(), String> {
        let summary = data::profile_summary(&self.data_dir);
        if summary.findings_total != 0 {
            return Err(format!(
                "wipe manteve {} achados no vault",
                summary.findings_total
            ));
        }
        if !summary.backup_exists {
            return Err("wipe removeu o backup criptografado".to_string());
        }
        let entries = self
            .history
            .as_ref()
            .ok_or_else(|| "history store ausente após wipe".to_string())?
            .entries()
            .map_err(|err| format!("history entries pós-wipe: {err}"))?;
        if !entries.is_empty() {
            return Err(format!("wipe manteve {} entradas de histórico", entries.len()));
        }
        if data::permissions_path(&self.data_dir).exists() {
            return Err("wipe manteve permissions.json".to_string());
        }
        if data::exports_dir(&self.data_dir).exists() {
            return Err("wipe manteve exports/".to_string());
        }
        if data::captures_dir(&self.data_dir).exists() {
            return Err("wipe manteve captures/".to_string());
        }
        if data::findings_store(&self.data_dir).list().map(|l| !l.is_empty()).unwrap_or(true) {
            return Err("wipe manteve vault de achados".to_string());
        }
        let settings = self.config.settings();
        settings
            .validate()
            .map_err(|err| format!("config pós-wipe inválida: {err}"))?;
        if (settings.data.history_days, settings.data.captures_days, settings.data.reports_days)
            != (90, 30, 180)
        {
            return Err(format!(
                "config pós-wipe não voltou ao padrão: {:?}",
                (settings.data.history_days, settings.data.captures_days, settings.data.reports_days)
            ));
        }
        if self.ai_tool_prompt.is_some() || self.ai_history_loaded {
            return Err("wipe não limpo estado da IA".to_string());
        }
        let guard = self
            .about_state
            .lock()
            .map_err(|_| "about_state envenenado".to_string())?;
        if guard.findings_total != 0 || guard.findings_critico != 0 {
            return Err("AboutState manteve contagem de achados após wipe".to_string());
        }
        if guard.retention_history_days != 90 {
            return Err("AboutState não recarregou retenção padrão após wipe".to_string());
        }
        Ok(())
    }

    /// Avança o roteiro do `--smoke` (ver `Smoke`). Sai com 0 no PASS, 1 no FAIL.
    pub fn tick_smoke(&mut self) {
        let Some(smoke) = self.smoke.as_ref() else {
            return;
        };
        let phase = smoke.phase;
        let since = smoke.phase_since.elapsed();
        if smoke.started.elapsed() > Duration::from_secs(180) {
            self.fail_smoke("timeout de 180s", 1);
        }
        match phase {
            0 => {
                // A aba inicial agora é a página interna `oni://start`.
                let (url, title, loading) = self.active_tab_summary();
                let start_ready = url == START_URL && !loading && !title.is_empty();
                if start_ready && since >= Duration::from_millis(1500) {
                    if title != "Início — oni" {
                        self.fail_smoke(
                            &format!("título inesperado na aba inicial: {title:?}"),
                            1,
                        );
                    }
                    self.set_smoke_phase(1);
                    self.post_from_chrome(r#"{"type":"navigate","url":"https://example.com/"}"#);
                } else if since >= Duration::from_secs(12) {
                    self.fail_smoke(
                        &format!(
                            "aba inicial interna não carregou (url={url:?}, title={title:?}, loading={loading})"
                        ),
                        1,
                    );
                }
            }
            1 => {
                if self.smoke.as_ref().map(|s| s.saw_load_finished).unwrap_or(false) {
                    self.set_smoke_phase(2);
                    self.post_from_chrome(r#"{"type":"newTab"}"#);
                }
            }
            2 => {
                if since >= Duration::from_millis(1500) {
                    self.set_smoke_phase(3);
                    let state = self.smoke.as_ref().map(|s| !s.saw_chrome_ipc).unwrap_or(true);
                    if state {
                        self.fail_smoke("chrome não reportou IPC de navigate", 1);
                    }
                    self.eval_chrome(
                        "tabs",
                        "JSON.stringify(window.__oni && window.__oni.getState ? window.__oni.getState() : null)",
                    );
                }
            }
            3 => {
                if let Some(result) = self.smoke_take_eval("tabs") {
                    match result.and_then(|value| {
                        let raw = serde_json::to_string(&value).unwrap_or_default();
                        check_state(&raw, 2, 2, None)
                    }) {
                        Ok(()) => {
                            self.set_smoke_phase(4);
                            self.post_from_chrome(r#"{"type":"closeTab","tabId":2}"#);
                        }
                        Err(reason) => self.fail_smoke(&reason, 1),
                    }
                }
            }
            4 => {
                if since >= Duration::from_millis(1200) {
                    self.set_smoke_phase(5);
                    self.eval_chrome(
                        "after-close",
                        "JSON.stringify(window.__oni && window.__oni.getState ? window.__oni.getState() : null)",
                    );
                }
            }
            5 => {
                if let Some(result) = self.smoke_take_eval("after-close") {
                    match result.and_then(|value| {
                        let raw = serde_json::to_string(&value).unwrap_or_default();
                        check_state(&raw, 1, 1, Some("https://example.com"))
                    }) {
                        Ok(()) => {
                            self.set_smoke_phase(6);
                            self.post_from_chrome(
                                r#"{"type":"navigate","url":"javascript:alert(1)"}"#,
                            );
                        }
                        Err(reason) => self.fail_smoke(&reason, 1),
                    }
                }
            }
            6 => {
                if since >= Duration::from_millis(500) {
                    self.set_smoke_phase(7);
                    self.eval_chrome(
                        "blocked",
                        "JSON.stringify(window.__oni && window.__oni.getState ? window.__oni.getState() : null)",
                    );
                }
            }
            7 => {
                if let Some(result) = self.smoke_take_eval("blocked") {
                    let parsed = match result {
                        Ok(value) => value,
                        Err(reason) => self.fail_smoke(&reason, 1),
                    };
                    let status = parsed
                        .get("status")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let tabs_ok = parsed
                        .get("tabs")
                        .and_then(|t| t.as_array())
                        .map(|t| t.len() == 1)
                        .unwrap_or(false);
                    if !(status.contains("bloqueado") && tabs_ok) {
                        self.fail_smoke(&format!("esperava status de bloqueio, veio {parsed}"), 1);
                    }
                    // v2.2: `.onion` com Tor desligado abre o prompt, sem navegar.
                    self.set_smoke_phase(8);
                    let msg = format!(
                        r#"{{"type":"navigate","url":"{}"}}"#,
                        SMOKE_ONION_HOST
                    );
                    self.post_from_chrome(&msg);
                }
            }
            8 => {
                if since >= Duration::from_millis(700) {
                    if self.dialog_mode != DialogMode::Prompt {
                        self.fail_smoke("prompt do Tor não abriu para .onion", 1);
                    }
                    if self.pending_nav.is_none() {
                        self.fail_smoke("navegação .onion não ficou pendente", 1);
                    }
                    self.set_smoke_phase(9);
                    self.eval_dialog(
                        "dialog-prompt",
                        "JSON.stringify(window.__oni && window.__oni.dialog ? window.__oni.dialog.getState() : null)",
                    );
                }
            }
            9 => {
                if let Some(result) = self.smoke_take_eval("dialog-prompt") {
                    let value = match result {
                        Ok(value) => value,
                        Err(reason) => self.fail_smoke(&reason, 1),
                    };
                    let mode = value.get("mode").and_then(|v| v.as_str()).unwrap_or("");
                    let host = value.get("host").and_then(|v| v.as_str()).unwrap_or("");
                    let active_url = self
                        .tabs
                        .iter()
                        .find(|t| Some(t.id) == self.active)
                        .map(|t| t.url.clone())
                        .unwrap_or_default();
                    if mode != "prompt" || host != SMOKE_ONION_HOST {
                        self.fail_smoke(&format!("diálogo inesperado: {value}"), 1);
                    }
                    if !active_url.starts_with("https://example.com") {
                        self.fail_smoke(&format!("aba navegou para .onion sem Tor: {active_url}"), 1);
                    }
                    if !matches!(self.tor_state, TorState::Off) {
                        self.fail_smoke("motor Tor não deveria estar ligado", 1);
                    }
                    // Cancela pelo IPC real do diálogo.
                    self.set_smoke_phase(10);
                    self.post_from_dialog(r#"{"type":"torDialog","action":"cancel"}"#);
                }
            }
            10 => {
                if since >= Duration::from_millis(600) {
                    if self.dialog_mode != DialogMode::Hidden || self.pending_nav.is_some() {
                        self.fail_smoke("cancelar no prompt não fechou o diálogo", 1);
                    }
                    if !self.status.contains("cancelado") {
                        self.fail_smoke(&format!("status após cancelar: {:?}", self.status), 1);
                    }
                    // Carregar: prompt -> progresso -> cancelar para o motor.
                    self.set_smoke_phase(11);
                    let msg = format!(
                        r#"{{"type":"navigate","url":"{}"}}"#,
                        SMOKE_ONION_HOST
                    );
                    self.post_from_chrome(&msg);
                }
            }
            11 => {
                if since >= Duration::from_millis(600) {
                    if self.dialog_mode != DialogMode::Prompt {
                        self.fail_smoke("prompt não reabriu para .onion", 1);
                    }
                    self.set_smoke_phase(12);
                    self.post_from_dialog(r#"{"type":"torDialog","action":"load","dontAsk":false}"#);
                }
            }
            12 => {
                if since >= Duration::from_millis(700) {
                    if self.dialog_mode != DialogMode::Progress {
                        self.fail_smoke(
                            &format!("esperava diálogo em progresso, veio {:?} (tor={:?})", self.dialog_mode, self.tor_state),
                            1,
                        );
                    }
                    if !matches!(self.tor_state, TorState::Starting { .. }) {
                        self.fail_smoke(&format!("motor Tor não iniciou: {:?}", self.tor_state), 1);
                    }
                    self.set_smoke_phase(13);
                    self.post_from_dialog(r#"{"type":"torDialog","action":"cancel"}"#);
                }
            }
            13 => {
                if since >= Duration::from_millis(700) {
                    if self.dialog_mode != DialogMode::Hidden || self.pending_nav.is_some() {
                        self.fail_smoke("cancelar o progresso não fechou o diálogo", 1);
                    }
                    if matches!(self.tor_state, TorState::Ready) {
                        self.fail_smoke("motor Tor ficou pronto após cancelar", 1);
                    }
                    // v2.3: navegação para página interna pelo omnibox.
                    self.set_smoke_phase(14);
                    self.post_from_chrome(r#"{"type":"navigate","url":"oni://version"}"#);
                }
            }
            14 => {
                let saw = self.smoke.as_ref().is_some_and(|s| s.saw_version_load);
                let (_, _, loading) = self.active_tab_summary();
                if saw && !loading {
                    self.set_smoke_phase(15);
                    self.eval_chrome(
                        "state-version",
                        "JSON.stringify(window.__oni && window.__oni.getState ? window.__oni.getState() : null)",
                    );
                }
            }
            15 => {
                if let Some(result) = self.smoke_take_eval("state-version") {
                    match result.and_then(|value| {
                        let raw = serde_json::to_string(&value).unwrap_or_default();
                        check_state(&raw, 1, 1, Some("oni://version"))
                    }) {
                        Ok(()) => {
                            self.set_smoke_phase(16);
                            self.eval_tab(
                                "dom-version",
                                "JSON.stringify({title: document.title, h1: (document.querySelector('h1') || {}).textContent || '', ver: (document.querySelector('.version-number') || {}).textContent || '', href: location.href})",
                            );
                        }
                        Err(reason) => self.fail_smoke(&reason, 1),
                    }
                }
            }
            16 => {
                if let Some(result) = self.smoke_take_eval("dom-version") {
                    let value = match result {
                        Ok(value) => value,
                        Err(reason) => self.fail_smoke(&reason, 1),
                    };
                    let h1 = value.get("h1").and_then(|v| v.as_str()).unwrap_or("");
                    let ver = value.get("ver").and_then(|v| v.as_str()).unwrap_or("");
                    let href = value.get("href").and_then(|v| v.as_str()).unwrap_or("");
                    if h1 != "Versão" || !ver.contains(VERSION) || !href.starts_with("http://oni.version") {
                        self.fail_smoke(&format!("página oni://version inesperada: {value}"), 1);
                    }
                    // Ação interna real via IPC do conteúdo (navigate).
                    self.set_smoke_phase(17);
                    self.post_from_tab(
                        r#"{"type":"internal","action":"navigate","url":"oni://tor"}"#,
                    );
                }
            }
            17 => {
                let saw = self.smoke.as_ref().is_some_and(|s| s.saw_tor_page_load);
                let (_, _, loading) = self.active_tab_summary();
                if saw && !loading {
                    self.set_smoke_phase(18);
                    self.eval_chrome(
                        "state-tor",
                        "JSON.stringify(window.__oni && window.__oni.getState ? window.__oni.getState() : null)",
                    );
                }
            }
            18 => {
                if let Some(result) = self.smoke_take_eval("state-tor") {
                    match result.and_then(|value| {
                        let raw = serde_json::to_string(&value).unwrap_or_default();
                        check_state(&raw, 1, 1, Some("oni://tor"))
                    }) {
                        Ok(()) => {
                            self.set_smoke_phase(19);
                            self.eval_tab(
                                "dom-tor",
                                "JSON.stringify({h1: (document.querySelector('h1') || {}).textContent || '', hasRoute: document.body.innerText.indexOf('tudo pelo Tor') !== -1, href: location.href})",
                            );
                        }
                        Err(reason) => self.fail_smoke(&reason, 1),
                    }
                }
            }
            19 => {
                if let Some(result) = self.smoke_take_eval("dom-tor") {
                    let value = match result {
                        Ok(value) => value,
                        Err(reason) => self.fail_smoke(&reason, 1),
                    };
                    let h1 = value.get("h1").and_then(|v| v.as_str()).unwrap_or("");
                    let has_route = value.get("hasRoute").and_then(|v| v.as_bool()).unwrap_or(false);
                    let href = value.get("href").and_then(|v| v.as_str()).unwrap_or("");
                    if h1 != "Motor Tor" || !has_route || !href.starts_with("http://oni.tor") {
                        self.fail_smoke(&format!("página oni://tor inesperada: {value}"), 1);
                    }
                    self.set_smoke_phase(20);
                    self.post_from_tab(
                        r#"{"type":"internal","action":"navigate","url":"oni://history"}"#,
                    );
                }
            }
            20 => {
                let saw = self.smoke.as_ref().is_some_and(|s| s.saw_history_load);
                let (_, _, loading) = self.active_tab_summary();
                if saw && !loading {
                    self.set_smoke_phase(21);
                    self.eval_tab(
                        "dom-history",
                        "JSON.stringify({h1: (document.querySelector('h1') || {}).textContent || '', text: document.body.innerText})",
                    );
                }
            }
            21 => {
                if let Some(result) = self.smoke_take_eval("dom-history") {
                    let value = match result {
                        Ok(value) => value,
                        Err(reason) => self.fail_smoke(&reason, 1),
                    };
                    let h1 = value.get("h1").and_then(|v| v.as_str()).unwrap_or("");
                    let text = value.get("text").and_then(|v| v.as_str()).unwrap_or("");
                    if h1 != "Histórico" || !text.contains("example.com") {
                        self.fail_smoke(
                            &format!("página oni://history sem a visita a example.com: h1={h1:?}"),
                            1,
                        );
                    }
                    // v2.4: zoom pelos atalhos/IPC do chrome.
                    self.set_smoke_phase(22);
                    self.post_from_chrome(r#"{"type":"zoomIn"}"#);
                }
            }
            22 => {
                if since >= Duration::from_millis(400) {
                    let zoom = self
                        .tabs
                        .iter()
                        .find(|t| Some(t.id) == self.active)
                        .map(|t| t.zoom)
                        .unwrap_or(0.0);
                    if (zoom - 1.1).abs() > 1e-6 || !self.status.contains("Zoom: 110%") {
                        self.fail_smoke(
                            &format!("zoomIn inesperado: zoom={zoom} status={:?}", self.status),
                            1,
                        );
                    }
                    self.set_smoke_phase(23);
                    self.post_from_chrome(r#"{"type":"zoomReset"}"#);
                }
            }
            23 => {
                if since >= Duration::from_millis(400) {
                    let zoom = self
                        .tabs
                        .iter()
                        .find(|t| Some(t.id) == self.active)
                        .map(|t| t.zoom)
                        .unwrap_or(0.0);
                    if (zoom - 1.0).abs() > 1e-6 || !self.status.contains("Zoom: 100%") {
                        self.fail_smoke(
                            &format!("zoomReset inesperado: zoom={zoom} status={:?}", self.status),
                            1,
                        );
                    }
                    self.set_smoke_phase(24);
                    self.eval_tab(
                        "history-filter",
                        "(function(){var f=document.getElementById('history-filter');var list=document.getElementById('history-list');if(!f||!list)return JSON.stringify({ok:false});f.value='zzz-nada-xyz';f.dispatchEvent(new Event('input',{bubbles:true}));var none=document.getElementById('history-no-match');var noMatchShown=none?!none.hidden:false;var a=0;list.querySelectorAll('li[data-filter]').forEach(function(li){if(!li.hidden)a++;});f.value='example';f.dispatchEvent(new Event('input',{bubbles:true}));var b=0;list.querySelectorAll('li[data-filter]').forEach(function(li){if(!li.hidden)b++;});var noMatchAfter=none?!none.hidden:true;return JSON.stringify({ok:true,noMatchShown:noMatchShown,noMatchAfter:noMatchAfter,visibleAfterNoMatch:a,visibleAfterExample:b});})()",
                    );
                }
            }
            24 => {
                if let Some(result) = self.smoke_take_eval("history-filter") {
                    let value = match result {
                        Ok(value) => value,
                        Err(reason) => self.fail_smoke(&reason, 1),
                    };
                    let ok = value.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
                    let no_match = value
                        .get("noMatchShown")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let zero = value
                        .get("visibleAfterNoMatch")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(1);
                    let hit = value
                        .get("visibleAfterExample")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0);
                    if !ok || !no_match || zero != 0 || hit == 0 {
                        self.fail_smoke(&format!("filtro do histórico falhou: {value}"), 1);
                    }
                    // v2.4: navegação que falha vira página `oni://error`.
                    self.set_smoke_phase(25);
                    self.post_from_chrome(r#"{"type":"navigate","url":"http://127.0.0.1:9/"}"#);
                }
            }
            25 => {
                let (url, _, loading) = self.active_tab_summary();
                let saw = self.smoke.as_ref().is_some_and(|s| s.saw_error_load);
                if url.starts_with("oni://error") && saw && !loading {
                    self.set_smoke_phase(26);
                    self.eval_tab(
                        "dom-error",
                        "JSON.stringify({h1:(document.querySelector('h1')||{}).textContent||'',text:document.body.innerText,href:location.href,retry:!!document.querySelector('a.btn')})",
                    );
                } else if since >= Duration::from_secs(15) {
                    self.fail_smoke(
                        &format!("página oni://error não abriu (url={url:?}, saw={saw}, loading={loading})"),
                        1,
                    );
                }
            }
            26 => {
                if let Some(result) = self.smoke_take_eval("dom-error") {
                    let value = match result {
                        Ok(value) => value,
                        Err(reason) => self.fail_smoke(&reason, 1),
                    };
                    let h1 = value.get("h1").and_then(|v| v.as_str()).unwrap_or("");
                    let text = value.get("text").and_then(|v| v.as_str()).unwrap_or("");
                    let href = value.get("href").and_then(|v| v.as_str()).unwrap_or("");
                    let retry = value.get("retry").and_then(|v| v.as_bool()).unwrap_or(false);
                    if h1.is_empty()
                        || !retry
                        || !text.contains("127.0.0.1:9")
                        || !href.starts_with("http://oni.error")
                        || !href.contains("reason=")
                    {
                        self.fail_smoke(&format!("página de erro inesperada: {value}"), 1);
                    }
                    // Achar na página na própria página de erro (tem "Tentar novamente").
                    self.set_smoke_phase(27);
                    self.eval_tab(
                        "find",
                        "(function(){var f=window.__oniFind;if(!f)return JSON.stringify({hasApi:false});var s=f.open('Tentar');var host=!!document.getElementById('__oni_find_host');var after=f.close();return JSON.stringify({hasApi:true,opened:s.open,count:s.count,host:host,closed:!after.open});})()",
                    );
                }
            }
            27 => {
                if let Some(result) = self.smoke_take_eval("find") {
                    let value = match result {
                        Ok(value) => value,
                        Err(reason) => self.fail_smoke(&reason, 1),
                    };
                    let has_api = value.get("hasApi").and_then(|v| v.as_bool()).unwrap_or(false);
                    let opened = value.get("opened").and_then(|v| v.as_bool()).unwrap_or(false);
                    let count = value.get("count").and_then(|v| v.as_u64()).unwrap_or(0);
                    let host = value.get("host").and_then(|v| v.as_bool()).unwrap_or(false);
                    let closed = value.get("closed").and_then(|v| v.as_bool()).unwrap_or(false);
                    if !has_api || !opened || count == 0 || !host || !closed {
                        self.fail_smoke(&format!("achar na página falhou: {value}"), 1);
                    }
                    self.set_smoke_phase(28);
                    self.post_from_chrome(r#"{"type":"navigate","url":"oni://downloads"}"#);
                }
            }
            28 => {
                let (url, _, loading) = self.active_tab_summary();
                let saw = self.smoke.as_ref().is_some_and(|s| s.saw_downloads_load);
                if url == "oni://downloads" && saw && !loading {
                    self.set_smoke_phase(29);
                    self.eval_tab(
                        "dom-downloads",
                        "JSON.stringify({h1:(document.querySelector('h1')||{}).textContent||'',text:document.body.innerText})",
                    );
                }
            }
            29 => {
                if let Some(result) = self.smoke_take_eval("dom-downloads") {
                    let value = match result {
                        Ok(value) => value,
                        Err(reason) => self.fail_smoke(&reason, 1),
                    };
                    let h1 = value.get("h1").and_then(|v| v.as_str()).unwrap_or("");
                    let text = value.get("text").and_then(|v| v.as_str()).unwrap_or("");
                    if h1 != "Downloads" || !text.contains("Nenhum download") {
                        self.fail_smoke(&format!("página oni://downloads inesperada: {value}"), 1);
                    }
                    self.set_smoke_phase(30);
                    self.post_from_chrome(r#"{"type":"navigate","url":"oni://permissoes"}"#);
                }
            }
            30 => {
                let (url, _, loading) = self.active_tab_summary();
                let saw = self.smoke.as_ref().is_some_and(|s| s.saw_permissions_load);
                if url == "oni://permissoes" && saw && !loading {
                    self.set_smoke_phase(31);
                    self.eval_tab(
                        "dom-perms-empty",
                        "JSON.stringify({h1:(document.querySelector('h1')||{}).textContent||'',hasForm:!!document.getElementById('perm-form'),text:document.body.innerText})",
                    );
                }
            }
            31 => {
                if let Some(result) = self.smoke_take_eval("dom-perms-empty") {
                    let value = match result {
                        Ok(value) => value,
                        Err(reason) => self.fail_smoke(&reason, 1),
                    };
                    let h1 = value.get("h1").and_then(|v| v.as_str()).unwrap_or("");
                    let has_form = value.get("hasForm").and_then(|v| v.as_bool()).unwrap_or(false);
                    let text = value.get("text").and_then(|v| v.as_str()).unwrap_or("");
                    if !h1.starts_with("Permiss") || !has_form || !text.contains("Nenhuma regra") {
                        self.fail_smoke(&format!("página oni://permissoes inesperada: {value}"), 1);
                    }
                    self.set_smoke_phase(32);
                    self.post_from_tab(
                        r#"{"type":"internal","action":"permissionSet","host":"Example.com","kind":"microfone","allowed":true}"#,
                    );
                }
            }
            32 => {
                if since >= Duration::from_millis(700) {
                    let decided = self
                        .permissions
                        .lock()
                        .ok()
                        .and_then(|store| store.decide("example.com", "microfone"));
                    if decided != Some(true) {
                        self.fail_smoke(&format!("permissionSet não persistiu: {decided:?}"), 1);
                    }
                    self.set_smoke_phase(33);
                    self.eval_tab(
                        "dom-perms-set",
                        "JSON.stringify({text:document.body.innerText,decide:(window.__oni&&window.__oni.getState?1:1)})",
                    );
                }
            }
            33 => {
                if let Some(result) = self.smoke_take_eval("dom-perms-set") {
                    let value = match result {
                        Ok(value) => value,
                        Err(reason) => self.fail_smoke(&reason, 1),
                    };
                    let text = value.get("text").and_then(|v| v.as_str()).unwrap_or("");
                    if !text.contains("example.com") || !text.contains("Permitido") {
                        self.fail_smoke(&format!("regra não apareceu em oni://permissoes: {text}"), 1);
                    }
                    self.set_smoke_phase(34);
                    self.post_from_tab(
                        r#"{"type":"internal","action":"permissionClear","host":"example.com","kind":"microfone"}"#,
                    );
                }
            }
            34 => {
                if since >= Duration::from_millis(700) {
                    let decided = self
                        .permissions
                        .lock()
                        .ok()
                        .and_then(|store| store.decide("example.com", "microfone"));
                    if decided.is_some() {
                        self.fail_smoke(&format!("permissionClear não removeu: {decided:?}"), 1);
                    }
                    self.set_smoke_phase(35);
                    self.eval_tab(
                        "dom-perms-cleared",
                        "JSON.stringify({text:document.body.innerText})",
                    );
                }
            }
            35 => {
                if let Some(result) = self.smoke_take_eval("dom-perms-cleared") {
                    let value = match result {
                        Ok(value) => value,
                        Err(reason) => self.fail_smoke(&reason, 1),
                    };
                    let text = value.get("text").and_then(|v| v.as_str()).unwrap_or("");
                    if !text.contains("Nenhuma regra") {
                        self.fail_smoke(&format!("regra continuou após clear: {text}"), 1);
                    }
                    // Download real: nova aba em example.com, âncora com blob.
                    self.set_smoke_phase(36);
                    self.post_from_chrome(r#"{"type":"newTab"}"#);
                }
            }
            36 => {
                let (url, _, loading) = self.active_tab_summary();
                if url == START_URL && !loading && since >= Duration::from_millis(600) {
                    self.set_smoke_phase(37);
                    self.post_from_chrome(r#"{"type":"navigate","url":"https://example.com/"}"#);
                }
            }
            37 => {
                let (url, _, loading) = self.active_tab_summary();
                if url.starts_with("https://example.com") && !loading && since >= Duration::from_millis(500) {
                    self.set_smoke_phase(38);
                    self.eval_tab(
                        "download-click",
                        "(function(){try{var blob=new Blob(['oni v2.4 download smoke'],{type:'text/plain'});var u=URL.createObjectURL(blob);var a=document.createElement('a');a.href=u;a.download='oni-smoke.txt';document.body.appendChild(a);a.click();setTimeout(function(){a.remove();URL.revokeObjectURL(u);},500);return JSON.stringify({clicked:true});}catch(e){return JSON.stringify({clicked:false,error:String(e)});}})()",
                    );
                } else if since >= Duration::from_secs(15) {
                    self.fail_smoke(&format!("example.com não carregou para o download (url={url:?}, loading={loading})"), 1);
                }
            }
            38 => {
                if let Some(result) = self.smoke_take_eval("download-click") {
                    let value = match result {
                        Ok(value) => value,
                        Err(reason) => self.fail_smoke(&reason, 1),
                    };
                    if !value.get("clicked").and_then(|v| v.as_bool()).unwrap_or(false) {
                        self.fail_smoke(&format!("clique de download falhou: {value}"), 1);
                    }
                    self.set_smoke_phase(39);
                }
            }
            39 => {
                let failed = self
                    .downloads
                    .iter()
                    .any(|r| r.filename.starts_with("oni-smoke") && r.state == "falhou");
                let done = self
                    .downloads
                    .iter()
                    .rev()
                    .find(|r| r.filename.starts_with("oni-smoke") && r.state == "concluído")
                    .cloned();
                if failed {
                    self.fail_smoke("download smoke falhou", 1);
                } else if let Some(row) = done {
                    let path = row.path.clone().unwrap_or_default();
                    let ok = std::fs::read_to_string(&path)
                        .map(|c| c.contains("oni v2.4 download smoke"))
                        .unwrap_or(false);
                    if !ok {
                        self.fail_smoke(&format!("arquivo do download ausente/errado: {path:?}"), 1);
                    }
                    self.set_smoke_phase(40);
                    self.post_from_chrome(r#"{"type":"navigate","url":"oni://downloads"}"#);
                } else if since >= Duration::from_secs(20) {
                    self.fail_smoke("download smoke não concluiu em 20s", 1);
                }
            }
            40 => {
                let (url, _, loading) = self.active_tab_summary();
                if url == "oni://downloads" && !loading && since >= Duration::from_millis(600) {
                    self.set_smoke_phase(41);
                    self.eval_tab(
                        "dom-downloads-list",
                        "JSON.stringify({text:document.body.innerText})",
                    );
                }
            }
            41 => {
                if let Some(result) = self.smoke_take_eval("dom-downloads-list") {
                    let value = match result {
                        Ok(value) => value,
                        Err(reason) => self.fail_smoke(&reason, 1),
                    };
                    let text = value.get("text").and_then(|v| v.as_str()).unwrap_or("");
                    if !text.contains("oni-smoke") || !text.contains("concluído") {
                        self.fail_smoke(&format!("download não listado em oni://downloads: {text}"), 1);
                    }
                    // v2.5: adblock de rede — página interna, bloqueio real no
                    // proxy local, allowlist, toggle, fontes e reset via IPC.
                    self.set_smoke_phase(42);
                    self.post_from_chrome(r#"{"type":"navigate","url":"oni://adblock"}"#);
                }
            }
            42 => {
                let (url, _, loading) = self.active_tab_summary();
                let saw = self.smoke.as_ref().is_some_and(|s| s.saw_adblock_load);
                if url == "oni://adblock" && saw && !loading {
                    self.set_smoke_phase(43);
                    self.eval_tab(
                        "dom-adblock-empty",
                        "JSON.stringify({h1:(document.querySelector('h1')||{}).textContent||'',hasForm:!!document.getElementById('adblock-allow-form'),toggleChecked:(document.getElementById('adblock-toggle')||{}).checked===true,sources:document.querySelectorAll('[data-adblock-source]').length,href:location.href,text:document.body.innerText})",
                    );
                } else if since >= Duration::from_secs(10) {
                    self.fail_smoke(
                        &format!("oni://adblock não abriu (url={url:?}, saw={saw}, loading={loading})"),
                        1,
                    );
                }
            }
            43 => {
                if let Some(result) = self.smoke_take_eval("dom-adblock-empty") {
                    let value = match result {
                        Ok(value) => value,
                        Err(reason) => self.fail_smoke(&reason, 1),
                    };
                    let h1 = value.get("h1").and_then(|v| v.as_str()).unwrap_or("");
                    let has_form = value.get("hasForm").and_then(|v| v.as_bool()).unwrap_or(false);
                    let toggle_checked = value
                        .get("toggleChecked")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let sources = value.get("sources").and_then(|v| v.as_u64()).unwrap_or(0);
                    let href = value.get("href").and_then(|v| v.as_str()).unwrap_or("");
                    let text = value.get("text").and_then(|v| v.as_str()).unwrap_or("");
                    if h1 != "Adblock"
                        || !has_form
                        || !toggle_checked
                        || sources < 3
                        || !href.starts_with("http://oni.adblock")
                        || !text.contains("Atualizar listas via Tor")
                    {
                        self.fail_smoke(
                            &format!(
                                "página oni://adblock inicial inesperada: h1={h1:?} hasForm={has_form} toggle={toggle_checked} sources={sources} href={href:?}"
                            ),
                            1,
                        );
                    }
                    let before = self.netd_handle.adblock_stats();
                    let expected = before.blocked_total + 1;
                    match smoke_socks_connect(self.proxy_port, "doubleclick.net", 443) {
                        Ok(reply) if reply == 0x02 => {}
                        Ok(reply) => self.fail_smoke(
                            &format!("CONNECT doubleclick.net deveria ser bloqueado (REP=0x{reply:02x})"),
                            1,
                        ),
                        Err(err) => self.fail_smoke(
                            &format!("falha no CONNECT SOCKS5 de teste: {err}"),
                            1,
                        ),
                    }
                    let after = self.netd_handle.adblock_stats();
                    if after.blocked_total != expected {
                        self.fail_smoke(
                            &format!(
                                "contador do adblock não subiu: antes={} depois={}",
                                before.blocked_total, after.blocked_total
                            ),
                            1,
                        );
                    }
                    if !after.by_host.contains_key("doubleclick.net") {
                        self.fail_smoke(
                            &format!(
                                "by_host sem doubleclick.net: {:?}",
                                after.by_host.keys().collect::<Vec<_>>()
                            ),
                            1,
                        );
                    }
                    self.set_smoke_phase(44);
                    self.post_from_chrome(r#"{"type":"reload"}"#);
                }
            }
            44 => {
                if since >= Duration::from_millis(800) {
                    self.set_smoke_phase(45);
                    self.eval_tab(
                        "dom-adblock-blocked",
                        "JSON.stringify({text:document.body.innerText})",
                    );
                }
            }
            45 => {
                if let Some(result) = self.smoke_take_eval("dom-adblock-blocked") {
                    let value = match result {
                        Ok(value) => value,
                        Err(reason) => self.fail_smoke(&reason, 1),
                    };
                    let text = value.get("text").and_then(|v| v.as_str()).unwrap_or("");
                    if !text.contains("doubleclick.net") || !text.contains("Bloqueados") {
                        self.fail_smoke(&format!("DOM de oni://adblock sem o bloqueio: {text}"), 1);
                    }
                    self.set_smoke_phase(46);
                    self.post_from_tab(
                        r#"{"type":"internal","action":"adblockAllow","host":"Example.COM"}"#,
                    );
                }
            }
            46 => {
                if since >= Duration::from_millis(800) {
                    let settings = self.config.settings();
                    let cfg = settings.adblock.allowlist.clone();
                    let live = self.netd_handle.adblock_allowlist();
                    if cfg != vec!["example.com".to_string()] || live != cfg {
                        self.fail_smoke(
                            &format!("allowlist não persistiu: config={cfg:?} motor={live:?}"),
                            1,
                        );
                    }
                    self.set_smoke_phase(47);
                    self.eval_tab(
                        "dom-adblock-allow",
                        "JSON.stringify({text:document.body.innerText,rows:document.querySelectorAll('[data-adblock-remove]').length})",
                    );
                }
            }
            47 => {
                if let Some(result) = self.smoke_take_eval("dom-adblock-allow") {
                    let value = match result {
                        Ok(value) => value,
                        Err(reason) => self.fail_smoke(&reason, 1),
                    };
                    let text = value.get("text").and_then(|v| v.as_str()).unwrap_or("");
                    let rows = value.get("rows").and_then(|v| v.as_u64()).unwrap_or(0);
                    if !text.contains("example.com") || rows != 1 {
                        self.fail_smoke(
                            &format!("allowlist não apareceu em oni://adblock: rows={rows}"),
                            1,
                        );
                    }
                    self.set_smoke_phase(48);
                    self.post_from_tab(
                        r#"{"type":"internal","action":"adblockToggle","enabled":false}"#,
                    );
                }
            }
            48 => {
                if since >= Duration::from_millis(800) {
                    let cfg_off = !self.config.settings().adblock.enabled;
                    let live_off = !self.netd_handle.adblock_enabled();
                    if !cfg_off || !live_off {
                        self.fail_smoke(
                            &format!(
                                "adblockToggle off não aplicou: config={cfg_off} motor={live_off}"
                            ),
                            1,
                        );
                    }
                    self.set_smoke_phase(49);
                    self.eval_tab(
                        "dom-adblock-off",
                        "JSON.stringify({text:document.body.innerText,toggleChecked:(document.getElementById('adblock-toggle')||{}).checked===true})",
                    );
                }
            }
            49 => {
                if let Some(result) = self.smoke_take_eval("dom-adblock-off") {
                    let value = match result {
                        Ok(value) => value,
                        Err(reason) => self.fail_smoke(&reason, 1),
                    };
                    let text = value.get("text").and_then(|v| v.as_str()).unwrap_or("");
                    let checked = value
                        .get("toggleChecked")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true);
                    if !text.contains("Desligado") || checked {
                        self.fail_smoke(
                            &format!("página não refletiu adblock desligado: checked={checked}"),
                            1,
                        );
                    }
                    self.set_smoke_phase(50);
                    self.post_from_tab(
                        r#"{"type":"internal","action":"adblockToggle","enabled":true}"#,
                    );
                }
            }
            50 => {
                if since >= Duration::from_millis(800) {
                    if !self.netd_handle.adblock_enabled()
                        || !self.config.settings().adblock.enabled
                    {
                        self.fail_smoke("adblockToggle on não restaurou", 1);
                    }
                    self.set_smoke_phase(51);
                    self.post_from_tab(
                        r#"{"type":"internal","action":"adblockSourceToggle","id":"easylist","enabled":false}"#,
                    );
                }
            }
            51 => {
                if since >= Duration::from_millis(800) {
                    let disabled = self
                        .netd_handle
                        .adblock_sources()
                        .iter()
                        .any(|s| s.id == "easylist" && !s.enabled);
                    if !disabled {
                        self.fail_smoke(
                            &format!(
                                "adblockSourceToggle não desligou easylist: {:?}",
                                self.netd_handle
                                    .adblock_sources()
                                    .iter()
                                    .map(|s| (s.id.clone(), s.enabled))
                                    .collect::<Vec<_>>()
                            ),
                            1,
                        );
                    }
                    self.set_smoke_phase(52);
                    self.post_from_tab(
                        r#"{"type":"internal","action":"adblockSourceToggle","id":"easylist","enabled":true}"#,
                    );
                }
            }
            52 => {
                if since >= Duration::from_millis(800) {
                    let enabled = self
                        .netd_handle
                        .adblock_sources()
                        .iter()
                        .any(|s| s.id == "easylist" && s.enabled);
                    if !enabled {
                        self.fail_smoke("adblockSourceToggle não religou easylist", 1);
                    }
                    self.set_smoke_phase(53);
                    self.post_from_tab(r#"{"type":"internal","action":"adblockReset"}"#);
                }
            }
            53 => {
                if since >= Duration::from_millis(800) {
                    let stats = self.netd_handle.adblock_stats();
                    if stats.blocked_total != 0
                        || !stats.by_host.is_empty()
                        || stats.last_blocked.is_some()
                    {
                        self.fail_smoke(
                            &format!(
                                "adblockReset não zerou: total={} hosts={}",
                                stats.blocked_total,
                                stats.by_host.len()
                            ),
                            1,
                        );
                    }
                    self.set_smoke_phase(54);
                    self.eval_tab(
                        "dom-adblock-reset",
                        "JSON.stringify({text:document.body.innerText})",
                    );
                }
            }
            54 => {
                if let Some(result) = self.smoke_take_eval("dom-adblock-reset") {
                    let value = match result {
                        Ok(value) => value,
                        Err(reason) => self.fail_smoke(&reason, 1),
                    };
                    let text = value.get("text").and_then(|v| v.as_str()).unwrap_or("");
                    if !text.contains("Nenhuma requisição bloqueada ainda.") {
                        self.fail_smoke(&format!("DOM não refletiu contador zerado: {text}"), 1);
                    }
                    self.set_smoke_phase(55);
                    self.post_from_tab(
                        r#"{"type":"internal","action":"adblockRemove","host":"example.com"}"#,
                    );
                }
            }
            55 => {
                if since >= Duration::from_millis(800) {
                    let cfg = self.config.settings().adblock.allowlist.clone();
                    let live = self.netd_handle.adblock_allowlist();
                    if !cfg.is_empty() || !live.is_empty() {
                        self.fail_smoke(
                            &format!("adblockRemove não limpou: config={cfg:?} motor={live:?}"),
                            1,
                        );
                    }
                    self.set_smoke_phase(56);
                    self.eval_tab(
                        "dom-adblock-removed",
                        "JSON.stringify({text:document.body.innerText})",
                    );
                }
            }
            56 => {
                if let Some(result) = self.smoke_take_eval("dom-adblock-removed") {
                    let value = match result {
                        Ok(value) => value,
                        Err(reason) => self.fail_smoke(&reason, 1),
                    };
                    let text = value.get("text").and_then(|v| v.as_str()).unwrap_or("");
                    if !text.contains("Nenhum site na allowlist.") {
                        self.fail_smoke(&format!("allowlist não ficou vazia no DOM: {text}"), 1);
                    }
                    // v2.6: página de configurações — toggles reais de
                    // privacidade via IPC, persistência e aplicação em runtime.
                    self.set_smoke_phase(57);
                    self.post_from_chrome(r#"{"type":"navigate","url":"oni://configuracoes"}"#);
                }
            }
            57 => {
                let (url, _, loading) = self.active_tab_summary();
                let saw = self.smoke.as_ref().is_some_and(|s| s.saw_settings_load);
                if url == "oni://configuracoes" && saw && !loading {
                    self.set_smoke_phase(58);
                    self.eval_tab(
                        "dom-settings-initial",
                        "JSON.stringify({h1:(document.querySelector('h1')||{}).textContent||'',httpsOnly:(document.getElementById('https-only')||{}).checked===true,block3p:(document.getElementById('block-third-party-cookies')||{}).checked===true,trimRef:(document.getElementById('trim-referrer')||{}).checked===true,quic:(document.getElementById('disable-quic')||{}).checked===true,webrtc:(document.getElementById('disable-webrtc')||{}).checked===true,deny:(document.getElementById('deny-device-permissions')||{}).checked===true})",
                    );
                } else if since >= Duration::from_secs(10) {
                    self.fail_smoke(
                        &format!(
                            "oni://configuracoes não abriu (url={url:?}, saw={saw}, loading={loading})"
                        ),
                        1,
                    );
                }
            }
            58 => {
                if let Some(result) = self.smoke_take_eval("dom-settings-initial") {
                    let value = match result {
                        Ok(value) => value,
                        Err(reason) => self.fail_smoke(&reason, 1),
                    };
                    let h1 = value.get("h1").and_then(|v| v.as_str()).unwrap_or("");
                    let checks = [
                        ("httpsOnly", "https-only"),
                        ("block3p", "block-third-party-cookies"),
                        ("trimRef", "trim-referrer"),
                        ("quic", "disable-quic"),
                        ("webrtc", "disable-webrtc"),
                        ("deny", "deny-device-permissions"),
                    ];
                    if h1 != "Configurações" {
                        self.fail_smoke(
                            &format!("título da página de configurações inesperado: {h1:?}"),
                            1,
                        );
                    }
                    for (key, id) in checks {
                        if !value.get(key).and_then(|v| v.as_bool()).unwrap_or(false) {
                            self.fail_smoke(
                                &format!("toggle {id} deveria começar marcado (payload={value})"),
                                1,
                            );
                        }
                    }
                    self.set_smoke_phase(59);
                    self.post_from_tab(
                        r#"{"type":"internal","action":"setHttpsOnly","enabled":false}"#,
                    );
                }
            }
            59 => {
                if since >= Duration::from_millis(800) {
                    let cfg = self.config.settings().privacy.https_only;
                    let live = self.netd_handle.https_only();
                    if cfg || live {
                        self.fail_smoke(
                            &format!("setHttpsOnly off não aplicou: config={cfg} netd={live}"),
                            1,
                        );
                    }
                    self.set_smoke_phase(60);
                    self.post_from_tab(
                        r#"{"type":"internal","action":"setTrimReferrer","enabled":false}"#,
                    );
                }
            }
            60 => {
                if since >= Duration::from_millis(800) {
                    let cfg = self.config.settings().privacy.trim_referrer;
                    let flag = self.trim_referrer_flag.load(Ordering::Relaxed);
                    if cfg || flag {
                        self.fail_smoke(
                            &format!("setTrimReferrer off não aplicou: config={cfg} flag={flag}"),
                            1,
                        );
                    }
                    self.set_smoke_phase(61);
                    self.eval_tab(
                        "dom-settings-off",
                        "JSON.stringify({httpsOnly:(document.getElementById('https-only')||{}).checked===true,trimRef:(document.getElementById('trim-referrer')||{}).checked===true,block3p:(document.getElementById('block-third-party-cookies')||{}).checked===true})",
                    );
                }
            }
            61 => {
                if let Some(result) = self.smoke_take_eval("dom-settings-off") {
                    let value = match result {
                        Ok(value) => value,
                        Err(reason) => self.fail_smoke(&reason, 1),
                    };
                    let https = value.get("httpsOnly").and_then(|v| v.as_bool()).unwrap_or(true);
                    let trim = value.get("trimRef").and_then(|v| v.as_bool()).unwrap_or(true);
                    let block3p = value
                        .get("block3p")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if https || trim || !block3p {
                        self.fail_smoke(
                            &format!("DOM após desligar não refletiu estado: {value}"),
                            1,
                        );
                    }
                    self.set_smoke_phase(62);
                    self.post_from_tab(r#"{"type":"internal","action":"setHttpsOnly","enabled":true}"#);
                }
            }
            62 => {
                if since >= Duration::from_millis(800) {
                    let cfg = self.config.settings().privacy.https_only;
                    let live = self.netd_handle.https_only();
                    if !cfg || !live {
                        self.fail_smoke(
                            &format!("setHttpsOnly on não restaurou: config={cfg} netd={live}"),
                            1,
                        );
                    }
                    self.set_smoke_phase(63);
                    self.post_from_tab(
                        r#"{"type":"internal","action":"setTrimReferrer","enabled":true}"#,
                    );
                }
            }
            63 => {
                if since >= Duration::from_millis(800) {
                    let cfg = self.config.settings().privacy.trim_referrer;
                    let flag = self.trim_referrer_flag.load(Ordering::Relaxed);
                    if !cfg || !flag {
                        self.fail_smoke(
                            &format!("setTrimReferrer on não restaurou: config={cfg} flag={flag}"),
                            1,
                        );
                    }
                    let persisted = std::fs::read_to_string(self.config.path())
                        .unwrap_or_default();
                    if !persisted.contains("\"https_only\": true")
                        || !persisted.contains("\"trim_referrer\": true")
                    {
                        self.fail_smoke(
                            &format!("config.json não persistiu os toggles: {persisted}"),
                            1,
                        );
                    }
                    self.set_smoke_phase(64);
                    self.post_from_chrome(r#"{"type":"reload"}"#);
                }
            }
            64 => {
                if since >= Duration::from_millis(1000) {
                    self.set_smoke_phase(65);
                    self.eval_tab(
                        "dom-settings-restored",
                        "JSON.stringify({httpsOnly:(document.getElementById('https-only')||{}).checked===true,trimRef:(document.getElementById('trim-referrer')||{}).checked===true})",
                    );
                }
            }
            65 => {
                if let Some(result) = self.smoke_take_eval("dom-settings-restored") {
                    let value = match result {
                        Ok(value) => value,
                        Err(reason) => self.fail_smoke(&reason, 1),
                    };
                    let https = value.get("httpsOnly").and_then(|v| v.as_bool()).unwrap_or(false);
                    let trim = value.get("trimRef").and_then(|v| v.as_bool()).unwrap_or(false);
                    if !https || !trim {
                        self.fail_smoke(
                            &format!("DOM após recarregar não restaurou os toggles: {value}"),
                            1,
                        );
                    }
                    // v2.7: painel de IA, cofre cifrado (DPAPI + Argon2id +
                    // XChaCha20), persistência de provedor/modelo/URL base e
                    // streaming SSE real contra um servidor local falso.
                    self.set_smoke_phase(66);
                    self.post_from_chrome(r#"{"type":"aiTogglePanel"}"#);
                }
            }
            66 => {
                // Espera o painel existir e mandar `ready` (que carrega o estado).
                if self.ai_open && self.ai_ready && self.ai_panel.is_some() && since >= Duration::from_millis(300) {
                    self.set_smoke_phase(67);
                    self.eval_ai(
                        "ai-open",
                        "JSON.stringify(window.__oniAi.getState())",
                    );
                } else if since >= Duration::from_secs(10) {
                    let (open, ready, has) = (self.ai_open, self.ai_ready, self.ai_panel.is_some());
                    self.fail_smoke(
                        &format!("painel de IA não abriu (open={open}, ready={ready}, has={has})"),
                        1,
                    );
                }
            }
            67 => {
                if let Some(result) = self.smoke_take_eval("ai-open") {
                    let value = match result {
                        Ok(value) => value,
                        Err(reason) => self.fail_smoke(&reason, 1),
                    };
                    let provider = value.get("provider").and_then(|v| v.as_str()).unwrap_or("");
                    let model = value.get("model").and_then(|v| v.as_str()).unwrap_or("");
                    let providers = value
                        .get("providers")
                        .and_then(|v| v.as_array())
                        .map(|v| v.len())
                        .unwrap_or(0);
                    if provider != "deepseek" || model != "deepseek-chat" || providers != 3 {
                        self.fail_smoke(
                            &format!(
                                "estado inicial de IA inesperado: provider={provider:?} model={model:?} providers={providers}"
                            ),
                            1,
                        );
                    }
                    self.set_smoke_phase(68);
                    self.post_from_ai(r#"{"type":"ai","action":"setProvider","provider":"openai"}"#);
                }
            }
            68 => {
                if since >= Duration::from_millis(400) {
                    let ai = self.config.settings().ai.clone();
                    if ai.provider != "openai" || ai.model != "gpt-4.1" {
                        self.fail_smoke(
                            &format!(
                                "setProvider openai não persistiu: provider={:?} model={:?}",
                                ai.provider, ai.model
                            ),
                            1,
                        );
                    }
                    let Some(port) = self.ai_mock.as_ref().map(|mock| mock.port) else {
                        self.fail_smoke("servidor SSE falso indisponível", 1);
                    };
                    self.set_smoke_phase(69);
                    let msg = format!(
                        r#"{{"type":"ai","action":"setBaseUrl","url":"http://127.0.0.1:{port}/v1"}}"#
                    );
                    self.post_from_ai(&msg);
                }
            }
            69 => {
                if since >= Duration::from_millis(400) {
                    let Some(port) = self.ai_mock.as_ref().map(|mock| mock.port) else {
                        self.fail_smoke("servidor SSE falso indisponível", 1);
                    };
                    let expected = format!("http://127.0.0.1:{port}/v1");
                    let ai = self.config.settings().ai.clone();
                    let saved = ai.base_urls.get("openai").cloned().unwrap_or_default();
                    if saved != expected {
                        self.fail_smoke(
                            &format!("setBaseUrl não persistiu: salvo={saved:?} esperado={expected:?}"),
                            1,
                        );
                    }
                    let persisted = std::fs::read_to_string(self.config.path()).unwrap_or_default();
                    if !persisted.contains("\"provider\": \"openai\"")
                        || !persisted.contains("\"model\": \"gpt-4.1\"")
                        || !persisted.contains(&expected)
                    {
                        self.fail_smoke(
                            &format!("config.json não persistiu a configuração de IA: {persisted}"),
                            1,
                        );
                    }
                    self.set_smoke_phase(70);
                    self.post_from_ai(
                        r#"{"type":"ai","action":"saveKey","key":"sk-smoke-secret-123456"}"#,
                    );
                }
            }
            70 => {
                // A primeira abertura do cofre gera chave DPAPI + Argon2id;
                // espera o vault existir antes de inspecionar os arquivos.
                let vault_path = self.ai_store.vault_path();
                let keystore_path = self.ai_store.keystore_path();
                if vault_path.exists() && keystore_path.exists() && since >= Duration::from_millis(300) {
                    let raw_vault = std::fs::read(&vault_path).unwrap_or_default();
                    let raw_keystore = std::fs::read(&keystore_path).unwrap_or_default();
                    let config_raw = std::fs::read_to_string(self.config.path()).unwrap_or_default();
                    let needle = b"sk-smoke-secret-123456";
                    let contains = |hay: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
                    if contains(&raw_vault) || contains(&raw_keystore) || config_raw.contains("sk-smoke") || config_raw.contains("123456") {
                        self.fail_smoke("chave de API em claro no vault/keystore/config", 1);
                    }
                    if raw_vault.windows(6).any(|w| w == b"sk-smo") {
                        self.fail_smoke("prefixo da chave em claro no vault", 1);
                    }
                    self.set_smoke_phase(71);
                    self.eval_ai("ai-key", "JSON.stringify(window.__oniAi.getState())");
                } else if since >= Duration::from_secs(15) {
                    self.fail_smoke(
                        &format!(
                            "cofre de IA não foi criado (vault={} keystore={} warning={:?})",
                            vault_path.exists(),
                            keystore_path.exists(),
                            self.ai_store.warning()
                        ),
                        1,
                    );
                }
            }
            71 => {
                if let Some(result) = self.smoke_take_eval("ai-key") {
                    let value = match result {
                        Ok(value) => value,
                        Err(reason) => self.fail_smoke(&reason, 1),
                    };
                    let raw = value.to_string();
                    if raw.contains("sk-smoke-secret-123456") || raw.contains("123456") {
                        self.fail_smoke(&format!("estado do painel vazou a chave: {raw}"), 1);
                    }
                    let openai = value
                        .get("providers")
                        .and_then(|v| v.as_array())
                        .and_then(|list| {
                            list.iter()
                                .find(|p| p.get("id").and_then(|v| v.as_str()) == Some("openai"))
                        });
                    let saved = openai
                        .and_then(|p| p.get("keySaved"))
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let masked = openai
                        .and_then(|p| p.get("keyMasked"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if !saved || masked != "••••3456" {
                        self.fail_smoke(
                            &format!("chave não aparece salva/mascarada no painel: saved={saved} masked={masked:?}"),
                            1,
                        );
                    }
                    self.set_smoke_phase(72);
                    self.post_from_ai(r#"{"type":"ai","action":"send","prompt":"Ola oni"}"#);
                }
            }
            72 => {
                let mock_requests = self
                    .ai_mock
                    .as_ref()
                    .map(|mock| mock.request_count())
                    .unwrap_or(0);
                let last_assistant = self
                    .ai_messages
                    .last()
                    .filter(|m| m.role == "assistant")
                    .map(|m| m.content.clone())
                    .unwrap_or_default();
                if !self.ai_busy && mock_requests >= 1 && last_assistant.contains("Ola do oni") {
                    let body = self
                        .ai_mock
                        .as_ref()
                        .and_then(|mock| mock.last_request())
                        .unwrap_or_default();
                    if !body.contains("Ola oni") {
                        self.fail_smoke(&format!("pedido à IA sem o prompt: {body}"), 1);
                    }
                    let raw_vault = std::fs::read(self.ai_store.vault_path()).unwrap_or_default();
                    let needle = "Ola do oni";
                    if raw_vault.windows(needle.len()).any(|w| w == needle.as_bytes()) {
                        self.fail_smoke("resposta em claro no vault.bin", 1);
                    }
                    if self.ai_messages.len() != 2
                        || self.ai_messages[0].content != "Ola oni"
                        || self.ai_messages[0].role != "user"
                    {
                        self.fail_smoke(
                            &format!("histórico após streaming inesperado: {:?}", self.ai_messages),
                            1,
                        );
                    }
                    // Botão "Enviar contexto atual para a IA": aba ativa é
                    // oni://configuracoes, contexto deve ir no corpo do pedido.
                    self.set_smoke_phase(73);
                    self.post_from_ai(r#"{"type":"ai","action":"sendContext","prompt":""}"#);
                } else if since >= Duration::from_secs(15) {
                    self.fail_smoke(
                        &format!(
                            "streaming SSE não concluiu: busy={} requests={mock_requests} last_assistant={last_assistant:?} error={:?}",
                            self.ai_busy, self.ai_error
                        ),
                        1,
                    );
                }
            }
            73 => {
                let mock_requests = self
                    .ai_mock
                    .as_ref()
                    .map(|mock| mock.request_count())
                    .unwrap_or(0);
                let last_role = self.ai_messages.last().map(|m| m.role.clone()).unwrap_or_default();
                if !self.ai_busy && mock_requests >= 2 && last_role == "assistant" && self.ai_messages.len() >= 4 {
                    let body = self
                        .ai_mock
                        .as_ref()
                        .and_then(|mock| mock.last_request())
                        .unwrap_or_default();
                    if !body.contains("oni://configuracoes") {
                        self.fail_smoke(
                            &format!("pedido de contexto sem URL da aba ativa: {body}"),
                            1,
                        );
                    }
                    if !body.contains("Configura\\u00e7\\u00f5es") && !body.contains("Configurações") && !body.contains("configuracoes") {
                        self.fail_smoke(
                            &format!("pedido de contexto sem texto da página: {body}"),
                            1,
                        );
                    }
                    if !body.contains("image_url") || !body.contains("data:image/png;base64,") {
                        self.fail_smoke(
                            &format!("pedido de contexto multimodal sem screenshot PNG: {body}"),
                            1,
                        );
                    }
                    if !body.contains("\"tools\"") || !body.contains("\"read_page\"") {
                        self.fail_smoke(
                            &format!("pedido à IA sem as ferramentas nativas: {body}"),
                            1,
                        );
                    }
                    self.set_smoke_phase(74);
                    self.post_from_ai(r#"{"type":"ai","action":"clearHistory"}"#);
                } else if since >= Duration::from_secs(15) {
                    self.fail_smoke(
                        &format!(
                            "envio de contexto não concluiu: busy={} requests={mock_requests} msgs={} error={:?}",
                            self.ai_busy,
                            self.ai_messages.len(),
                            self.ai_error
                        ),
                        1,
                    );
                }
            }
            74 => {
                if since >= Duration::from_millis(400) {
                    if !self.ai_messages.is_empty() {
                        self.fail_smoke(
                            &format!("clearHistory não limpou memória: {:?}", self.ai_messages),
                            1,
                        );
                    }
                    self.eval_ai("ai-after-clear", "JSON.stringify(window.__oniAi.getState())");
                    self.set_smoke_phase(75);
                }
            }
            75 => {
                if let Some(result) = self.smoke_take_eval("ai-after-clear") {
                    let value = match result {
                        Ok(value) => value,
                        Err(reason) => self.fail_smoke(&reason, 1),
                    };
                    let msgs = value.get("messages").and_then(|v| v.as_array()).map(|v| v.len()).unwrap_or(1);
                    let saved = value
                        .get("providers")
                        .and_then(|v| v.as_array())
                        .and_then(|list| list.iter().find(|p| p.get("id").and_then(|v| v.as_str()) == Some("openai")))
                        .and_then(|p| p.get("keySaved"))
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if msgs != 0 || !saved {
                        self.fail_smoke(
                            &format!("estado após clearHistory inesperado: msgs={msgs} keySaved={saved}"),
                            1,
                        );
                    }
                    self.set_smoke_phase(76);
                    self.post_from_ai(r#"{"type":"ai","action":"clearKey"}"#);
                }
            }
            76 => {
                if since >= Duration::from_millis(500) {
                    let raw_vault = std::fs::read(self.ai_store.vault_path()).unwrap_or_default();
                    let needle = b"sk-smoke-secret-123456";
                    if raw_vault.windows(needle.len()).any(|w| w == needle) {
                        self.fail_smoke("chave continuou no vault após clearKey", 1);
                    }
                    self.set_smoke_phase(77);
                    self.post_from_ai(r#"{"type":"ai","action":"send","prompt":"sem chave"}"#);
                }
            }
            77 => {
                if since >= Duration::from_millis(400) {
                    if self.ai_busy || self.ai_error != AI_ERR_NO_KEY {
                        self.fail_smoke(
                            &format!(
                                "envio sem chave deveria falhar com aviso: busy={} error={:?}",
                                self.ai_busy, self.ai_error
                            ),
                            1,
                        );
                    }
                    if self.ai_messages.iter().any(|m| m.content == "sem chave") {
                        self.fail_smoke("mensagem sem chave entrou no histórico", 1);
                    }
                    self.eval_ai("ai-no-key", "JSON.stringify(window.__oniAi.getState())");
                    self.set_smoke_phase(78);
                }
            }
            78 => {
                if let Some(result) = self.smoke_take_eval("ai-no-key") {
                    let value = match result {
                        Ok(value) => value,
                        Err(reason) => self.fail_smoke(&reason, 1),
                    };
                    let error = value.get("error").and_then(|v| v.as_str()).unwrap_or("");
                    let saved = value
                        .get("providers")
                        .and_then(|v| v.as_array())
                        .and_then(|list| list.iter().find(|p| p.get("id").and_then(|v| v.as_str()) == Some("openai")))
                        .and_then(|p| p.get("keySaved"))
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true);
                    if error != AI_ERR_NO_KEY || saved {
                        self.fail_smoke(
                            &format!("estado sem chave inesperado: error={error:?} keySaved={saved}"),
                            1,
                        );
                    }
                    self.set_smoke_phase(79);
                    self.post_from_ai(r#"{"type":"ai","action":"closePanel"}"#);
                }
            }
            79 => {
                if since >= Duration::from_millis(300) {
                    if self.ai_open {
                        self.fail_smoke("closePanel não fechou o painel de IA", 1);
                    }
                    self.set_smoke_phase(80);
                    self.eval_chrome(
                        "ai-chrome-closed",
                        "JSON.stringify({pressed:(document.getElementById('aiToggle')||{}).getAttribute('aria-pressed')})",
                    );
                }
            }
            80 => {
                if let Some(result) = self.smoke_take_eval("ai-chrome-closed") {
                    let value = match result {
                        Ok(value) => value,
                        Err(reason) => self.fail_smoke(&reason, 1),
                    };
                    let pressed = value.get("pressed").and_then(|v| v.as_str()).unwrap_or("");
                    if pressed != "false" {
                        self.fail_smoke(
                            &format!("botão de IA no chrome não voltou a aria-pressed=false: {value}"),
                            1,
                        );
                    }
                    // v2.8: reabre o painel, restaura a chave e exercita o laço
                    // de tool calling contra o mock (read_page sem confirmação,
                    // click com RejectTool, navigate ftp com ConfirmTool e
                    // bloqueio de política) sem sair da máquina.
                    self.set_smoke_phase(81);
                    self.post_from_chrome(r#"{"type":"aiTogglePanel"}"#);
                    self.post_from_ai(
                        r#"{"type":"ai","action":"saveKey","key":"sk-smoke-secret-123456"}"#,
                    );
                } else if since >= Duration::from_secs(10) {
                    self.fail_smoke("chrome não confirmou painel de IA fechado", 1);
                }
            }
            81 => {
                let has_key = self.ai_active_key().is_some();
                if self.ai_open && self.ai_ready && has_key && since >= Duration::from_millis(400) {
                    self.set_smoke_phase(82);
                    self.post_from_ai(r#"{"type":"ai","action":"send","prompt":"tool-test"}"#);
                } else if since >= Duration::from_secs(15) {
                    self.fail_smoke(
                        &format!(
                            "painel/chave não voltaram para o teste de ferramentas: open={} ready={} key={has_key}",
                            self.ai_open, self.ai_ready
                        ),
                        1,
                    );
                }
            }
            82 => {
                if self.ai_busy
                    && self
                        .ai_tool_prompt
                        .as_ref()
                        .is_some_and(|prompt| prompt.name == "click")
                {
                    self.set_smoke_phase(83);
                    self.eval_ai("ai-tool-prompt", "JSON.stringify(window.__oniAi.getState())");
                } else if since >= Duration::from_secs(15) {
                    self.fail_smoke(
                        &format!(
                            "tool calling não pediu confirmação de click: busy={} prompt={:?} error={:?}",
                            self.ai_busy, self.ai_tool_prompt, self.ai_error
                        ),
                        1,
                    );
                }
            }
            83 => {
                if let Some(result) = self.smoke_take_eval("ai-tool-prompt") {
                    let value = match result {
                        Ok(value) => value,
                        Err(reason) => self.fail_smoke(&reason, 1),
                    };
                    let prompt = value.get("toolPrompt").cloned().unwrap_or(serde_json::Value::Null);
                    let name = prompt.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let summary = prompt.get("summary").and_then(|v| v.as_str()).unwrap_or("");
                    if name != "click" || !summary.contains("#https-only") {
                        self.fail_smoke(
                            &format!("toolPrompt inesperado no painel: {prompt}"),
                            1,
                        );
                    }
                    let body = self
                        .ai_mock
                        .as_ref()
                        .and_then(|mock| mock.last_request())
                        .unwrap_or_default();
                    if !body.contains("\"role\":\"tool\"")
                        || !body.contains("call_read")
                        || !body.contains("read_page")
                        || !body.contains("\"tools\"")
                    {
                        self.fail_smoke(
                            &format!("segunda requisição sem resultado da ferramenta: {body}"),
                            1,
                        );
                    }
                    let tool_types = body.matches("\"type\":\"function\"").count();
                    if tool_types < 7 {
                        self.fail_smoke(
                            &format!("requisição não enviou as 7 ferramentas (achei {tool_types}): {body}"),
                            1,
                        );
                    }
                    self.set_smoke_phase(84);
                    self.post_from_ai(r#"{"type":"ai","action":"rejectTool"}"#);
                }
            }
            84 => {
                if self.ai_busy
                    && self
                        .ai_tool_prompt
                        .as_ref()
                        .is_some_and(|prompt| prompt.name == "navigate")
                {
                    let body = self
                        .ai_mock
                        .as_ref()
                        .and_then(|mock| mock.last_request())
                        .unwrap_or_default();
                    if !body.contains("call_confirm") || !body.contains("rejeitada") {
                        self.fail_smoke(
                            &format!("rejeição de ferramenta não chegou ao modelo: {body}"),
                            1,
                        );
                    }
                    self.set_smoke_phase(85);
                    self.post_from_ai(r#"{"type":"ai","action":"confirmTool"}"#);
                } else if since >= Duration::from_secs(15) {
                    self.fail_smoke(
                        &format!(
                            "rejeição não avançou para a confirmação de navigate: busy={} prompt={:?} error={:?}",
                            self.ai_busy, self.ai_tool_prompt, self.ai_error
                        ),
                        1,
                    );
                }
            }
            85 => {
                let last = self
                    .ai_messages
                    .last()
                    .filter(|m| m.role == "assistant")
                    .map(|m| m.content.clone())
                    .unwrap_or_default();
                if !self.ai_busy && last.contains("Ferramentas ok") {
                    let body = self
                        .ai_mock
                        .as_ref()
                        .and_then(|mock| mock.last_request())
                        .unwrap_or_default();
                    if !body.contains("call_confirm2") || !body.contains("bloqueada pela pol") {
                        self.fail_smoke(
                            &format!("confirmação de navigate não devolveu bloqueio ao modelo: {body}"),
                            1,
                        );
                    }
                    if self.ai_tool_prompt.is_some() {
                        self.fail_smoke("toolPrompt não foi limpo ao final", 1);
                    }
                    let (tab_url, _, _) = self.active_tab_summary();
                    if tab_url != "oni://configuracoes" {
                        self.fail_smoke(
                            &format!("navigate não autorizado mudou a aba ativa: {tab_url:?}"),
                            1,
                        );
                    }
                    self.set_smoke_phase(86);
                    if let Err(reason) = self.smoke_seed_data_fixtures(now_ms()) {
                        self.fail_smoke(&reason, 1);
                    }
                    self.post_from_tab(
                        r#"{"type":"internal","action":"setRetention","historyDays":90,"capturesDays":30,"reportsDays":180}"#,
                    );
                } else if since >= Duration::from_secs(15) {
                    self.fail_smoke(
                        &format!(
                            "tool calling não concluiu: busy={} last={last:?} prompt={:?} error={:?}",
                            self.ai_busy, self.ai_tool_prompt, self.ai_error
                        ),
                        1,
                    );
                }
            }
            86 => {
                // v2.9: retenção prefixada — Normal antigo some, recente fica,
                // CRITICO nunca é apagado por retenção.
                let (status, ok) = self.smoke_data_status();
                let text = status.as_deref().unwrap_or("");
                let done = text.starts_with("Retenção aplicada");
                let failed = text.starts_with("Retenção inválida")
                    || text.starts_with("Falha ao salvar configuração")
                    || text.starts_with("Falha ao aplicar retenção");
                if done || failed {
                    if let Err(reason) = self.smoke_verify_retention() {
                        self.fail_smoke(&reason, 1);
                    }
                    self.set_smoke_phase(87);
                    self.post_from_tab(r#"{"type":"internal","action":"exportReports"}"#);
                } else if since >= Duration::from_secs(20) {
                    self.fail_smoke(
                        &format!("retenção não concluiu via IPC: status={status:?} ok={ok:?}"),
                        1,
                    );
                }
            }
            87 => {
                // v2.9: exportação JSON+HTML com rótulo/severidade e destaque CRITICO.
                let (status, ok) = self.smoke_data_status();
                let text = status.as_deref().unwrap_or("");
                let done = text.starts_with("Relatórios exportados");
                let failed = text.starts_with("Falha ao exportar relatórios");
                if done || failed {
                    if let Err(reason) = self.smoke_check_exports() {
                        self.fail_smoke(&reason, 1);
                    }
                    self.set_smoke_phase(88);
                    self.post_from_tab(
                        r#"{"type":"internal","action":"createBackup","password":"senha-oni-v2.9"}"#,
                    );
                } else if since >= Duration::from_secs(20) {
                    self.fail_smoke(
                        &format!("exportação não concluiu via IPC: status={status:?} ok={ok:?}"),
                        1,
                    );
                }
            }
            88 => {
                // v2.9: backup criptografado + restauração em outra instalação.
                let (status, ok) = self.smoke_data_status();
                let text = status.as_deref().unwrap_or("");
                let done = text.starts_with("Backup criptografado criado");
                let failed = text.starts_with("Falha ao criar backup");
                if done || failed {
                    let bytes = match self.smoke_verify_backup_file() {
                        Ok(bytes) => bytes,
                        Err(reason) => self.fail_smoke(&reason, 1),
                    };
                    if let Err(reason) = self.smoke_check_portable_restore(&bytes) {
                        self.fail_smoke(&reason, 1);
                    }
                    self.set_smoke_phase(89);
                    self.post_from_tab(
                        r#"{"type":"internal","action":"restoreBackup","password":"senha-errada-123"}"#,
                    );
                } else if since >= Duration::from_secs(30) {
                    self.fail_smoke(
                        &format!("backup não concluiu via IPC: status={status:?} ok={ok:?}"),
                        1,
                    );
                }
            }
            89 => {
                // v2.9: senha errada rejeitada; depois limpa achados e restaura de verdade.
                let (status, ok) = self.smoke_data_status();
                let rejected = ok == Some(false)
                    && status
                        .as_deref()
                        .is_some_and(|text| text.contains("Senha incorreta"));
                if rejected {
                    let store = data::findings_store(&self.data_dir);
                    if store.list().map(|list| list.len()).unwrap_or(0) != 2 {
                        self.fail_smoke("senha errada alterou os achados do perfil", 1);
                    }
                    let findings_dir = data::vault_dir(&self.data_dir).join("findings");
                    if let Err(err) = std::fs::remove_dir_all(&findings_dir) {
                        if err.kind() != std::io::ErrorKind::NotFound {
                            self.fail_smoke(&format!("preparar restore in-place: {err}"), 1);
                        }
                    }
                    self.set_smoke_phase(90);
                    self.post_from_tab(
                        r#"{"type":"internal","action":"restoreBackup","password":"senha-oni-v2.9"}"#,
                    );
                } else if since >= Duration::from_secs(20) {
                    self.fail_smoke(
                        &format!(
                            "restore com senha errada não reportou erro: status={status:?} ok={ok:?}"
                        ),
                        1,
                    );
                }
            }
            90 => {
                // v2.9: restore in-place via IPC recarrega config/histórico/achados.
                let (status, ok) = self.smoke_data_status();
                let text = status.as_deref().unwrap_or("");
                let done = text.starts_with("Backup restaurado");
                let failed = text.starts_with("Falha ao restaurar backup");
                if done || failed {
                    if let Err(reason) = self.smoke_verify_restore_in_place() {
                        self.fail_smoke(&format!("{reason} (status={status:?} ok={ok:?})"), 1);
                    }
                    self.set_smoke_phase(91);
                    self.post_from_tab(r#"{"type":"internal","action":"wipeData","confirm":true}"#);
                } else if since >= Duration::from_secs(20) {
                    self.fail_smoke(
                        &format!("restore in-place não concluiu via IPC: status={status:?} ok={ok:?}"),
                        1,
                    );
                }
            }
            91 => {
                // v2.9: wipe manual confirmado remove perfil/vault e preserva backup.
                let (status, ok) = self.smoke_data_status();
                let text = status.as_deref().unwrap_or("");
                let done = text.starts_with("Wipe concluído");
                let failed = text.starts_with("Falha no wipe");
                if done || failed {
                    if let Err(reason) = self.smoke_verify_wipe() {
                        self.fail_smoke(&reason, 1);
                    }
                    let (tab_url, tab_title, _) = self.active_tab_summary();
                    println!(
                        "[smoke] PASS chrome-ipc + page-load + newTab/closeTab + policy-block + tor-prompt/cancel + tor-progress/cancel + internal-start/version/tor/history + zoom + history-filter + error-page/find + downloads + permissions + adblock-connect/allowlist/toggle/reset + settings/https-only/referrer + ai/panel/provider/vault/dpapi/streaming/context/screenshot/tools/confirm + data/retention/export/backup-restore/wipe (port={}, tabs={}, active={tab_url:?}, title={tab_title:?}, status={:?})",
                        self.proxy_port,
                        self.tabs.len(),
                        self.status
                    );
                    std::process::exit(0);
                } else if since >= Duration::from_secs(30) {
                    self.fail_smoke(
                        &format!("wipe não concluiu via IPC: status={status:?} ok={ok:?}"),
                        1,
                    );
                }
            }
            _ => {}
        }
    }
}

impl Drop for App {
    fn drop(&mut self) {
        // Ordem: para o motor Tor, derruba o netd e só então deixa o WebContext cair.
        self.netd_handle.stop_tor();
        self.netd.take();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oni_config::PrivacySettings;

    fn base_settings() -> Settings {
        Settings::default()
    }

    #[test]
    fn browser_args_include_proxy_defaults_and_antileak() {
        let args = browser_args(45678, &base_settings());
        assert!(args.contains("--proxy-server=socks5://127.0.0.1:45678"));
        assert!(args.contains("--proxy-bypass-list=<-loopback>"));
        assert!(args.contains("msWebOOUI"));
        assert!(args.contains("msPdfOOUI"));
        assert!(args.contains("msSmartScreenProtection"));
        assert!(args.contains("--disable-quic"));
        assert!(args.contains("--force-webrtc-ip-handling-policy=disable_non_proxied_udp"));
        assert!(args.contains("--webrtc-ip-handling-policy=disable_non_proxied_udp"));
        assert!(args.contains("--test-third-party-cookie-phaseout"));
        assert!(args.contains("--dns-prefetch-disable"));
        assert!(args.contains("--disable-background-networking"));
        assert!(args.contains("--no-pings"));
        // Sem duplicatas em --disable-features.
        let features = args
            .split("--disable-features=")
            .nth(1)
            .unwrap()
            .split(' ')
            .next()
            .unwrap();
        let mut seen = std::collections::HashSet::new();
        for name in features.split(',') {
            assert!(seen.insert(name), "feature duplicada: {name}");
        }
    }

    #[test]
    fn browser_args_respect_privacy_toggles() {
        let mut settings = base_settings();
        settings.privacy = PrivacySettings {
            disable_quic: false,
            disable_webrtc: false,
            deny_device_permissions: true,
            block_third_party_cookies: false,
            ..PrivacySettings::default()
        };
        let args = browser_args(1234, &settings);
        assert!(!args.contains("--disable-quic"));
        assert!(!args.contains("disable_non_proxied_udp"));
        assert!(!args.contains("--test-third-party-cookie-phaseout"));
        assert!(args.contains("--proxy-server=socks5://127.0.0.1:1234"));
    }

    #[test]
    fn trim_referrer_value_reduces_to_origin() {
        assert_eq!(
            trim_referrer_value("https://example.com/a/b?x=1#frag").as_deref(),
            Some("https://example.com/")
        );
        assert_eq!(
            trim_referrer_value("http://sub.example.com:8080/deep/path").as_deref(),
            Some("http://sub.example.com:8080/")
        );
        assert_eq!(
            trim_referrer_value("https://example.com:443/x").as_deref(),
            Some("https://example.com/")
        );
        assert_eq!(trim_referrer_value(""), None);
        assert_eq!(trim_referrer_value("about:client"), None);
        assert_eq!(trim_referrer_value("file:///C:/x"), None);
        assert_eq!(trim_referrer_value("not a url"), None);
    }

    #[test]
    fn permissions_denied_by_default() {
        for kind in [
            PermissionKind::Camera,
            PermissionKind::Microphone,
            PermissionKind::Geolocation,
            PermissionKind::Notifications,
            PermissionKind::ClipboardRead,
            PermissionKind::AutomaticDownloads,
            PermissionKind::FileSystemAccess,
        ] {
            assert_eq!(permission_response(true, kind), PermissionResponse::Deny);
            assert_eq!(permission_response(false, kind), PermissionResponse::Default);
        }
    }

    #[test]
    fn ipc_sources_are_validated() {
        assert!(chrome_ipc_source_ok("about:blank"));
        assert!(chrome_ipc_source_ok(""));
        assert!(chrome_ipc_source_ok("data:text/html,<p>x</p>"));
        assert!(!chrome_ipc_source_ok("https://evil.example/"));
        assert!(!chrome_ipc_source_ok("http://oni.start"));

        assert!(dialog_ipc_source_ok("about:blank"));
        assert!(dialog_ipc_source_ok("data:text/html,<p>x</p>"));
        assert!(!dialog_ipc_source_ok("https://evil.example/"));

        assert!(content_ipc_source_ok("https://example.com/page"));
        assert!(content_ipc_source_ok("http://localhost:8080/"));
        assert!(content_ipc_source_ok("http://oni.start"));
        assert!(content_ipc_source_ok("oni://start"));
        assert!(!content_ipc_source_ok("file:///C:/Windows/win.ini"));
        assert!(!content_ipc_source_ok("javascript:alert(1)"));
        assert!(!content_ipc_source_ok("data:text/html,hi"));
        assert!(!content_ipc_source_ok("not a url"));
    }

    #[test]
    fn onion_url_detection() {
        assert!(is_onion_url("http://abcdef.onion/"));
        assert!(is_onion_url("https://sub.abcdef.onion.:8080/x"));
        assert!(is_onion_url("http://onion/"));
        assert!(!is_onion_url("https://onion.com/"));
        assert!(!is_onion_url("https://example.com/foo.onion"));
        assert!(!is_onion_url("not a url"));
    }

    #[test]
    fn onion_bare_input_defaults_to_http_but_keeps_explicit_https() {
        match normalize_browser_input(SMOKE_ONION_HOST) {
            NavDecision::Navigate(url) => {
                assert_eq!(url, format!("http://{SMOKE_ONION_HOST}/"));
            }
            other => panic!("esperava navegação, veio {other:?}"),
        }
        match normalize_browser_input(&format!("https://{SMOKE_ONION_HOST}/x")) {
            NavDecision::Navigate(url) => {
                assert!(url.starts_with("https://"));
                assert!(url.contains(SMOKE_ONION_HOST));
            }
            other => panic!("esperava navegação, veio {other:?}"),
        }
        match normalize_browser_input("https://example.com/") {
            NavDecision::Navigate(url) => assert_eq!(url, "https://example.com/"),
            other => panic!("esperava navegação, veio {other:?}"),
        }
        assert!(matches!(
            normalize_browser_input("javascript:alert(1)"),
            NavDecision::Blocked(_)
        ));
    }

    #[test]
    fn internal_inputs_normalize_before_policy() {
        assert_eq!(
            normalize_browser_input("oni://version"),
            NavDecision::Navigate("oni://version".into())
        );
        assert_eq!(
            normalize_browser_input(" about:tor "),
            NavDecision::Navigate("oni://tor".into())
        );
        assert_eq!(
            normalize_browser_input("oni://desconhecido"),
            NavDecision::Navigate("oni://notfound".into())
        );
    }

    #[test]
    fn internal_urls_map_to_workaround_and_canonical_back() {
        assert_eq!(loadable_url("oni://start"), "http://oni.start");
        assert_eq!(loadable_url("https://example.com/"), "https://example.com/");
        assert_eq!(canonical_tab_url("http://oni.version"), "oni://version");
        assert_eq!(
            canonical_tab_url("http://oni.start.evil.com/"),
            "oni://notfound"
        );
        assert_eq!(
            canonical_tab_url("https://example.com/"),
            "https://example.com/"
        );
        assert_eq!(canonical_tab_url("http://onion.com/"), "http://onion.com/");
    }

    #[test]
    fn search_url_encodes_query() {
        assert_eq!(search_url("oni tor"), "https://duckduckgo.com/?q=oni+tor");
    }

    #[test]
    fn internal_protocol_response_renders_html_with_csp() {
        let state = Arc::new(Mutex::new(AboutState {
            version: "9.9.9".into(),
            tor: TorStateView::Off,
            proxy_port: Some(4444),
            route_all: false,
            disable_quic: true,
            disable_webrtc: true,
            deny_device_permissions: true,
            https_only: true,
            block_third_party_cookies: true,
            trim_referrer: true,
            history: vec![HistoryRow {
                title: "Example".into(),
                url: "https://example.com/".into(),
                visited_at_ms: 1,
            }],
            downloads: Vec::new(),
            permissions: Vec::new(),
            adblock_enabled: true,
            adblock_stats: AdblockStatsView::default(),
            adblock_allowlist: Vec::new(),
            adblock_sources: Vec::new(),
            adblock_update_status: None,
            adblock_update_ok: None,
            adblock_last_error: None,
            retention_history_days: 90,
            retention_captures_days: 30,
            retention_reports_days: 180,
            findings_total: 0,
            findings_critico: 0,
            backup_exists: false,
            backup_size_bytes: 0,
            data_status: None,
            data_ok: None,
        }));
        let response = internal_protocol_response("http://oni.version", &state);
        assert_eq!(response.status(), 200);
        assert_eq!(
            response
                .headers()
                .get("Content-Type")
                .and_then(|v| v.to_str().ok()),
            Some("text/html; charset=utf-8")
        );
        assert!(response.headers().get("Content-Security-Policy").is_some());
        assert_eq!(
            response
                .headers()
                .get("Cache-Control")
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let body = String::from_utf8(response.body().to_vec()).unwrap();
        assert!(body.contains("9.9.9"));
        assert!(body.contains("<h1>Versão</h1>"));

        let hist = internal_protocol_response("oni://history", &state);
        let body = String::from_utf8(hist.body().to_vec()).unwrap();
        assert!(body.contains("example.com"));

        let missing = internal_protocol_response("http://oni.nada", &state);
        let body = String::from_utf8(missing.body().to_vec()).unwrap();
        assert!(body.contains("não encontrada"));
    }

    #[test]
    fn smoke_onion_host_is_valid_v3() {
        assert_eq!(SMOKE_ONION_HOST.trim_end_matches(".onion").len(), 56);
        assert!(is_onion_v3_host(SMOKE_ONION_HOST));
        assert!(is_onion_url(&format!("http://{SMOKE_ONION_HOST}/")));
    }

    #[test]
    fn tor_decision_matrix() {
        // (onion, route_all, clearnet_http) -> precisa de Tor?
        assert!(needs_tor(true, false, false));
        assert!(needs_tor(true, false, true));
        assert!(needs_tor(true, true, true));
        assert!(!needs_tor(false, false, true));
        assert!(needs_tor(false, true, true));
        assert!(!needs_tor(false, true, false));
        assert!(!needs_tor(false, false, false));
    }

    #[test]
    fn host_of_extracts_host() {
        assert_eq!(host_of("https://Example.COM:8443/x"), "example.com");
        assert_eq!(host_of("http://abc.onion./"), "abc.onion");
        assert_eq!(host_of("not a url"), "not a url");
    }

    #[test]
    fn clearnet_http_detection() {
        assert!(is_clearnet_http("https://example.com/"));
        assert!(is_clearnet_http("http://abc.onion/"));
        assert!(!is_clearnet_http("about:blank"));
        assert!(!is_clearnet_http("javascript:alert(1)"));
        assert!(!is_clearnet_http("not a url"));
    }

    #[test]
    fn zoom_steps_and_clamps() {
        assert!((step_zoom(1.0, 1) - 1.1).abs() < 1e-9);
        assert!((step_zoom(1.0, -1) - 0.9).abs() < 1e-9);
        assert!((step_zoom(0.25, -1) - 0.25).abs() < 1e-9);
        assert!((step_zoom(5.0, 1) - 5.0).abs() < 1e-9);
        // Fora da tabela cai no nível mais próximo.
        assert!((step_zoom(1.33, 1) - 1.5).abs() < 1e-9);
        assert_eq!(zoom_percent(1.1), 110);
        assert_eq!(zoom_percent(DEFAULT_ZOOM), 100);
    }

    #[test]
    fn error_reason_and_url_builder() {
        assert_eq!(error_reason_slug(13), "dns");
        assert_eq!(error_reason_slug(12), "connect");
        assert_eq!(error_reason_slug(7), "timeout");
        assert_eq!(error_reason_slug(2), "cert");
        assert_eq!(error_reason_slug(10), "reset");
        assert_eq!(error_reason_slug(11), "offline");
        assert_eq!(error_reason_slug(0), "other");
        let url = error_page_url("https://example.com/search", "dns", 13);
        assert!(url.starts_with("oni://error?"));
        assert!(url.contains("reason=dns"));
        assert!(url.contains("code=13"));
        assert_eq!(
            loadable_url(&url),
            format!("http://oni.error{}", &url["oni://error".len()..])
        );
        let mut data = AboutData::default();
        data.version = "2.4.0".into();
        let html = oni_about::render_for_url(&url, &data);
        assert!(html.contains("DNS"), "página de erro sem título de DNS");
        assert!(html.contains("https://example.com/search"));
        assert!(html.contains("Tentar novamente"));
    }

    #[test]
    fn permission_kinds_map_to_stable_keys() {
        assert_eq!(permission_kind_key(1), "microfone");
        assert_eq!(permission_kind_key(2), "camera");
        assert_eq!(permission_kind_key(3), "localizacao");
        assert_eq!(permission_kind_key(4), "notificacoes");
        assert_eq!(permission_kind_key(6), "area_de_transferencia");
        assert_eq!(permission_kind_key(7), "downloads_automaticos");
        assert_eq!(permission_kind_key(8), "arquivos");
        assert_eq!(permission_kind_key(9), "outros");
        assert_eq!(permission_kind_key(0), "outros");
        for key in [
            "microfone",
            "camera",
            "localizacao",
            "notificacoes",
            "area_de_transferencia",
            "downloads_automaticos",
            "arquivos",
            "outros",
        ] {
            assert!(crate::permissions::KINDS.contains(&key));
        }
    }

    #[test]
    fn filename_sanitize_and_dedupe() {
        assert_eq!(sanitize_filename("report.pdf"), "report.pdf");
        assert_eq!(sanitize_filename("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_filename("C:\\Users\\x\\a<b>c:d\"e|f?g*h.txt"), "a_b_c_d_e_f_g_h.txt");
        assert_eq!(sanitize_filename("   ...   "), "download");
        assert_eq!(sanitize_filename(""), "download");
        assert_eq!(sanitize_filename("CON.txt"), "_CON.txt");
        assert_eq!(sanitize_filename("lpt1"), "_lpt1");
        assert_eq!(sanitize_filename("com0.txt"), "com0.txt");
        let long = format!("{}.txt", "a".repeat(400));
        let clean = sanitize_filename(&long);
        assert!(clean.chars().count() <= 120);
        assert!(clean.ends_with(".txt"));

        let taken = ["report.pdf", "report (1).pdf"];
        assert_eq!(unique_download_name("report.pdf", |c| taken.contains(&c)), "report (2).pdf");
        assert_eq!(unique_download_name("fresh.pdf", |c| taken.contains(&c)), "fresh.pdf");
    }

    #[test]
    fn download_destination_stays_inside_dir() {
        let dir = std::env::temp_dir().join(format!("oni-dl-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (name, path) = download_destination(&dir, "..\\..\\evil.txt");
        assert_eq!(name, "evil.txt");
        assert_eq!(path, dir.join("evil.txt"));
        std::fs::write(&path, b"x").unwrap();
        let (name2, path2) = download_destination(&dir, "evil.txt");
        assert_eq!(name2, "evil (1).txt");
        assert_eq!(path2, dir.join("evil (1).txt"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn about_state_includes_permissions_and_downloads() {
        let state = AboutState {
            version: "2.4.0".into(),
            tor: TorStateView::Off,
            proxy_port: Some(1),
            route_all: false,
            disable_quic: true,
            disable_webrtc: true,
            deny_device_permissions: true,
            https_only: true,
            block_third_party_cookies: true,
            trim_referrer: true,
            history: Vec::new(),
            downloads: vec![DownloadRow {
                filename: "a.txt".into(),
                url: "https://example.com/a.txt".into(),
                state: "concluído".into(),
                path: Some("a.txt".into()),
            }],
            permissions: vec![PermissionRow {
                host: "example.com".into(),
                kind: "microfone".into(),
                allowed: false,
            }],
            adblock_enabled: false,
            adblock_stats: AdblockStatsView::default(),
            adblock_allowlist: vec!["example.com".into()],
            adblock_sources: Vec::new(),
            adblock_update_status: None,
            adblock_update_ok: None,
            adblock_last_error: None,
            retention_history_days: 90,
            retention_captures_days: 30,
            retention_reports_days: 180,
            findings_total: 0,
            findings_critico: 0,
            backup_exists: false,
            backup_size_bytes: 0,
            data_status: None,
            data_ok: None,
        };
        let data = state.to_data();
        assert_eq!(data.permissions.len(), 1);
        assert!(!data.permissions[0].allowed);
        assert_eq!(data.downloads.len(), 1);
        assert!(!data.adblock_enabled);
        assert_eq!(data.adblock_allowlist, vec!["example.com".to_string()]);
    }

    #[test]
    fn ai_tool_prompt_describes_sensitive_fill_click_and_navigate() {
        let call = ToolCall {
            id: "c1".into(),
            name: "fill".into(),
            arguments: "{}".into(),
        };
        let view = ai_tool_prompt_view(
            &call,
            &serde_json::json!({"selector": "#password", "value": "segredo"}),
        );
        assert_eq!(view.name, "fill");
        assert!(view.summary.contains("#password"));
        assert!(view.summary.contains("campo sensível"));
        assert!(view.summary.contains("7 caractere(s)"));
        assert!(view.detail.contains("\"selector\":\"#password\""));

        let call = ToolCall {
            id: "c2".into(),
            name: "navigate".into(),
            arguments: "{}".into(),
        };
        let view = ai_tool_prompt_view(&call, &serde_json::json!({"url": "https://abcdef.onion/"}));
        assert!(view.summary.contains("abcdef.onion"));

        let call = ToolCall {
            id: "c3".into(),
            name: "click".into(),
            arguments: "{}".into(),
        };
        let view = ai_tool_prompt_view(&call, &serde_json::json!({"selector": "#go"}));
        assert!(view.summary.contains("#go"));
        assert!(!view.summary.contains("sensível"));
    }

    #[test]
    fn ai_tool_scripts_escape_selector_and_clip_text() {
        let script = ai_tool_rect_js("#a\"b</script>");
        assert!(script.contains("document.querySelector"));
        assert!(script.contains("\\\"b"));
        let scroll = ai_tool_scroll_js("up", 3);
        assert!(scroll.contains("window.scrollBy(0, -1 * 3"));
        assert_eq!(clip_chars("abc", 5), "abc");
        assert_eq!(clip_chars("abcdef", 3), "abc…");
    }
}
