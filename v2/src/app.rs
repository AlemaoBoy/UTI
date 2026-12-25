//! Estado do navegador v2 (v2.2 — motor Tor sob demanda): abas, chrome,
//! layout, proxy local do `oni-netd`, prompt "Endereço .onion — carregar motor
//! Tor?", progresso do bootstrap e cancelamento sem tocar na rede.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tao::dpi::{LogicalPosition, LogicalSize};
use tao::event_loop::EventLoopProxy;
use tao::window::Window;
use url::Url;
use wry::http::Request;
#[cfg(windows)]
use wry::WebViewBuilderExtWindows;
use wry::{
    NewWindowResponse, PageLoadEvent, PermissionKind, PermissionResponse, Rect, WebContext, WebView,
    WebViewBuilder,
};

use oni_config::{ConfigStore, Settings};
use oni_netd::{Netd, NetdBuilder, NetdEvent, NetdHandle, TorState};
use oni_policy::{is_navigation_allowed, is_onion_v3_host, normalize_input, NavDecision};
use oni_store::HistoryStore;

use crate::ipc::{
    self, ChromeRequest, ContentAction, DialogRequest, TabView, TorView, MAX_CHROME_IPC_BYTES,
    MAX_CONTENT_IPC_BYTES, MAX_DIALOG_IPC_BYTES,
};

/// Altura lógica do webview de chrome (abas + barra de endereço).
pub const CHROME_HEIGHT: f64 = 84.0;
/// Página inicial da v2 (clearnet até a v2.3 introduzir `oni://start`).
pub const START_URL: &str = "https://duckduckgo.com/";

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

/// Script injetado no início de cada documento das abas.
/// Reporta atalhos de teclado (Ctrl+L/T/W/R/Tab) via IPC; só a janela principal.
const CONTENT_INIT_SCRIPT: &str = r#"
(function () {
  if (window.top !== window) return;
  window.addEventListener('keydown', function (e) {
    if (!e.ctrlKey || e.altKey || e.metaKey) return;
    var k = (e.key || '').toLowerCase();
    var action = null;
    if (k === 'l') action = 'focusOmnibox';
    else if (k === 't') action = 'newTab';
    else if (k === 'w') action = 'closeTab';
    else if (k === 'r') action = 'reload';
    else if (k === 'tab') action = e.shiftKey ? 'prevTab' : 'nextTab';
    if (!action) return;
    try {
      e.preventDefault();
      e.stopPropagation();
      if (window.ipc && window.ipc.postMessage) {
        window.ipc.postMessage(JSON.stringify({ type: 'shortcut', action: action }));
      }
    } catch (_) {}
  }, true);
})();
"#;

struct Tab {
    id: u64,
    title: String,
    url: String,
    loading: bool,
    webview: WebView,
}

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
            last_eval: None,
        }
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

pub struct App {
    window: Window,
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
                .on_event(move |ev| {
                    let NetdEvent::TorState(state) = ev;
                    let _ = event_proxy.send_event(UserEvent::TorState(state));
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

        let mut app = Self {
            window,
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
        };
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

    // ------------------------------------------------------------ motor Tor

    fn tor_view(&self) -> TorView {
        match &self.tor_state {
            TorState::Off => TorView::Off,
            TorState::Starting { percent } => TorView::Starting(*percent),
            TorState::Ready => TorView::Ready,
            TorState::Error(message) => TorView::Error(message.clone()),
        }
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
        self.status = STATUS_TOR_OFF.to_string();
        self.push_state();
    }

    fn handle_tor_state(&mut self, state: TorState) {
        self.tor_ready_flag.store(matches!(state, TorState::Ready), Ordering::Relaxed);
        self.tor_state = state.clone();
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
            }
            TorState::Off => {
                self.pending_nav = None;
                if matches!(self.dialog_mode, DialogMode::Progress | DialogMode::Error) {
                    self.hide_dialog();
                }
                self.status = STATUS_TOR_OFF.to_string();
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
        let p_load = proxy;
        let bounds = self.content_rect();
        let args = browser_args(self.proxy_port, self.config.settings());
        let deny_permissions = self.config.settings().privacy.deny_device_permissions;
        let tor_ready_flag = self.tor_ready_flag.clone();
        let route_all_flag = self.route_all_flag.clone();

        let builder = WebViewBuilder::new_with_web_context(&mut self.web_context)
            .with_url(url)
            .with_visible(false)
            .with_additional_browser_args(args)
            .with_permission_handler(move |kind| permission_response(deny_permissions, kind))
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
            Ok(webview) => Some(webview),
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
            url: url.to_string(),
            loading: true,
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
        if let Some(idx) = self.active_index() {
            let tab = &mut self.tabs[idx];
            tab.loading = true;
            tab.url = url.to_string();
            tab.title.clear();
            let _ = tab.webview.load_url(url);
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
        }
    }

    fn handle_page_load(&mut self, tab_id: u64, phase: LoadPhase, url: String) {
        let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) else {
            return;
        };
        if !url.is_empty() && url != "about:blank" {
            tab.url = url.clone();
        }
        match phase {
            LoadPhase::Started => {
                tab.loading = true;
                tab.title.clear();
            }
            LoadPhase::Finished => {
                tab.loading = false;
                let title = tab_title(tab);
                if let Some(history) = self.history.as_mut() {
                    let _ = history.append(&tab.url, &title, now_ms());
                }
                if let Some(smoke) = self.smoke.as_mut() {
                    if smoke.saw_chrome_ipc && tab.url.starts_with("https://example.com") {
                        smoke.saw_load_finished = true;
                    }
                }
            }
        }
        self.push_state();
    }

    pub fn handle_event(&mut self, event: UserEvent) {
        match event {
            UserEvent::ChromeMsg(body) => self.handle_chrome_message(&body),
            UserEvent::ContentMsg { tab_id, body } => {
                if Some(tab_id) == self.active {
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
                if let Some(smoke) = self.smoke.as_mut() {
                    smoke.last_eval = Some((tag, value));
                }
            }
            UserEvent::TorState(state) => self.handle_tor_state(state),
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

    /// Avança o roteiro do `--smoke` (ver `Smoke`). Sai com 0 no PASS, 1 no FAIL.
    pub fn tick_smoke(&mut self) {
        let Some(smoke) = self.smoke.as_ref() else {
            return;
        };
        let phase = smoke.phase;
        let since = smoke.phase_since.elapsed();
        if smoke.started.elapsed() > Duration::from_secs(75) {
            self.fail_smoke("timeout de 75s", 1);
        }
        match phase {
            0 => {
                if since >= Duration::from_millis(2500) {
                    self.set_smoke_phase(1);
                    self.post_from_chrome(r#"{"type":"navigate","url":"https://example.com/"}"#);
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
                    let title = self
                        .tabs
                        .iter()
                        .find(|t| Some(t.id) == self.active)
                        .map(tab_title)
                        .unwrap_or_default();
                    println!(
                        "[smoke] PASS chrome-ipc + page-load + newTab/closeTab + policy-block + tor-prompt/cancel + tor-progress/cancel (port={}, tabs={}, title={title:?}, status={:?})",
                        self.proxy_port,
                        self.tabs.len(),
                        self.status
                    );
                    std::process::exit(0);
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
        };
        let args = browser_args(1234, &settings);
        assert!(!args.contains("--disable-quic"));
        assert!(!args.contains("disable_non_proxied_udp"));
        assert!(args.contains("--proxy-server=socks5://127.0.0.1:1234"));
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
}
