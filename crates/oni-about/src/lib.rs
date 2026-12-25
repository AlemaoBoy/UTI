//! oni-about — internal `oni://` page router and renderer for oni v2.
//!
//! Pure, no I/O, no external dependencies. The WebView loads internal pages
//! through a wry workaround on Windows: `http://oni.<page>` is rewritten back
//! to `oni://<page>` before reaching [`render_for_url`]. Every rendered page
//! is self-contained: inline CSS, minimal inline JS, no remote resources,
//! and all internal navigation runs through `window.ipc.postMessage`.

#![forbid(unsafe_code)]

mod pages;
#[cfg(test)]
mod tests;

pub use pages::{render, CSP};

/// Scheme used by internal pages.
pub const ONI_SCHEME: &str = "oni";

/// Internal pages served by oni.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Page {
    Start,
    Version,
    Licenses,
    Tor,
    Leak,
    History,
    Downloads,
    Permissions,
    Adblock,
    Settings,
    Error,
    NotFound,
}

impl Page {
    /// All real pages (excludes [`Page::NotFound`] and [`Page::Error`]), in
    /// navigation bar order.
    pub const NAV: [Page; 10] = [
        Page::Start,
        Page::Tor,
        Page::Leak,
        Page::History,
        Page::Downloads,
        Page::Permissions,
        Page::Adblock,
        Page::Settings,
        Page::Version,
        Page::Licenses,
    ];

    /// Canonical host slug for the page (`"start"`, `"tor"`, ...).
    pub const fn slug(self) -> &'static str {
        match self {
            Page::Start => "start",
            Page::Version => "version",
            Page::Licenses => "licenses",
            Page::Tor => "tor",
            Page::Leak => "leak",
            Page::History => "history",
            Page::Downloads => "downloads",
            Page::Permissions => "permissoes",
            Page::Adblock => "adblock",
            Page::Settings => "configuracoes",
            Page::Error => "error",
            Page::NotFound => "notfound",
        }
    }

    /// Maps an already-lowercased host slug to a known page.
    pub(crate) fn from_slug(host: &str) -> Option<Page> {
        match host {
            "start" => Some(Page::Start),
            "version" => Some(Page::Version),
            "licenses" => Some(Page::Licenses),
            "tor" => Some(Page::Tor),
            "leak" => Some(Page::Leak),
            "history" => Some(Page::History),
            "downloads" => Some(Page::Downloads),
            "permissoes" => Some(Page::Permissions),
            "adblock" => Some(Page::Adblock),
            "configuracoes" | "settings" | "config" => Some(Page::Settings),
            "error" => Some(Page::Error),
            _ => None,
        }
    }

    /// Whether the page reads state from the URL query string.
    pub(crate) fn keeps_query(self) -> bool {
        matches!(self, Page::Error)
    }
}

/// Snapshot of the Tor engine state for display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TorStateView {
    Off,
    Starting { percent: u8 },
    Ready,
    Error(String),
}

impl Default for TorStateView {
    fn default() -> Self {
        TorStateView::Off
    }
}

/// One history entry, already ordered newest-first by the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryRow {
    pub title: String,
    pub url: String,
    pub visited_at_ms: u64,
}

/// One download entry from the current session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadRow {
    pub filename: String,
    pub url: String,
    pub state: String,
    pub path: Option<String>,
}

/// One per-site permission rule (`kind` is one of the stable keys such as
/// `"microfone"` or `"camera"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionRow {
    pub host: String,
    pub kind: String,
    pub allowed: bool,
}

/// One host row in the adblock "by host" table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdblockHostRow {
    pub host: String,
    pub blocked: u64,
}

/// The most recent blocked request, for `oni://adblock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdblockBlockedView {
    pub url: String,
    pub rule: String,
    pub at_ms: u64,
}

/// Adblock counters snapshot (converted from `oni_adblock::Stats` by the app).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdblockStatsView {
    pub blocked_total: u64,
    pub allowed_exceptions: u64,
    pub rules_total: usize,
    pub cosmetic_skipped: u64,
    pub invalid_skipped: u64,
    pub by_host: Vec<AdblockHostRow>,
    pub last_blocked: Option<AdblockBlockedView>,
}

impl Default for AdblockStatsView {
    fn default() -> Self {
        AdblockStatsView {
            blocked_total: 0,
            allowed_exceptions: 0,
            rules_total: 0,
            cosmetic_skipped: 0,
            invalid_skipped: 0,
            by_host: Vec::new(),
            last_blocked: None,
        }
    }
}

/// One filter-list source row (converted from `oni_adblock::ListSource`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdblockSourceRow {
    pub id: String,
    pub name: String,
    pub url: String,
    pub enabled: bool,
    pub last_updated_ms: Option<u64>,
    pub last_status: Option<String>,
}

/// Data snapshot rendered into the internal pages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Data {
    pub version: String,
    pub tor_state: TorStateView,
    pub proxy_port: Option<u16>,
    pub route_clearnet_via_tor: bool,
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
    /// Message of the last list update (`None` before any update).
    pub adblock_update_status: Option<String>,
    /// Whether the last list update succeeded (`None` before any update).
    pub adblock_update_ok: Option<bool>,
    pub adblock_last_error: Option<String>,
    /// Dias de retenção do histórico (0 = nunca apaga).
    pub retention_history_days: u32,
    /// Dias de retenção de capturas (0 = nunca apaga).
    pub retention_captures_days: u32,
    /// Dias de retenção de relatórios `Normal` (0 = nunca apaga).
    pub retention_reports_days: u32,
    /// Total de achados no vault.
    pub findings_total: usize,
    /// Achados com severidade `CRITICO`.
    pub findings_critico: usize,
    /// Se já existe backup criptografado em `backups/oni-backup.oni`.
    pub backup_exists: bool,
    /// Tamanho do backup em bytes (0 quando ausente).
    pub backup_size_bytes: u64,
    /// Mensagem da última ação de dados (retenção/exportação/backup/wipe).
    pub data_status: Option<String>,
    /// Se a última ação de dados teve sucesso (`None` antes de qualquer ação).
    pub data_ok: Option<bool>,
}

impl Default for Data {
    fn default() -> Self {
        Data {
            version: String::new(),
            tor_state: TorStateView::Off,
            proxy_port: None,
            route_clearnet_via_tor: false,
            disable_quic: true,
            disable_webrtc: true,
            deny_device_permissions: true,
            https_only: true,
            block_third_party_cookies: true,
            trim_referrer: true,
            history: Vec::new(),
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
        }
    }
}

/// Broad category of a failed navigation, derived from the browser error
/// status and shown on `oni://error`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorReason {
    Dns,
    Connect,
    Timeout,
    Cert,
    Reset,
    Offline,
    Other,
}

impl ErrorReason {
    /// Maps the `reason` query slug to a category (unknown -> `Other`).
    pub fn from_slug(slug: &str) -> Self {
        match slug.trim().to_ascii_lowercase().as_str() {
            "dns" => ErrorReason::Dns,
            "connect" => ErrorReason::Connect,
            "timeout" => ErrorReason::Timeout,
            "cert" => ErrorReason::Cert,
            "reset" => ErrorReason::Reset,
            "offline" => ErrorReason::Offline,
            _ => ErrorReason::Other,
        }
    }

    /// Short Portuguese title for the reason.
    pub const fn title(self) -> &'static str {
        match self {
            ErrorReason::Dns => "Endereço não encontrado",
            ErrorReason::Connect => "Falha de conexão",
            ErrorReason::Timeout => "Tempo esgotado",
            ErrorReason::Cert => "Certificado inválido",
            ErrorReason::Reset => "Conexão interrompida",
            ErrorReason::Offline => "Sem conexão",
            ErrorReason::Other => "Erro de navegação",
        }
    }

    /// One-sentence Portuguese explanation.
    pub const fn description(self) -> &'static str {
        match self {
            ErrorReason::Dns => {
                "O endereço não foi encontrado no DNS. Verifique se o site existe e se o proxy local está ativo."
            }
            ErrorReason::Connect => {
                "Não foi possível conectar ao servidor. O site pode estar fora do ar ou recusando a conexão."
            }
            ErrorReason::Timeout => "O servidor demorou demais para responder.",
            ErrorReason::Cert => "O certificado de segurança do site não pôde ser verificado.",
            ErrorReason::Reset => "A conexão com o servidor foi interrompida.",
            ErrorReason::Offline => "Sem conexão de rede.",
            ErrorReason::Other => "Ocorreu um erro ao carregar esta página.",
        }
    }
}

/// Parameters rendered by [`Page::Error`], parsed from the page URL query.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ErrorInfo {
    /// Validated `http://`/`https://` URL the "Tentar novamente" button opens.
    pub target: Option<String>,
    /// Sanitized original address for display (even when not retryable).
    pub display_url: Option<String>,
    pub reason: ErrorReason,
    pub code: Option<u32>,
}

impl Default for ErrorReason {
    fn default() -> Self {
        ErrorReason::Other
    }
}

/// Case-insensitive ASCII prefix strip; returns the remainder on match.
fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        s.get(prefix.len()..)
    } else {
        None
    }
}

/// First host segment: everything before the first `/`, `?`, or `#`.
fn host_segment(rest: &str) -> &str {
    rest.split(['/', '?', '#']).next().unwrap_or("")
}

/// Splits the remainder after the scheme/host prefix into the raw query
/// string (without `?` or `#`), when present and non-empty.
fn query_segment(rest: &str) -> Option<&str> {
    let no_fragment = rest.split('#').next().unwrap_or("");
    let (_, query) = no_fragment.split_once('?')?;
    if query.is_empty() {
        None
    } else {
        Some(query)
    }
}

/// Parses the part after `oni://` (or after `http://oni.`) into a known page
/// and its raw query string. Unknown slugs become [`Page::NotFound`].
fn page_from_rest(rest: &str) -> (Page, Option<&str>) {
    let host = host_segment(rest).to_ascii_lowercase();
    let page = Page::from_slug(&host).unwrap_or(Page::NotFound);
    (page, query_segment(rest))
}

/// Canonical URL for a page, preserving the raw query only for pages that
/// consume it (currently [`Page::Error`]).
fn canonical_for(page: Page, query: Option<&str>) -> String {
    match query {
        Some(q) if page.keeps_query() && !q.is_empty() => format!("oni://{}?{}", page.slug(), q),
        _ => page_url(page).to_string(),
    }
}

/// Canonical `oni://<page>` URL for a page.
pub fn page_url(page: Page) -> &'static str {
    match page {
        Page::Start => "oni://start",
        Page::Version => "oni://version",
        Page::Licenses => "oni://licenses",
        Page::Tor => "oni://tor",
        Page::Leak => "oni://leak",
        Page::History => "oni://history",
        Page::Downloads => "oni://downloads",
        Page::Permissions => "oni://permissoes",
        Page::Adblock => "oni://adblock",
        Page::Settings => "oni://configuracoes",
        Page::Error => "oni://error",
        Page::NotFound => "oni://notfound",
    }
}

/// Parses an `oni://` URL into a [`Page`].
///
/// Scheme and host are matched case-insensitively. The host is the first
/// segment after `oni://` (before `/`, `?`, or `#`). An empty or unknown host
/// yields `Some(Page::NotFound)`; a non-`oni://` URL yields `None`.
pub fn parse_oni_url(url: &str) -> Option<Page> {
    let trimmed = url.trim();
    let rest = strip_prefix_ci(trimmed, "oni://")?;
    let (page, _) = page_from_rest(rest);
    Some(page)
}

/// Resolves omnibox input that targets an internal page.
///
/// Accepts `oni://...` (any known page, unknown -> `oni://notfound`; the
/// error page keeps its query string) and the `about:` aliases (`version`,
/// `licenses`, `tor`, `leak`, `history`, `downloads`, `permissoes`, and
/// `start`/`newtab`/`home`/`blank`). Everything else is `None`.
pub fn parse_internal_input(input: &str) -> Option<String> {
    let trimmed = input.trim();
    if let Some(rest) = strip_prefix_ci(trimmed, "oni://") {
        let (page, query) = page_from_rest(rest);
        return Some(canonical_for(page, query));
    }
    let rest = strip_prefix_ci(trimmed, "about:")?;
    let host = host_segment(rest).to_ascii_lowercase();
    let page = match host.as_str() {
        "version" => Page::Version,
        "licenses" => Page::Licenses,
        "tor" => Page::Tor,
        "leak" => Page::Leak,
        "history" => Page::History,
        "downloads" => Page::Downloads,
        "permissoes" | "permissions" => Page::Permissions,
        "adblock" => Page::Adblock,
        "configuracoes" | "settings" | "config" => Page::Settings,
        "start" | "newtab" | "home" | "blank" => Page::Start,
        _ => return None,
    };
    Some(page_url(page).to_string())
}

/// Converts a URL coming from the WebView into a canonical internal URL.
///
/// Handles both `oni://<page>...` and the wry Windows workaround
/// `http://oni.<page>...` (case-insensitive scheme/host). The query string is
/// preserved for [`Page::Error`] and dropped for every other page. A host
/// starting with `oni.` that does not map to a known page becomes
/// `oni://notfound` (so `http://oni.start.evil.com/x` is `oni://notfound`,
/// while `http://onion.com` is not an `oni.` host at all and yields `None`).
/// Any other URL yields `None`.
pub fn canonicalize(url: &str) -> Option<String> {
    let trimmed = url.trim();
    if let Some(rest) = strip_prefix_ci(trimmed, "oni://") {
        let (page, query) = page_from_rest(rest);
        return Some(canonical_for(page, query));
    }
    let rest = strip_prefix_ci(trimmed, "http://")?;
    let host = host_segment(rest).to_ascii_lowercase();
    let after = host.strip_prefix("oni.")?;
    let page = Page::from_slug(after).unwrap_or(Page::NotFound);
    let query = query_segment(rest);
    Some(canonical_for(page, query))
}

/// Turns a canonical `oni://<page>` URL into the wry workaround URL
/// `http://oni.<page>` (`use_https = false`). Unknown hosts become
/// `http://oni.notfound`; the query string is preserved only for
/// [`Page::Error`]. Non-`oni://` input yields `None`.
pub fn to_workaround_url(canonical: &str) -> Option<String> {
    let rest = strip_prefix_ci(canonical.trim(), "oni://")?;
    let (page, query) = page_from_rest(rest);
    match query {
        Some(q) if page.keeps_query() && !q.is_empty() => {
            Some(format!("http://oni.{}?{}", page.slug(), q))
        }
        _ => Some(format!("http://oni.{}", page.slug())),
    }
}

/// Decodes `application/x-www-form-urlencoded` bytes (`+` -> space, `%XX`).
fn percent_decode(input: &str) -> String {
    fn hex(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => match (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                (Some(high), Some(low)) => {
                    out.push((high << 4) | low);
                    i += 3;
                }
                _ => {
                    out.push(b'%');
                    i += 1;
                }
            },
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Removes control characters, collapses surrounding whitespace and caps the
/// length of a display string.
fn sanitize_display(raw: &str) -> String {
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
    let trimmed = cleaned.trim();
    if trimmed.chars().count() > 300 {
        let mut short: String = trimmed.chars().take(300).collect();
        short.push('…');
        short
    } else {
        trimmed.to_string()
    }
}

/// Only `http://` and `https://` URLs with a non-empty host and no whitespace
/// or control characters are offered as a retry target.
pub(crate) fn is_retryable_url(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2048
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    let rest = match strip_prefix_ci(trimmed, "https://") {
        Some(rest) => rest,
        None => match strip_prefix_ci(trimmed, "http://") {
            Some(rest) => rest,
            None => return false,
        },
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    !host.is_empty()
}

/// Parses `url`, `reason` and `code` from the raw query of `oni://error`.
fn parse_error_info(query: Option<&str>) -> ErrorInfo {
    let mut raw_url: Option<String> = None;
    let mut reason_slug = String::new();
    let mut code: Option<u32> = None;
    if let Some(query) = query {
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (raw_key, raw_value) = match pair.split_once('=') {
                Some((key, value)) => (key, value),
                None => (pair, ""),
            };
            let key = percent_decode(raw_key);
            let value = percent_decode(raw_value);
            match key.as_str() {
                "url" => raw_url = Some(value),
                "reason" => reason_slug = value,
                "code" => code = value.trim().parse::<u32>().ok(),
                _ => {}
            }
        }
    }
    let reason = ErrorReason::from_slug(&reason_slug);
    let display_url = raw_url
        .map(|u| sanitize_display(&u))
        .filter(|u| !u.is_empty());
    let target = display_url
        .as_deref()
        .filter(|u| is_retryable_url(u))
        .map(str::to_string);
    ErrorInfo {
        target,
        display_url,
        reason,
        code,
    }
}

/// Renders the HTML for the page identified by `canonical_url`.
///
/// Non-`oni://` URLs and unknown `oni://` hosts render [`Page::NotFound`].
/// For [`Page::Error`], the `url`, `reason` and `code` query parameters feed
/// the error page; an invalid or missing retry URL simply omits the button.
pub fn render_for_url(canonical_url: &str, data: &Data) -> String {
    let trimmed = canonical_url.trim();
    let Some(rest) = strip_prefix_ci(trimmed, "oni://") else {
        return pages::render_with_error(Page::NotFound, &ErrorInfo::default(), data);
    };
    let (page, query) = page_from_rest(rest);
    let error = if page == Page::Error {
        parse_error_info(query)
    } else {
        ErrorInfo::default()
    };
    pages::render_with_error(page, &error, data)
}
