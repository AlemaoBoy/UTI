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
    NotFound,
}

impl Page {
    /// All real pages (excludes [`Page::NotFound`]), in navigation bar order.
    pub const NAV: [Page; 7] = [
        Page::Start,
        Page::Tor,
        Page::Leak,
        Page::History,
        Page::Downloads,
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
            _ => None,
        }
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
    pub history: Vec<HistoryRow>,
    pub downloads: Vec<DownloadRow>,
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
            history: Vec::new(),
            downloads: Vec::new(),
        }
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
    let host = host_segment(rest).to_ascii_lowercase();
    Some(Page::from_slug(&host).unwrap_or(Page::NotFound))
}

/// Resolves omnibox input that targets an internal page.
///
/// Accepts `oni://...` (any known page, unknown -> `oni://notfound`) and the
/// `about:` aliases (`version`, `licenses`, `tor`, `leak`, `history`,
/// `downloads`, and `start`/`newtab`/`home`/`blank`). Everything else is
/// `None`.
pub fn parse_internal_input(input: &str) -> Option<String> {
    let trimmed = input.trim();
    if strip_prefix_ci(trimmed, "oni://").is_some() {
        let page = parse_oni_url(trimmed).unwrap_or(Page::NotFound);
        return Some(page_url(page).to_string());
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
        "start" | "newtab" | "home" | "blank" => Page::Start,
        _ => return None,
    };
    Some(page_url(page).to_string())
}

/// Converts a URL coming from the WebView into a canonical internal URL.
///
/// Handles both `oni://<page>...` and the wry Windows workaround
/// `http://oni.<page>...` (case-insensitive scheme/host). A host starting
/// with `oni.` that does not map to a known page becomes `oni://notfound`
/// (so `http://oni.start.evil.com/x` is `oni://notfound`, while
/// `http://onion.com` is not an `oni.` host at all and yields `None`).
/// Any other URL yields `None`.
pub fn canonicalize(url: &str) -> Option<String> {
    let trimmed = url.trim();
    if let Some(page) = parse_oni_url(trimmed) {
        return Some(page_url(page).to_string());
    }
    let rest = strip_prefix_ci(trimmed, "http://")?;
    let host = host_segment(rest).to_ascii_lowercase();
    let after = host.strip_prefix("oni.")?;
    let page = Page::from_slug(after).unwrap_or(Page::NotFound);
    Some(page_url(page).to_string())
}

/// Turns a canonical `oni://<page>` URL into the wry workaround URL
/// `http://oni.<page>` (`use_https = false`). Unknown hosts become
/// `http://oni.notfound`; non-`oni://` input yields `None`.
pub fn to_workaround_url(canonical: &str) -> Option<String> {
    let page = parse_oni_url(canonical)?;
    Some(format!("http://oni.{}", page.slug()))
}

/// Renders the HTML for the page identified by `canonical_url`.
///
/// Non-`oni://` URLs and unknown `oni://` hosts render [`Page::NotFound`].
pub fn render_for_url(canonical_url: &str, data: &Data) -> String {
    let page = parse_oni_url(canonical_url).unwrap_or(Page::NotFound);
    render(page, data)
}
