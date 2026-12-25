//! oni-policy — pure navigation policy for oni v1.
//!
//! Turns raw omnibox text into a navigation decision, builds DuckDuckGo HTML
//! search URLs, and gates which URLs and onion hosts the browser may load.
//! No I/O, no network, no UI dependencies.

use url::Url;

/// DuckDuckGo HTML endpoint prefix; the percent-encoded query is appended.
pub const SEARCH_URL_PREFIX: &str = "https://html.duckduckgo.com/html/?q=";

/// Non-hierarchical or dangerous schemes always treated as explicit schemes
/// (blocked in v1), even without a following `//`. `host:port` is not a scheme.
const BLOCKED_SCHEMES: &[&str] = &[
    "javascript",
    "data",
    "vbscript",
    "about",
    "mailto",
    "blob",
    "file",
    "view-source",
    "chrome",
    "ftp",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NavDecision {
    /// Final absolute http/https URL to load.
    Navigate(String),
    /// Refused; string is a short human-readable reason.
    Blocked(String),
}

/// Turn raw omnibox input into a navigation decision.
pub fn normalize_input(input: &str) -> NavDecision {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return NavDecision::Blocked("empty address".to_string());
    }
    if trimmed.chars().any(|c| c.is_ascii_control()) {
        // Control chars can smuggle line breaks or terminal escapes into
        // downstream consumers (WebView, logs); refuse them outright.
        return NavDecision::Blocked("control character in address".to_string());
    }

    if let Some(scheme) = explicit_scheme(trimmed) {
        return match scheme.as_str() {
            "http" | "https" => match Url::parse(trimmed) {
                Ok(url) if url.host_str().is_some_and(|h| !h.is_empty()) => {
                    NavDecision::Navigate(url.to_string())
                }
                Ok(_) => NavDecision::Blocked("missing host".to_string()),
                Err(_) => NavDecision::Blocked("invalid URL".to_string()),
            },
            other => NavDecision::Blocked(format!("scheme not allowed: {other}")),
        };
    }

    if trimmed.chars().any(char::is_whitespace) {
        let query = trimmed.split_whitespace().collect::<Vec<_>>().join(" ");
        return NavDecision::Navigate(search_url(&query));
    }

    if looks_like_host(trimmed) {
        if let Ok(url) = Url::parse(&format!("https://{trimmed}")) {
            // Parsing can still fail on bad ports or malformed IPv6 brackets;
            // fall through to a search instead of surfacing a dead navigation.
            if url.host_str().is_some_and(|h| !h.is_empty()) {
                return NavDecision::Navigate(url.to_string());
            }
        }
    }

    NavDecision::Navigate(search_url(trimmed))
}

/// Build a DuckDuckGo HTML search URL for a query.
pub fn search_url(query: &str) -> String {
    let encoded: String = url::form_urlencoded::byte_serialize(query.as_bytes()).collect();
    format!("{SEARCH_URL_PREFIX}{encoded}")
}

/// True only for valid Tor v3 onion hosts (56 base32 chars [a-z2-7] + ".onion",
/// optional preceding subdomain labels); v2 (16 chars) must be false.
pub fn is_onion_v3_host(host: &str) -> bool {
    let normalized = host.to_ascii_lowercase();
    let without_port = match normalized.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => normalized.as_str(),
    };
    let trimmed = without_port.strip_suffix('.').unwrap_or(without_port);

    let Some(prefix) = trimmed.strip_suffix(".onion") else {
        return false;
    };
    let (subdomains, address) = match prefix.rsplit_once('.') {
        Some((subs, addr)) => (Some(subs), addr),
        None => (None, prefix),
    };

    if address.len() != 56 || !address.bytes().all(is_base32_char) {
        return false;
    }
    if let Some(subs) = subdomains {
        for label in subs.split('.') {
            if !is_valid_subdomain_label(label) {
                return false;
            }
        }
    }
    true
}

/// True if the browser is allowed to navigate to this URL in v1
/// (http or https with a non-empty host; "about:blank" allowed).
/// Blocks file:, javascript:, data:, vbscript:, chrome:, mailto:, blob:, etc.
pub fn is_navigation_allowed(url: &str) -> bool {
    if url.trim().eq_ignore_ascii_case("about:blank") {
        return true;
    }
    match Url::parse(url) {
        Ok(parsed) => {
            matches!(parsed.scheme(), "http" | "https")
                && parsed.host_str().is_some_and(|h| !h.is_empty())
        }
        Err(_) => false,
    }
}

/// Lowercased scheme name when the prefix behaves like a real scheme:
/// `scheme://…` or a known blocked scheme such as `javascript:` / `about:`.
/// A bare `host:port` (`example.com:8080`, `localhost:3000`) is not a scheme.
fn explicit_scheme(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    if !bytes.first()?.is_ascii_alphabetic() {
        return None;
    }
    let mut end = 1;
    while end < bytes.len() {
        let b = bytes[end];
        if b == b':' {
            let scheme = input[..end].to_ascii_lowercase();
            let rest = &input[end + 1..];
            if rest.starts_with("//") || BLOCKED_SCHEMES.contains(&scheme.as_str()) {
                return Some(scheme);
            }
            return None;
        }
        if !(b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.') {
            return None;
        }
        end += 1;
    }
    None
}

fn looks_like_host(input: &str) -> bool {
    if input.contains('.') {
        return true;
    }
    let lower = input.to_ascii_lowercase();
    if lower == "localhost" || lower.starts_with("localhost:") || lower.starts_with("localhost/") {
        return true;
    }
    is_bracketed_ipv6(input)
}

fn is_bracketed_ipv6(input: &str) -> bool {
    input.starts_with('[') && input.contains(']')
}

fn is_base32_char(b: u8) -> bool {
    b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b)
}

fn is_valid_subdomain_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    let &last = bytes.last().unwrap_or(&first);
    if first == b'-' || last == b'-' {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

#[cfg(test)]
mod tests;
