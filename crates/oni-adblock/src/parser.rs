//! Filter-line parser: Adblock Plus / uBlock Origin / EasyList subset and
//! hosts-file lines compiled into [`FilterRule`]s.
//!
//! Policy for options this engine cannot evaluate:
//! - Supported: `third-party`/`3p`, `~third-party`, `first-party`/`1p`,
//!   `~first-party`, positive and negated resource types (`script`, `image`,
//!   `stylesheet`/`css`, `xmlhttprequest`/`xhr`, `document`/`doc`,
//!   `subdocument`/`frame`, `font`, `media`, `websocket`, `ping`, `other`,
//!   `popup`), `domain=a.com|~b.com` (`,` also accepted between domains),
//!   `match-case`, `important`, `badfilter`.
//! - Everything else (e.g. `csp=`, `redirect=`, `rewrite=`, `removeparam=`,
//!   `header=`, `method=`, `sitekey=`, `generichide`, ...) restricts or alters
//!   the rule in ways this engine does not implement, so the whole rule is
//!   skipped and counted in `invalid_skipped`.
//! - Cosmetic rules (any line carrying `##`, `#@#`, `#?#`, `#$#`, `#%#`) are
//!   counted in `cosmetic_skipped` and never compiled.
//! - Regex compilation failure, malformed option lists, contradictory party
//!   options, or anchor/magic-only patterns count as `invalid_skipped`.

use regex::{Regex, RegexBuilder};

use crate::engine::{ListStats, Party, RequestType, RuleOptions};

/// Hard cap on one filter line (characters); longer lines are rejected.
pub(crate) const MAX_RULE_CHARS: usize = 8192;

const COSMETIC_MARKERS: [&str; 5] = ["##", "#@#", "#?#", "#$#", "#%#"];

/// Which syntax a raw list is parsed as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ParseMode {
    /// Detect hosts-file lines per line, parse the rest as ABP.
    Auto,
    /// Only hosts-file lines (`0.0.0.0 host`, `127.0.0.1 host`, bare host).
    Hosts,
}

/// One compiled, active-or-badfilter filter rule.
#[derive(Debug, Clone)]
pub(crate) struct FilterRule {
    /// Original trimmed line (or synthesized `||host^` for hosts entries).
    pub raw: String,
    /// Normalized text used by `$badfilter` to disable identical rules.
    pub identity: String,
    pub exception: bool,
    pub badfilter: bool,
    pub regex: Regex,
    /// Fixed host literal for the fast host-suffix index, when safe.
    pub host_key: Option<String>,
    pub options: RuleOptions,
}

enum HostsParse {
    Rules(Vec<FilterRule>),
    /// Recognized as hosts-file noise (comment, localhost, broadcast, ...).
    Ignore,
    NotHosts,
}

/// Parse a raw list into rules plus load statistics (badfilter application is
/// done by the engine). `rules` still contains badfilter rules; the caller
/// inspects `rule.badfilter` / `rule.identity`.
pub(crate) fn parse_rules(raw: &str, mode: ParseMode) -> (Vec<FilterRule>, ListStats) {
    let mut rules = Vec::new();
    let mut stats = ListStats::default();

    for raw_line in raw.lines() {
        stats.total_lines += 1;
        let line = raw_line.trim().trim_start_matches('\u{feff}');
        if line.is_empty() || line.starts_with('!') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            continue; // `[Adblock Plus 2.0]` and friends
        }

        if mode == ParseMode::Auto {
            if has_cosmetic_marker(line) {
                stats.cosmetic_skipped += 1;
                continue;
            }
            if line.starts_with('#') {
                continue; // hosts-file comment
            }
        } else if line.starts_with('#') {
            continue;
        }

        match parse_hosts_line(line) {
            HostsParse::Rules(found) => {
                rules.extend(found);
                continue;
            }
            HostsParse::Ignore => continue,
            HostsParse::NotHosts => {
                if mode == ParseMode::Hosts {
                    stats.invalid_skipped += 1;
                    continue;
                }
            }
        }

        if line.chars().count() > MAX_RULE_CHARS {
            stats.invalid_skipped += 1;
            continue;
        }
        match parse_abp_line(line) {
            Ok(rule) => rules.push(rule),
            Err(()) => stats.invalid_skipped += 1,
        }
    }

    (rules, stats)
}

fn has_cosmetic_marker(line: &str) -> bool {
    COSMETIC_MARKERS.iter().any(|m| line.contains(m))
}

fn is_ignored_host_token(tok: &str) -> bool {
    let lower = tok.trim_end_matches('.').to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "localhost"
            | "localhost.localdomain"
            | "ip6-localhost"
            | "ip6-loopback"
            | "broadcasthost"
            | "broadcast"
            | "0.0.0.0"
            | "127.0.0.1"
            | "255.255.255.255"
            | "::"
            | "::1"
    ) || lower.ends_with(".localhost")
        || lower.starts_with("127.")
}

/// Validate a hosts-file hostname. Returns the normalized lowercase host.
pub(crate) fn validate_host_token(tok: &str) -> Option<String> {
    let host = tok.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 || !host.contains('.') {
        return None;
    }
    if is_ignored_host_token(&host) {
        return None;
    }
    let mut all_numeric = true;
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return None;
        }
        if !label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return None;
        }
        if !label.chars().all(|c| c.is_ascii_digit()) {
            all_numeric = false;
        }
    }
    if all_numeric {
        return None; // IPv4 literals and numeric-only hosts
    }
    Some(host)
}

fn host_rule(domain: &str) -> Option<FilterRule> {
    let raw = format!("||{domain}^");
    parse_abp_line(&raw).ok()
}

fn parse_hosts_line(line: &str) -> HostsParse {
    let code = line.split('#').next().unwrap_or("").trim();
    if code.is_empty() {
        return HostsParse::Ignore;
    }
    let tokens: Vec<&str> = code.split_whitespace().collect();
    let Some(&first) = tokens.first() else {
        return HostsParse::Ignore;
    };

    if matches!(first, "0.0.0.0" | "127.0.0.1" | "255.255.255.255" | "::" | "::1") {
        let mut rules = Vec::new();
        for tok in &tokens[1..] {
            if let Some(host) = validate_host_token(tok) {
                if let Some(rule) = host_rule(&host) {
                    rules.push(rule);
                }
            }
        }
        return if rules.is_empty() {
            HostsParse::Ignore
        } else {
            HostsParse::Rules(rules)
        };
    }

    if tokens.len() != 1 {
        return HostsParse::NotHosts;
    }
    if is_ignored_host_token(first) {
        return HostsParse::Ignore;
    }
    // Tokens carrying filter syntax belong to the ABP parser, not hosts.
    let hostish = first
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
    if !hostish {
        return HostsParse::NotHosts;
    }
    if let Some(host) = validate_host_token(first) {
        return match host_rule(&host) {
            Some(rule) => HostsParse::Rules(vec![rule]),
            None => HostsParse::Ignore,
        };
    }
    // Hostish-looking but invalid (numeric IPs, dotted junk, single labels).
    if first.contains('.') {
        HostsParse::Ignore
    } else {
        // Bare word: could be a plain ABP substring rule (e.g. `adserver`).
        HostsParse::NotHosts
    }
}

/// Split `pattern$options` at the LAST `$` when the tail looks like an option
/// list and the pattern head is non-empty.
fn split_options(rest: &str) -> (&str, Option<&str>) {
    let Some(idx) = rest.rfind('$') else {
        return (rest, None);
    };
    let (head, tail) = rest.split_at(idx);
    let opts = &tail[1..];
    if head.is_empty() || opts.is_empty() {
        return (rest, None);
    }
    let looks_like_options = opts.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, '~' | '_' | '=' | ',' | '|' | '-' | '.' | ':' | '*')
    });
    if looks_like_options {
        (head, Some(opts))
    } else {
        (rest, None)
    }
}

fn type_bit(name: &str) -> Option<u16> {
    let rt = match name {
        "script" => RequestType::Script,
        "image" | "img" => RequestType::Image,
        "stylesheet" | "css" => RequestType::Stylesheet,
        "xmlhttprequest" | "xhr" => RequestType::XmlHttpRequest,
        "document" | "doc" | "popup" => RequestType::Document,
        "subdocument" | "frame" => RequestType::Subdocument,
        "font" => RequestType::Font,
        "media" => RequestType::Media,
        "websocket" => RequestType::Websocket,
        "ping" => RequestType::Ping,
        "other" => RequestType::Other,
        _ => return None,
    };
    Some(rt.bit())
}

/// Whether a comma-separated token after `domain=` is another domain entry
/// rather than a new option (`$domain=a.com,b.com,script`).
fn looks_like_domain_entry(tok: &str) -> bool {
    let body = tok.strip_prefix('~').unwrap_or(tok);
    tok.contains('.') && !tok.contains('=') && validate_domain_entry(body).is_some()
}

fn validate_domain_entry(tok: &str) -> Option<String> {
    let body = tok.trim().trim_start_matches('~');
    let host = body.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return None;
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return None;
    }
    Some(host)
}

fn parse_abp_line(line: &str) -> Result<FilterRule, ()> {
    let (exception, rest) = match line.strip_prefix("@@") {
        Some(r) => (true, r),
        None => (false, line),
    };
    let (pattern, opts) = split_options(rest);
    if pattern.is_empty()
        || !pattern
            .chars()
            .any(|c| !matches!(c, '|' | '*' | '^'))
    {
        return Err(());
    }

    let mut options = RuleOptions::default();
    let mut party: Option<Party> = None;
    let mut had_badfilter = false;
    let mut kept_tokens: Vec<String> = Vec::new();

    if let Some(opts) = opts {
        let tokens: Vec<&str> = opts.split(',').collect();
        let mut i = 0usize;
        while i < tokens.len() {
            let tok = tokens[i].trim();
            i += 1;
            if tok.is_empty() {
                return Err(());
            }
            let lower = tok.to_ascii_lowercase();
            if lower == "badfilter" {
                had_badfilter = true;
                continue;
            }
            kept_tokens.push(tok.to_string());

            if lower.starts_with("domain=") {
                let first_val = &tok["domain=".len()..];
                let mut raw_entries: Vec<String> = first_val
                    .split('|')
                    .map(|s| s.trim().to_string())
                    .collect();
                while i < tokens.len() {
                    let next = tokens[i].trim();
                    if next.is_empty() || !looks_like_domain_entry(next) {
                        break;
                    }
                    kept_tokens.push(next.to_string());
                    raw_entries.extend(next.split('|').map(|s| s.trim().to_string()));
                    i += 1;
                }
                for entry in raw_entries {
                    if entry.is_empty() {
                        continue;
                    }
                    let (negated, body) = match entry.strip_prefix('~') {
                        Some(b) => (true, b),
                        None => (false, entry.as_str()),
                    };
                    let Some(host) = validate_domain_entry(body) else {
                        return Err(());
                    };
                    if negated {
                        options.domains_exclude.push(host);
                    } else {
                        options.domains_include.push(host);
                    }
                }
                if options.domains_include.is_empty() && options.domains_exclude.is_empty() {
                    return Err(());
                }
                continue;
            }

            if let Some(bit) = lower.strip_prefix('~').and_then(type_bit) {
                options.types_exclude |= bit;
                continue;
            }
            if let Some(bit) = type_bit(&lower) {
                options.types_include |= bit;
                continue;
            }
            let new_party = match lower.as_str() {
                "third-party" | "3p" => Some(Party::ThirdParty),
                "~third-party" => Some(Party::FirstParty),
                "first-party" | "1p" => Some(Party::FirstParty),
                "~first-party" => Some(Party::ThirdParty),
                _ => None,
            };
            if let Some(np) = new_party {
                match party {
                    None => party = Some(np),
                    Some(existing) if existing == np => {}
                    Some(_) => return Err(()), // contradictory party constraints
                }
                continue;
            }
            match lower.as_str() {
                "important" => options.important = true,
                "match-case" => options.match_case = true,
                // Unknown or restrictive-unsupported option: skip whole rule.
                _ => return Err(()),
            }
        }
    }

    options.third_party_only = party == Some(Party::ThirdParty);
    options.first_party_only = party == Some(Party::FirstParty);
    options.badfilter = had_badfilter;

    let mut identity = String::new();
    if exception {
        identity.push_str("@@");
    }
    identity.push_str(pattern);
    if !kept_tokens.is_empty() {
        identity.push('$');
        identity.push_str(&kept_tokens.join(","));
    }

    let host_key = extract_host_key(pattern);
    let regex_source = build_regex_source(pattern);
    let regex = RegexBuilder::new(&regex_source)
        .case_insensitive(!options.match_case)
        .build()
        .map_err(|_| ())?;

    Ok(FilterRule {
        raw: line.to_string(),
        identity,
        exception,
        badfilter: had_badfilter,
        regex,
        host_key,
        options,
    })
}

/// Extract a fixed host literal for `||host...` rules where the character after
/// the literal guarantees the host ends at a label boundary (`^ / ? # :`).
/// Returns `None` for everything else (kept in the generic scan list).
fn extract_host_key(pattern: &str) -> Option<String> {
    let rest = pattern.strip_prefix("||")?;
    let mut end = 0usize;
    for (i, c) in rest.char_indices() {
        if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
            end = i + c.len_utf8();
        } else {
            break;
        }
    }
    if end == 0 {
        return None;
    }
    let literal = &rest[..end];
    let next = rest[end..].chars().next()?;
    if matches!(next, '^' | '/' | '?' | '#' | ':') {
        Some(literal.to_ascii_lowercase())
    } else {
        None
    }
}

/// Build the regex source for `pattern`. The case-insensitive flag is applied
/// by the caller via [`RegexBuilder`] unless the `match-case` option is set;
/// `^` is a URL separator (anything except alphanumerics, `_`, `-`, `.`, `%`,
/// or end of URL), `*` is a wildcard, `|` anchors the start/end.
fn build_regex_source(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len() * 2 + 40);
    let mut rest: &str;

    if let Some(r) = pattern.strip_prefix("||") {
        out.push_str(r"^[a-z][a-z0-9+.\-]*://(?:[^/?#]*\.)?");
        rest = r;
    } else if let Some(r) = pattern.strip_prefix('|') {
        out.push('^');
        rest = r;
    } else {
        rest = pattern;
    }

    let end_anchor = rest.ends_with('|');
    if end_anchor {
        rest = &rest[..rest.len() - 1];
    }

    for c in rest.chars() {
        match c {
            '*' => out.push_str(".*"),
            '^' => out.push_str(r"(?:[^A-Za-z0-9_\-.%]|$)"),
            _ => out.push_str(&regex::escape(&c.to_string())),
        }
    }
    if end_anchor {
        out.push('$');
    }
    out
}
