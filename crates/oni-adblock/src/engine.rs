//! Matching engine: request description, rule storage, allowlist, counters.
//!
//! Rules are evaluated in load order. Exception rules (`@@`) beat block rules,
//! except block rules marked `$important`. Hostname-only block rules are
//! indexed by exact suffix for O(labels) lookup; the remaining rules (generic
//! patterns, wildcards, mid-pattern anchors) are scanned linearly.
//!
//! CONNECT-time checks: for HTTPS the proxy only sees the target hostname, so
//! [`AdblockEngine::evaluate_connect`] evaluates a synthetic `https://host/`
//! document request. Only host-level rules (hosts entries, `||host^` without
//! path/type restrictions that exclude documents) can match there; path- and
//! script/image-specific rules only apply once a plain-HTTP URL is visible.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::parser::{self, FilterRule, ParseMode};

/// Embedded builtin seed list (well-known ad/tracker/analytics hosts).
pub const SEED_LIST: &str = include_str!("../assets/seed.txt");

/// Rule text returned in decisions and logs is capped to this many chars.
pub const MAX_DECISION_RULE_CHARS: usize = 200;

/// Maximum distinct hosts tracked in [`Stats::by_host`]; the rest fold into
/// [`OTHER_HOST_KEY`].
pub const MAX_BY_HOST: usize = 500;

/// Overflow bucket for [`Stats::by_host`].
pub const OTHER_HOST_KEY: &str = "_other";

const SEED_NAME: &str = "builtin-seed";

/// Resource type of a request, mirroring the network filter type options.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RequestType {
    Document,
    Subdocument,
    Script,
    Image,
    Stylesheet,
    XmlHttpRequest,
    Font,
    Media,
    Websocket,
    Ping,
    Other,
}

impl RequestType {
    /// One bit per variant, used by rule option masks.
    pub fn bit(self) -> u16 {
        1u16 << (self as u16)
    }

    /// Map a loose hint string (webRequest-ish names, MIME-ish names, short
    /// forms) to a resource type. Unknown hints map to [`RequestType::Other`].
    pub fn from_hint(hint: &str) -> Self {
        match hint.trim().to_ascii_lowercase().as_str() {
            "document" | "doc" | "main_frame" | "main-frame" | "navigation" | "nav" => {
                RequestType::Document
            }
            "subdocument" | "sub_frame" | "sub-frame" | "subframe" | "frame" | "iframe" => {
                RequestType::Subdocument
            }
            "script" | "js" | "javascript" => RequestType::Script,
            "image" | "img" | "images" => RequestType::Image,
            "stylesheet" | "css" | "style" => RequestType::Stylesheet,
            "xmlhttprequest" | "xhr" | "fetch" | "ajax" => RequestType::XmlHttpRequest,
            "font" | "fonts" => RequestType::Font,
            "media" | "video" | "audio" => RequestType::Media,
            "websocket" | "ws" | "wss" => RequestType::Websocket,
            "ping" | "beacon" => RequestType::Ping,
            _ => RequestType::Other,
        }
    }
}

/// Normalize a hostname for matching: trim whitespace and dots, lowercase.
pub(crate) fn normalize_host(host: &str) -> String {
    host.trim().trim_matches('.').to_ascii_lowercase()
}

fn normalize_source_host(host: &str) -> Option<String> {
    let norm = normalize_host(host);
    if norm.is_empty() {
        None
    } else {
        Some(norm)
    }
}

/// True when `host` equals `domain` or is a subdomain of it on a label
/// boundary (`sub.example.com` matches `example.com`, `notexample.com` does not).
pub(crate) fn host_matches(host: &str, domain: &str) -> bool {
    if host.is_empty() || domain.is_empty() {
        return false;
    }
    if host == domain {
        return true;
    }
    if host.len() > domain.len() && host.ends_with(domain) {
        return host.as_bytes()[host.len() - domain.len() - 1] == b'.';
    }
    false
}

/// A request normalization snapshot used for matching.
///
/// Build with [`RequestInfo::new`] from a full URL, or directly for synthetic
/// requests. `url` has its fragment stripped and scheme/host lowercased by the
/// `url` crate; `host` and `source_host` are lowercase without trailing dots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestInfo {
    pub url: String,
    pub host: String,
    pub source_host: Option<String>,
    pub resource_type: RequestType,
}

impl RequestInfo {
    /// Parse `url`, strip its fragment, and capture the request host and site
    /// (`source_host`). Returns `None` when the URL cannot be parsed or has no
    /// host (fail-open: callers should not block what they cannot classify).
    pub fn new(url: &str, source_host: Option<&str>, resource_type: RequestType) -> Option<Self> {
        let mut parsed = url::Url::parse(url).ok()?;
        let host_raw = parsed.host_str()?;
        let host = normalize_host(host_raw);
        if host.is_empty() {
            return None;
        }
        if host_raw != host {
            // Drop a trailing dot / uppercase in the URL text too so host
            // rules match the same string the host field reports.
            let _ = parsed.set_host(Some(&host));
        }
        parsed.set_fragment(None);
        let url = parsed.to_string();
        let source_host = source_host.and_then(normalize_source_host);
        Some(Self {
            url,
            host,
            source_host,
            resource_type,
        })
    }

    /// Same-site calculation: equal hosts or one host is a subdomain of the
    /// other are same-party. `source_host == None` (direct navigation, no
    /// known first party) counts as first-party.
    pub fn third_party(&self) -> bool {
        let Some(src) = self.source_host.as_deref() else {
            return false;
        };
        let src = normalize_host(src);
        if src.is_empty() {
            return false;
        }
        let host = normalize_host(&self.host);
        if host.is_empty() {
            return false;
        }
        !(host_matches(&host, &src) || host_matches(&src, &host))
    }
}

/// A named raw filter list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterList {
    pub name: String,
    pub raw: String,
}

impl FilterList {
    pub fn new(name: impl Into<String>, raw: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            raw: raw.into(),
        }
    }
}

/// Matching decision for one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Request matches a block rule; `rule` is its text (capped at 200 chars).
    Blocked { rule: String },
    /// No block, or an exception rule won; `exception` is the winning `@@`
    /// rule text when one matched.
    Allowed { exception: Option<String> },
    /// Engine is disabled via [`AdblockEngine::set_enabled`].
    Disabled,
    /// Request host or source site is on the allowlist.
    Allowlisted,
}

/// Summary returned when a list is added to the engine.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ListStats {
    /// Rules actually added (after cosmetics/invalids/badfilter removal).
    pub rules_loaded: usize,
    /// Cosmetic rules skipped (counted, never compiled in v2).
    pub cosmetic_skipped: u64,
    /// Malformed or unsupported-option lines skipped.
    pub invalid_skipped: u64,
    /// Raw lines scanned (including blanks, comments and headers).
    pub total_lines: u64,
}

/// Most recent blocked request, for diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedLog {
    pub url: String,
    pub rule: String,
    /// Caller-supplied clock in Unix epoch milliseconds.
    pub at_ms: u64,
}

/// Runtime and load counters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stats {
    pub blocked_total: u64,
    pub allowed_exceptions: u64,
    pub cosmetic_skipped: u64,
    pub invalid_skipped: u64,
    pub rules_total: usize,
    /// Blocked count keyed by request host, capped at 500 real hosts plus
    /// overflow in `_other`.
    pub by_host: BTreeMap<String, u64>,
    pub last_blocked: Option<BlockedLog>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Party {
    ThirdParty,
    FirstParty,
}

/// Parsed option set for one rule.
#[derive(Debug, Clone, Default)]
pub(crate) struct RuleOptions {
    pub third_party_only: bool,
    pub first_party_only: bool,
    pub types_include: u16,
    pub types_exclude: u16,
    pub domains_include: Vec<String>,
    pub domains_exclude: Vec<String>,
    pub important: bool,
    pub match_case: bool,
    pub badfilter: bool,
}

impl RuleOptions {
    /// Scope check (party, resource type, `domain=`). Does not look at the URL.
    pub(crate) fn eligible(&self, req: &RequestInfo) -> bool {
        if self.third_party_only && !req.third_party() {
            return false;
        }
        if self.first_party_only && req.third_party() {
            return false;
        }
        let bit = req.resource_type.bit();
        if self.types_include != 0 && (self.types_include & bit) == 0 {
            return false;
        }
        if (self.types_exclude & bit) != 0 {
            return false;
        }
        if !self.domains_include.is_empty() {
            let Some(src) = req.source_host.as_deref() else {
                return false;
            };
            let src = normalize_host(src);
            if !self
                .domains_include
                .iter()
                .any(|d| host_matches(&src, d))
            {
                return false;
            }
        }
        if !self.domains_exclude.is_empty() {
            if let Some(src) = req.source_host.as_deref() {
                let src = normalize_host(src);
                if self
                    .domains_exclude
                    .iter()
                    .any(|d| host_matches(&src, d))
                {
                    return false;
                }
            }
        }
        true
    }
}

/// Cap text to `max_chars` Unicode scalar values.
pub(crate) fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.len() <= max_chars {
        return s.to_string();
    }
    s.chars().take(max_chars).collect()
}

/// Network-layer adblock engine for oni v2.5.
pub struct AdblockEngine {
    rules: Vec<FilterRule>,
    /// Exact host literal -> rule indices (rules whose pattern is `||host^...`
    /// or `||host/...` etc., safe to find by host suffix).
    host_index: HashMap<String, Vec<usize>>,
    /// Rule indices not eligible for the host index, scanned in order.
    generic: Vec<usize>,
    /// Identities disabled by `$badfilter` rules seen so far.
    badfilters: HashSet<String>,
    allowlist: BTreeSet<String>,
    enabled: bool,
    seed_loaded: bool,
    stats: Stats,
}

impl Default for AdblockEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl AdblockEngine {
    /// Create an empty, enabled engine with no rules.
    pub fn new() -> Self {
        Self {
            rules: Vec::new(),
            host_index: HashMap::new(),
            generic: Vec::new(),
            badfilters: HashSet::new(),
            allowlist: BTreeSet::new(),
            enabled: true,
            seed_loaded: false,
            stats: Stats::default(),
        }
    }

    /// Load the embedded seed list. Idempotent: a second call is a no-op
    /// returning zeroed stats until [`AdblockEngine::clear_rules`] is called.
    pub fn seed_builtin(&mut self) -> ListStats {
        if self.seed_loaded {
            return ListStats::default();
        }
        let stats = self.add_list(SEED_NAME, SEED_LIST);
        self.seed_loaded = true;
        stats
    }

    /// Parse and add an ABP/EasyList/uBO-style list (mixed hosts lines are
    /// detected per line). Returns load stats for this list.
    pub fn add_list(&mut self, _name: &str, raw: &str) -> ListStats {
        self.add_list_mode(raw, ParseMode::Auto)
    }

    /// Add a list as hosts-file syntax only (`0.0.0.0 host`, `127.0.0.1 host`,
    /// bare hostnames). Non-comment malformed lines count as `invalid_skipped`.
    pub fn add_hosts_file(&mut self, _name: &str, raw: &str) -> ListStats {
        self.add_list_mode(raw, ParseMode::Hosts)
    }

    /// Convenience wrapper around [`AdblockEngine::add_list`].
    pub fn add_filter_list(&mut self, list: &FilterList) -> ListStats {
        self.add_list(&list.name, &list.raw)
    }

    fn add_list_mode(&mut self, raw: &str, mode: ParseMode) -> ListStats {
        let (parsed, mut stats) = parser::parse_rules(raw, mode);

        // Register new badfilter identities first, then drop existing rules
        // they disable and any incoming rules already disabled.
        let mut removed_any = false;
        let mut new_badfilters = Vec::new();
        for rule in &parsed {
            if rule.badfilter && !self.badfilters.contains(&rule.identity) {
                new_badfilters.push(rule.identity.clone());
            }
        }
        for bf in &new_badfilters {
            self.badfilters.insert(bf.clone());
        }
        if !new_badfilters.is_empty() {
            let before = self.rules.len();
            let badfilters = &self.badfilters;
            self.rules.retain(|r| !badfilters.contains(&r.identity));
            removed_any = self.rules.len() != before;
        }

        let mut loaded = 0usize;
        for rule in parsed {
            if rule.badfilter || self.badfilters.contains(&rule.identity) {
                continue;
            }
            let idx = self.rules.len();
            if let Some(key) = &rule.host_key {
                self.host_index.entry(key.clone()).or_default().push(idx);
            } else {
                self.generic.push(idx);
            }
            self.rules.push(rule);
            loaded += 1;
        }
        if removed_any {
            // Indices shifted after retain; rebuild both index structures.
            self.rebuild_indexes();
        }

        stats.rules_loaded = loaded;
        self.stats.cosmetic_skipped = self
            .stats
            .cosmetic_skipped
            .saturating_add(stats.cosmetic_skipped);
        self.stats.invalid_skipped = self.stats.invalid_skipped.saturating_add(stats.invalid_skipped);
        self.stats.rules_total = self.rules.len();
        stats
    }

    fn rebuild_indexes(&mut self) {
        self.host_index.clear();
        self.generic.clear();
        for (idx, rule) in self.rules.iter().enumerate() {
            match &rule.host_key {
                Some(key) => self.host_index.entry(key.clone()).or_default().push(idx),
                None => self.generic.push(idx),
            }
        }
    }

    /// Remove all rules and reset load counters. Allowlist, enabled flag and
    /// runtime counters (`blocked_total`, `by_host`, ...) are preserved.
    pub fn clear_rules(&mut self) {
        self.rules.clear();
        self.host_index.clear();
        self.generic.clear();
        self.badfilters.clear();
        self.seed_loaded = false;
        self.stats.rules_total = 0;
        self.stats.cosmetic_skipped = 0;
        self.stats.invalid_skipped = 0;
    }

    /// Disable or re-enable blocking. While disabled, every evaluation returns
    /// [`Decision::Disabled`] and no counters move.
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Allowlist a site (lowercase, trailing dot stripped). Subdomains of the
    /// entry are covered too. Empty input is ignored.
    pub fn allow_site(&mut self, host: &str) {
        let norm = normalize_source_host(host);
        if let Some(h) = norm {
            self.allowlist.insert(h);
        }
    }

    /// Remove a site from the allowlist. Returns whether it was present.
    pub fn remove_site(&mut self, host: &str) -> bool {
        let norm = normalize_host(host);
        if norm.is_empty() {
            return false;
        }
        self.allowlist.remove(&norm)
    }

    /// Whether `host` (or a parent domain of it) is on the allowlist.
    pub fn is_allowlisted(&self, host: &str) -> bool {
        self.host_allowlisted(host)
    }

    fn host_allowlisted(&self, host: &str) -> bool {
        if self.allowlist.is_empty() {
            return false;
        }
        let norm = normalize_host(host);
        if norm.is_empty() {
            return false;
        }
        let mut suffix = norm.as_str();
        loop {
            if self.allowlist.contains(suffix) {
                return true;
            }
            match suffix.find('.') {
                Some(pos) if pos + 1 < suffix.len() => suffix = &suffix[pos + 1..],
                _ => return false,
            }
        }
    }

    fn request_allowlisted(&self, req: &RequestInfo) -> bool {
        if self.allowlist.is_empty() {
            return false;
        }
        if self.host_allowlisted(&req.host) {
            return true;
        }
        req.source_host
            .as_deref()
            .is_some_and(|src| self.host_allowlisted(src))
    }

    /// Pure match: no counters or logs updated.
    pub fn matches(&self, req: &RequestInfo) -> Decision {
        if !self.enabled {
            return Decision::Disabled;
        }
        if self.request_allowlisted(req) {
            return Decision::Allowlisted;
        }
        let (block, important_block, exception) = self.first_matches(req);
        if let Some(rule) = important_block.and_then(|i| self.rules.get(i)) {
            return Decision::Blocked {
                rule: truncate_chars(&rule.raw, MAX_DECISION_RULE_CHARS),
            };
        }
        if let Some(rule) = exception.and_then(|i| self.rules.get(i)) {
            return Decision::Allowed {
                exception: Some(truncate_chars(&rule.raw, MAX_DECISION_RULE_CHARS)),
            };
        }
        if let Some(rule) = block.and_then(|i| self.rules.get(i)) {
            return Decision::Blocked {
                rule: truncate_chars(&rule.raw, MAX_DECISION_RULE_CHARS),
            };
        }
        Decision::Allowed { exception: None }
    }

    /// Find first matching block rule, first matching `important` block rule,
    /// and first matching exception rule (all as rule indices).
    fn first_matches(&self, req: &RequestInfo) -> (Option<usize>, Option<usize>, Option<usize>) {
        let mut candidates: Vec<usize> = Vec::new();

        let host = normalize_host(&req.host);
        let mut suffix = host.as_str();
        while !suffix.is_empty() {
            if let Some(bucket) = self.host_index.get(suffix) {
                candidates.extend_from_slice(bucket);
            }
            match suffix.find('.') {
                Some(pos) if pos + 1 < suffix.len() => suffix = &suffix[pos + 1..],
                _ => break,
            }
        }
        candidates.extend_from_slice(&self.generic);
        candidates.sort_unstable();
        candidates.dedup();

        let (mut block, mut important_block, mut exception) = (None, None, None);
        for idx in candidates {
            let Some(rule) = self.rules.get(idx) else {
                continue;
            };
            if !rule.options.eligible(req) {
                continue;
            }
            if !rule.regex.is_match(&req.url) {
                continue;
            }
            if rule.exception {
                if exception.is_none() {
                    exception = Some(idx);
                }
            } else if rule.options.important {
                // First important block in rule order overrides exceptions.
                important_block = Some(idx);
                break;
            } else if block.is_none() {
                block = Some(idx);
            }
        }
        (block, important_block, exception)
    }

    /// Evaluate a request and update counters/log on block or exception.
    /// `now_ms` is the caller's Unix-epoch millisecond clock.
    pub fn evaluate(&mut self, req: &RequestInfo, now_ms: u64) -> Decision {
        let decision = self.matches(req);
        match &decision {
            Decision::Blocked { rule } => {
                self.stats.blocked_total = self.stats.blocked_total.saturating_add(1);
                let host = normalize_host(&req.host);
                if let Some(count) = self.stats.by_host.get_mut(&host) {
                    *count = count.saturating_add(1);
                } else if self.stats.by_host.len() < MAX_BY_HOST {
                    self.stats.by_host.insert(host, 1);
                } else {
                    let entry = self
                        .stats
                        .by_host
                        .entry(OTHER_HOST_KEY.to_string())
                        .or_insert(0);
                    *entry = entry.saturating_add(1);
                }
                self.stats.last_blocked = Some(BlockedLog {
                    url: req.url.clone(),
                    rule: rule.clone(),
                    at_ms: now_ms,
                });
            }
            Decision::Allowed {
                exception: Some(_),
            } => {
                self.stats.allowed_exceptions = self.stats.allowed_exceptions.saturating_add(1);
            }
            _ => {}
        }
        decision
    }

    /// CONNECT-time check: for HTTPS the proxy only knows the target `host`
    /// (plus the page's `source_host` when known). Evaluates a synthetic
    /// `https://<host>/` document request, so only host-level rules and
    /// document-compatible options apply.
    pub fn evaluate_connect(
        &mut self,
        host: &str,
        source_host: Option<&str>,
        now_ms: u64,
    ) -> Decision {
        let host = normalize_host(host);
        if host.is_empty() {
            return if self.enabled {
                Decision::Allowed { exception: None }
            } else {
                Decision::Disabled
            };
        }
        let req = RequestInfo {
            url: format!("https://{host}/"),
            host,
            source_host: source_host.and_then(normalize_source_host),
            resource_type: RequestType::Document,
        };
        self.evaluate(&req, now_ms)
    }

    /// Snapshot of current stats.
    pub fn stats(&self) -> Stats {
        self.stats.clone()
    }

    /// Reset runtime counters (`blocked_total`, `allowed_exceptions`,
    /// `by_host`, `last_blocked`). Load counters (`rules_total`,
    /// `cosmetic_skipped`, `invalid_skipped`) are preserved.
    pub fn reset_stats(&mut self) {
        self.stats.blocked_total = 0;
        self.stats.allowed_exceptions = 0;
        self.stats.by_host.clear();
        self.stats.last_blocked = None;
    }
}
