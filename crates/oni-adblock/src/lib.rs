//! `oni-adblock` — network-layer adblock engine for oni v2.5.
//!
//! The crate is a pure-Rust filter engine meant to be driven by the local
//! proxy (`oni-netd`) and the browser app. It owns:
//!
//! - **Parsing** of Adblock Plus / uBlock Origin / EasyList syntax plus
//!   hosts-file lines (see below for the supported option set and skip
//!   policy).
//! - **Matching** by hostname (`||host^`, hosts entries) and by full URL
//!   patterns (`*`, `^`, `|` anchors, options) for plain-HTTP requests visible
//!   to the proxy.
//! - **Allowlist**, enable/disable switch, and counters (`Stats`).
//! - **List persistence** (`ListStore`): metadata and raw list files under
//!   `<data_dir>/adblock/`, atomic writes, 8 MiB per-list cap. There is no
//!   network code in this crate: the app fetches list URLs and calls
//!   [`ListStore::save_list`].
//! - **Builtin seed list** ([`SEED_LIST`], `assets/seed.txt`): conservative
//!   well-known ad/tracker/analytics hosts loaded by
//!   [`AdblockEngine::seed_builtin`].
//!
//! # HTTPS / CONNECT limitation (v2)
//!
//! For HTTPS the local proxy only learns the target hostname at SOCKS5
//! CONNECT time (TLS SNI is not inspected). [`AdblockEngine::evaluate_connect`]
//! therefore evaluates a synthetic `https://<host>/` document request: only
//! host-level rules and options that allow `Document` / first-or-any-party
//! can block there. Path rules and `$script`/`$image`/... rules apply only to
//! plain-HTTP URLs passed to [`AdblockEngine::evaluate`].
//!
//! Cosmetic rules (`##`, `#@#`, `#?#`, `#$#`, `#%#`) are counted in
//! `cosmetic_skipped` and skipped; cosmetic filtering and scriptlets are
//! Gecko-only work planned for v3.
//!
//! # Supported filter options
//!
//! `third-party`/`3p`, `~third-party`, `first-party`/`1p`, `~first-party`,
//! positive resource types (`script`, `image`, `stylesheet`/`css`,
//! `xmlhttprequest`/`xhr`, `document`/`doc`, `subdocument`/`frame`, `font`,
//! `media`, `websocket`, `ping`, `other`, `popup` ≡ `document`) and negated
//! types (`~script`, ...), `domain=a.com|~b.com` (`,` also accepted between
//! domains), `match-case`, `important`, `badfilter`.
//!
//! Any other option (`csp=`, `redirect=`, `rewrite=`, `removeparam=`,
//! `header=`, `method=`, `sitekey=`, `generichide`, ...) restricts or alters a
//! rule in a way this engine does not implement, so the entire rule is
//! skipped and counted in `invalid_skipped`. Malformed patterns, regex
//! compilation failures, contradictory party options, and magic-only patterns
//! (`*`, `^`, `|`, `||`) are skipped the same way.
//!
//! # Matching order
//!
//! 1. Engine disabled -> [`Decision::Disabled`].
//! 2. Request host or `source_host` allowlisted -> [`Decision::Allowlisted`].
//! 3. First matching `$important` block rule -> [`Decision::Blocked`].
//! 4. First matching exception rule (`@@`) -> [`Decision::Allowed`] with the
//!    exception text.
//! 5. First matching block rule -> [`Decision::Blocked`].
//! 6. Otherwise [`Decision::Allowed`] without exception.
//!
//! Rule text in decisions and logs is capped at 200 chars.
//!
//! # Quick start
//!
//! ```
//! use oni_adblock::{AdblockEngine, Decision, RequestInfo, RequestType};
//!
//! let mut engine = AdblockEngine::new();
//! engine.seed_builtin();
//! let req = RequestInfo::new(
//!     "https://ad.doubleclick.net/dda/ads.js",
//!     Some("news.example"),
//!     RequestType::Script,
//! )
//! .expect("valid url");
//! assert!(matches!(engine.evaluate(&req, 1_000), Decision::Blocked { .. }));
//! ```

#![forbid(unsafe_code)]

mod parser;

pub mod engine;
pub mod store;

pub use engine::{
    AdblockEngine, BlockedLog, Decision, FilterList, ListStats, RequestInfo, RequestType, Stats,
    MAX_BY_HOST, MAX_DECISION_RULE_CHARS, OTHER_HOST_KEY, SEED_LIST,
};
pub use store::{
    default_sources, ListSource, ListStore, LoadSummary, SourceKind, StoreError, MAX_LIST_BYTES,
};
