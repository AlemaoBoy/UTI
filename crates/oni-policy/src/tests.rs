use super::*;

/// A valid 56-char Tor v3 base32 address (26 letters + "234567" + 24 letters).
fn v3() -> String {
    "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx".to_string()
}

fn nav(url: &str) -> NavDecision {
    NavDecision::Navigate(url.to_string())
}

fn blocked(input: &str) -> String {
    match normalize_input(input) {
        NavDecision::Blocked(reason) => reason,
        other => panic!("expected Blocked for {input:?}, got {other:?}"),
    }
}

fn assert_blocked(input: &str) {
    match normalize_input(input) {
        NavDecision::Blocked(reason) => assert!(!reason.is_empty(), "empty reason for {input:?}"),
        other => panic!("expected Blocked for {input:?}, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Constants and search_url
// ---------------------------------------------------------------------------

#[test]
fn search_prefix_is_exact() {
    assert_eq!(
        SEARCH_URL_PREFIX,
        "https://html.duckduckgo.com/html/?q="
    );
}

#[test]
fn search_url_encodes_queries() {
    assert_eq!(search_url("rust"), format!("{SEARCH_URL_PREFIX}rust"));
    assert_eq!(
        search_url("rust lang"),
        format!("{SEARCH_URL_PREFIX}rust+lang")
    );
    assert_eq!(
        search_url("a&b=c?d#e"),
        format!("{SEARCH_URL_PREFIX}a%26b%3Dc%3Fd%23e")
    );
    assert_eq!(
        search_url("café"),
        format!("{SEARCH_URL_PREFIX}caf%C3%A9")
    );
    assert_eq!(
        search_url("日本語"),
        format!("{SEARCH_URL_PREFIX}%E6%97%A5%E6%9C%AC%E8%AA%9E")
    );
    assert_eq!(search_url(""), SEARCH_URL_PREFIX);
}

// ---------------------------------------------------------------------------
// normalize_input — hosts and explicit http(s)
// ---------------------------------------------------------------------------

#[test]
fn plain_domains_get_https() {
    assert_eq!(normalize_input("example.com"), nav("https://example.com/"));
    assert_eq!(
        normalize_input("sub.example.com"),
        nav("https://sub.example.com/")
    );
    assert_eq!(
        normalize_input("  sub.example.com/path?a=1#frag  "),
        nav("https://sub.example.com/path?a=1#frag")
    );
    assert_eq!(
        normalize_input("EXAMPLE.COM/Path"),
        nav("https://example.com/Path")
    );
    assert_eq!(
        normalize_input("example.com?x=1"),
        nav("https://example.com/?x=1")
    );
    assert_eq!(
        normalize_input("example.com#frag"),
        nav("https://example.com/#frag")
    );
}

#[test]
fn explicit_http_and_https_are_preserved() {
    assert_eq!(
        normalize_input("http://example.com"),
        nav("http://example.com/")
    );
    assert_eq!(
        normalize_input("http://example.com/a/b?c=d&e=f#g"),
        nav("http://example.com/a/b?c=d&e=f#g")
    );
    assert_eq!(
        normalize_input("HTTP://EXAMPLE.COM/Path"),
        nav("http://example.com/Path")
    );
    assert_eq!(
        normalize_input("https://example.com/x?y=1#z"),
        nav("https://example.com/x?y=1#z")
    );
    assert_eq!(
        normalize_input("https://example.com/a b"),
        nav("https://example.com/a%20b")
    );
    assert_eq!(
        normalize_input("http://localhost:8080/x"),
        nav("http://localhost:8080/x")
    );
    assert_eq!(
        normalize_input("http://[::1]:8080/"),
        nav("http://[::1]:8080/")
    );
}

#[test]
fn host_with_port_is_not_treated_as_scheme() {
    assert_eq!(
        normalize_input("example.com:8080"),
        nav("https://example.com:8080/")
    );
    assert_eq!(
        normalize_input("example.com:8080/path?x=1"),
        nav("https://example.com:8080/path?x=1")
    );
    assert_eq!(
        normalize_input("localhost:3000"),
        nav("https://localhost:3000/")
    );
}

#[test]
fn localhost_variants() {
    assert_eq!(normalize_input("localhost"), nav("https://localhost/"));
    assert_eq!(
        normalize_input("localhost:3000"),
        nav("https://localhost:3000/")
    );
    assert_eq!(
        normalize_input("localhost/path"),
        nav("https://localhost/path")
    );
    assert_eq!(
        normalize_input("LOCALHOST:8000"),
        nav("https://localhost:8000/")
    );
}

#[test]
fn ipv4_literals() {
    assert_eq!(
        normalize_input("127.0.0.1"),
        nav("https://127.0.0.1/")
    );
    assert_eq!(
        normalize_input("127.0.0.1:8080/x"),
        nav("https://127.0.0.1:8080/x")
    );
    assert_eq!(
        normalize_input("192.168.1.10"),
        nav("https://192.168.1.10/")
    );
}

#[test]
fn ipv6_literals() {
    assert_eq!(normalize_input("[::1]"), nav("https://[::1]/"));
    assert_eq!(
        normalize_input("[::1]:8080"),
        nav("https://[::1]:8080/")
    );
    assert_eq!(
        normalize_input("[2001:db8::1]/p?q=1"),
        nav("https://[2001:db8::1]/p?q=1")
    );
}

#[test]
fn onion_hosts_through_normalize() {
    let a = v3();
    assert_eq!(
        normalize_input(&format!("{a}.onion")),
        nav(&format!("https://{a}.onion/"))
    );
    assert_eq!(
        normalize_input(&format!("sub.{a}.onion:8080/x")),
        nav(&format!("https://sub.{a}.onion:8080/x"))
    );
    // normalize_input itself does not validate the onion label; that is
    // is_onion_v3_host's job.
    assert_eq!(
        normalize_input("abc.onion"),
        nav("https://abc.onion/")
    );
}

#[test]
fn host_parse_failure_falls_back_to_search() {
    for input in [
        "example.com:notaport",
        "example.com:99999999999",
        "[::1",
    ] {
        assert_eq!(
            normalize_input(input),
            NavDecision::Navigate(search_url(input)),
            "input {input:?}"
        );
    }
}

#[test]
fn malformed_explicit_http_is_blocked() {
    for input in [
        "http://",
        "https://",
        "http://exa mple.com",
        "https://:80",
        "http://[::1",
    ] {
        assert_blocked(input);
    }
}

// ---------------------------------------------------------------------------
// normalize_input — searches
// ---------------------------------------------------------------------------

#[test]
fn multi_word_input_becomes_search() {
    assert_eq!(
        normalize_input("rust programming language"),
        nav(&format!(
            "{SEARCH_URL_PREFIX}rust+programming+language"
        ))
    );
    // Internal runs of spaces collapse to single spaces before encoding.
    assert_eq!(
        normalize_input("  rust    programming   language  "),
        nav(&format!(
            "{SEARCH_URL_PREFIX}rust+programming+language"
        ))
    );
    // A dot does not turn a multi-word phrase into a host.
    assert_eq!(
        normalize_input("hello example.com"),
        nav(&format!("{SEARCH_URL_PREFIX}hello+example.com"))
    );
    // Non-ASCII whitespace (NBSP) also splits words.
    assert_eq!(
        normalize_input("rust\u{00A0}lang"),
        nav(&format!("{SEARCH_URL_PREFIX}rust+lang"))
    );
}

#[test]
fn single_word_becomes_search() {
    assert_eq!(
        normalize_input("rust"),
        nav(&format!("{SEARCH_URL_PREFIX}rust"))
    );
    assert_eq!(
        normalize_input("noticias"),
        nav(&format!("{SEARCH_URL_PREFIX}noticias"))
    );
    assert_eq!(
        normalize_input("rust-lang"),
        nav(&format!("{SEARCH_URL_PREFIX}rust-lang"))
    );
}

#[test]
fn unicode_search_queries_are_percent_encoded() {
    assert_eq!(
        normalize_input("café crème"),
        nav(&format!("{SEARCH_URL_PREFIX}caf%C3%A9+cr%C3%A8me"))
    );
    assert_eq!(
        normalize_input("日本語"),
        nav(&format!("{SEARCH_URL_PREFIX}%E6%97%A5%E6%9C%AC%E8%AA%9E"))
    );
}

// ---------------------------------------------------------------------------
// normalize_input — blocked schemes, empty input, control chars
// ---------------------------------------------------------------------------

#[test]
fn blocked_schemes_are_rejected() {
    for input in [
        "javascript:alert(1)",
        "JavaScript:alert(1)",
        "JaVaScRiPt:alert(1)",
        "javascript: alert(1)",
        "data:text/html,<h1>hi</h1>",
        "DATA:text/plain,hello",
        "file:///C:/Windows/win.ini",
        "file:relative/path.txt",
        "vbscript:msgbox(1)",
        "VBScript:msgbox(1)",
        "about:blank",
        "about:config",
        "ABOUT:BLANK",
        "mailto:someone@example.com",
        "blob:https://example.com/1234",
        "view-source:https://example.com",
        "chrome://settings",
        "chrome-extension://abcdef/popup.html",
        "ftp://example.com/file.zip",
        "ftp:example.com",
        "ws://example.com/socket",
        "wss://example.com/socket",
        "custom://foo/bar",
    ] {
        assert_blocked(input);
    }
}

#[test]
fn blocked_scheme_reason_names_the_scheme() {
    assert_eq!(
        normalize_input("JavaScript:alert(1)"),
        NavDecision::Blocked("scheme not allowed: javascript".to_string())
    );
    assert_eq!(
        normalize_input("about:blank"),
        NavDecision::Blocked("scheme not allowed: about".to_string())
    );
    assert_eq!(
        normalize_input("ftp://example.com/"),
        NavDecision::Blocked("scheme not allowed: ftp".to_string())
    );
}

#[test]
fn empty_and_whitespace_only_are_blocked() {
    assert_eq!(blocked(""), "empty address");
    assert_eq!(blocked("   \t\n  "), "empty address");
    assert_eq!(blocked(" \u{00A0} "), "empty address");
}

#[test]
fn leading_and_trailing_whitespace_is_trimmed_before_control_check() {
    assert_eq!(
        normalize_input("\n\texample.com\n"),
        nav("https://example.com/")
    );
    assert_eq!(
        normalize_input("  https://example.com/  "),
        nav("https://example.com/")
    );
}

#[test]
fn raw_ascii_control_characters_are_blocked() {
    for input in [
        "exa\u{0000}mple.com",
        "https://example.com/\u{001b}",
        "foo\u{007f}bar",
        "example.com\nfoo",
        "http://example.com/a\tb",
        "rust\u{000b}lang",
        "javascript:alert(\u{0007}1)",
    ] {
        assert_blocked(input);
    }
}

// ---------------------------------------------------------------------------
// is_onion_v3_host
// ---------------------------------------------------------------------------

#[test]
fn onion_v3_accepts_valid_hosts() {
    let a = v3();
    assert_eq!(a.len(), 56);
    assert!(is_onion_v3_host(&format!("{a}.onion")));
    assert!(is_onion_v3_host(&format!("{a}.ONION")));
    assert!(is_onion_v3_host(&format!("{}.onion", a.to_ascii_uppercase())));
    assert!(is_onion_v3_host(&format!("SUB.{}.ONION", a.to_ascii_uppercase())));
    assert!(is_onion_v3_host(&format!("sub.{a}.onion")));
    assert!(is_onion_v3_host(&format!("a-b.c-d.{a}.onion")));
    assert!(is_onion_v3_host(&format!("a1.b2.{a}.onion")));
    assert!(is_onion_v3_host(&format!("{a}.onion.")));
    assert!(is_onion_v3_host(&format!("{a}.onion:8080")));
    assert!(is_onion_v3_host(&format!("sub.{a}.onion.:80")));
    assert!(is_onion_v3_host(&format!("sub.{a}.onion:0")));
}

#[test]
fn onion_v3_rejects_invalid_hosts() {
    let a = v3();
    let cases = [
        String::new(),
        "onion".to_string(),
        ".onion".to_string(),
        "example.com".to_string(),
        "localhost".to_string(),
        format!("{a}.com"),
        format!("{a}.onion.evil"),
        format!("{a}.onion "),
        format!(" {a}.onion"),
        format!("{a}..onion"),
        format!(".{a}.onion"),
        // v2 (16 chars) and wrong lengths.
        "abcdefghijklmnop.onion".to_string(),
        format!("{}.onion", &a[..55]),
        format!("{a}a.onion"),
        format!("{}.onion", "abcdefghijklmnop.onion"),
        // Rightmost label is not the address.
        format!("{a}.sub.onion"),
        "onion.onion".to_string(),
        // Invalid base32 characters ('0', '1', '8', '9', padding, symbols).
        format!("0{}.onion", &a[1..]),
        format!("1{}.onion", &a[1..]),
        format!("8{}.onion", &a[1..]),
        format!("9{}.onion", &a[1..]),
        format!("{}=onion", &a[..55]),
        format!("{}-onion", &a[..55]),
        format!("{}_.onion", &a[..55]),
        format!("{}é.onion", &a[..55]),
        // Subdomain label rules.
        format!("sub..{a}.onion"),
        format!("-sub.{a}.onion"),
        format!("sub-.{a}.onion"),
        format!("sub_{a}.onion"),
        format!("süb.{a}.onion"),
        // Port handling.
        format!("{a}.onion:abc"),
        format!("{a}.onion:"),
        format!("{a}.onion:80:90"),
        format!("{a}.onion.-80"),
    ];
    for host in &cases {
        assert!(!is_onion_v3_host(host), "expected invalid onion host: {host:?}");
    }
}

// ---------------------------------------------------------------------------
// is_navigation_allowed
// ---------------------------------------------------------------------------

#[test]
fn navigation_allows_http_https_and_about_blank() {
    for url in [
        "http://example.com",
        "https://example.com/",
        "HTTPS://EXAMPLE.COM/path?q=1#f",
        "http://localhost:3000",
        "http://127.0.0.1:8080/",
        "http://[::1]:8080/",
        "about:blank",
        " about:blank ",
        "ABOUT:BLANK",
        "about:BlAnK",
    ] {
        assert!(is_navigation_allowed(url), "expected allowed: {url:?}");
    }
}

#[test]
fn navigation_blocks_everything_else() {
    for url in [
        "",
        "   ",
        "about:blank#x",
        "about:blank?x=1",
        "about:blank/",
        "about:blankx",
        "about:srcdoc",
        "about:config",
        "javascript:alert(1)",
        "JavaScript:void(0)",
        "data:text/html,hi",
        "file:///C:/Windows/win.ini",
        "vbscript:msgbox(1)",
        "chrome://settings",
        "mailto:a@b.com",
        "blob:https://example.com/uuid",
        "ftp://example.com/",
        "view-source:https://example.com",
        "ws://example.com/socket",
        "http://",
        "https://",
        "//example.com",
        "example.com",
        "http://exa mple.com",
    ] {
        assert!(!is_navigation_allowed(url), "expected blocked: {url:?}");
    }
}
