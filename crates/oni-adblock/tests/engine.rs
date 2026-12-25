//! Engine + parser behavior tests for oni-adblock.

use oni_adblock::{
    AdblockEngine, Decision, FilterList, RequestInfo, RequestType, SEED_LIST,
};

fn req(url: &str, src: Option<&str>, ty: RequestType) -> RequestInfo {
    RequestInfo::new(url, src, ty).expect("valid test url")
}

fn engine_with(rules: &str) -> AdblockEngine {
    let mut engine = AdblockEngine::new();
    engine.add_list("test", rules);
    engine
}

fn is_blocked(engine: &AdblockEngine, r: &RequestInfo) -> bool {
    matches!(engine.matches(r), Decision::Blocked { .. })
}

#[test]
fn host_anchor_matches_host_and_subdomains_only() {
    let engine = engine_with("||ads.example.com^\n");
    for url in [
        "https://ads.example.com/a.js",
        "http://ads.example.com/",
        "https://sub.ads.example.com/a.js",
        "https://a.b.ads.example.com:8443/x",
    ] {
        assert!(is_blocked(&engine, &req(url, Some("site.test"), RequestType::Script)), "{url}");
    }
    for url in [
        "https://notads.example.com/a.js",
        "https://ads.example.com.evil.org/a.js",
        "https://example.com/?q=ads.example.com",
        "https://example.com/ads.example.com/x",
        "https://myads.example.com/",
    ] {
        assert!(!is_blocked(&engine, &req(url, Some("site.test"), RequestType::Script)), "{url}");
    }
}

#[test]
fn plain_host_anchor_without_separator_is_not_indexed_but_works() {
    // `||example.com` has no terminating separator; must still match the host.
    let mut engine = AdblockEngine::new();
    let stats = engine.add_list("t", "||example.com\n");
    assert_eq!(stats.rules_loaded, 1);
    assert!(is_blocked(&engine, &req("https://example.com/", None, RequestType::Other)));
    assert!(is_blocked(&engine, &req("https://sub.example.com/x", None, RequestType::Other)));
}

#[test]
fn wildcard_path_and_separators() {
    let engine = engine_with("||wild.test/a*b.js|\n||sep.test^ads^\n");
    assert!(is_blocked(&engine, &req("https://wild.test/a/mid/b.js", None, RequestType::Script)));
    assert!(is_blocked(&engine, &req("https://sub.wild.test/ab.js", None, RequestType::Script)));
    assert!(!is_blocked(&engine, &req("https://wild.test/a/mid/b.jsx", None, RequestType::Script)));
    assert!(!is_blocked(&engine, &req("https://wild.test/a/mid/b.js?x=1", None, RequestType::Script)));

    assert!(is_blocked(&engine, &req("https://sep.test/ads/1", None, RequestType::Other)));
    assert!(is_blocked(&engine, &req("https://sep.test/ads?x", None, RequestType::Other)));
    assert!(is_blocked(&engine, &req("https://sep.test/ads", None, RequestType::Other)));
    assert!(!is_blocked(&engine, &req("https://sep.test/adsx/1", None, RequestType::Other)));
    assert!(!is_blocked(&engine, &req("https://sep.test/xads/1", None, RequestType::Other)));
}

#[test]
fn start_and_end_anchors() {
    let engine = engine_with(
        "|https://exact.test/start\n|https://exact2.test/only|\n/pixel.gif|\n|http://plain.test\n",
    );
    assert!(is_blocked(&engine, &req("https://exact.test/start/here", None, RequestType::Other)));
    assert!(!is_blocked(&engine, &req("https://other.test/https://exact.test/start", None, RequestType::Other)));
    assert!(!is_blocked(&engine, &req("http://exact.test/start", None, RequestType::Other)));

    assert!(is_blocked(&engine, &req("https://exact2.test/only", None, RequestType::Other)));
    assert!(!is_blocked(&engine, &req("https://exact2.test/only?x=1", None, RequestType::Other)));

    assert!(is_blocked(&engine, &req("https://cdn.test/pixel.gif", None, RequestType::Image)));
    assert!(!is_blocked(&engine, &req("https://cdn.test/pixel.gif?x=1", None, RequestType::Image)));

    assert!(is_blocked(&engine, &req("http://plain.test/x", None, RequestType::Other)));
    assert!(!is_blocked(&engine, &req("https://plain.test/x", None, RequestType::Other)));
    assert!(!is_blocked(&engine, &req("http://other.test/http://plain.test", None, RequestType::Other)));
}

#[test]
fn third_party_and_first_party_options() {
    let engine = engine_with(
        "||party.test/t.js$third-party\n||first.test/f.js$first-party\n||tilde.test/t.js$~third-party\n||alias.test/a.js$3p\n",
    );
    let blocked = |url: &str, src: Option<&str>| {
        is_blocked(&engine, &req(url, src, RequestType::Script))
    };

    assert!(blocked("https://party.test/t.js", Some("site.test")));
    assert!(!blocked("https://party.test/t.js", Some("party.test")));
    assert!(!blocked("https://party.test/t.js", Some("sub.party.test"))); // same-site
    assert!(!blocked("https://party.test/t.js", None));

    assert!(blocked("https://first.test/f.js", Some("first.test")));
    assert!(blocked("https://first.test/f.js", Some("www.first.test")));
    assert!(blocked("https://first.test/f.js", None));
    assert!(!blocked("https://first.test/f.js", Some("other.test")));

    assert!(blocked("https://tilde.test/t.js", Some("tilde.test")));
    assert!(!blocked("https://tilde.test/t.js", Some("other.test")));

    assert!(blocked("https://alias.test/a.js", Some("site.test")));
    assert!(!blocked("https://alias.test/a.js", Some("alias.test")));

    // Consistent dual spellings are accepted; contradictory ones are skipped.
    let mut e = AdblockEngine::new();
    let stats = e.add_list(
        "t",
        "||a.test^$third-party,~first-party\n||b.test^$third-party,first-party\n",
    );
    assert_eq!(stats.rules_loaded, 1);
    assert_eq!(stats.invalid_skipped, 1);
    assert!(is_blocked(&e, &req("https://a.test/", Some("site.test"), RequestType::Other)));
}

#[test]
fn resource_type_positive_and_negated() {
    let engine = engine_with(
        "||types.test^$script,image\n||neg.test^$~script\n||xhr.test^$xmlhttprequest\n||sub.test^$subdocument\n||doc.test^$document\n",
    );
    let check = |url: &str, ty: RequestType| is_blocked(&engine, &req(url, None, ty));

    assert!(check("https://types.test/x", RequestType::Script));
    assert!(check("https://types.test/x", RequestType::Image));
    assert!(!check("https://types.test/x", RequestType::Stylesheet));
    assert!(!check("https://types.test/x", RequestType::XmlHttpRequest));
    assert!(!check("https://types.test/x", RequestType::Document));
    assert!(!check("https://types.test/x", RequestType::Other));

    assert!(!check("https://neg.test/x", RequestType::Script));
    assert!(check("https://neg.test/x", RequestType::Image));
    assert!(check("https://neg.test/x", RequestType::Document));
    assert!(check("https://neg.test/x", RequestType::Other));

    assert!(check("https://xhr.test/x", RequestType::XmlHttpRequest));
    assert!(!check("https://xhr.test/x", RequestType::Script));

    assert!(check("https://sub.test/x", RequestType::Subdocument));
    assert!(!check("https://sub.test/x", RequestType::Document));

    assert!(check("https://doc.test/x", RequestType::Document));
    assert!(!check("https://doc.test/x", RequestType::Script));
}

#[test]
fn popup_alias_document_and_css_xhr_aliases() {
    let engine = engine_with("||p.test^$popup\n||c.test^$css\n||x.test^$xhr\n||img.test^$img\n");
    assert!(is_blocked(&engine, &req("https://p.test/", None, RequestType::Document)));
    assert!(!is_blocked(&engine, &req("https://p.test/", None, RequestType::Script)));
    assert!(is_blocked(&engine, &req("https://c.test/", None, RequestType::Stylesheet)));
    assert!(is_blocked(&engine, &req("https://x.test/", None, RequestType::XmlHttpRequest)));
    assert!(is_blocked(&engine, &req("https://img.test/", None, RequestType::Image)));
}

#[test]
fn domain_option_include_exclude_and_commas() {
    let engine = engine_with(
        "||dom.test^$domain=news.test|~sports.news.test\n||multi.test^$domain=a.test,b.test,script\n||negs.test^$domain=~quiet.test\n",
    );
    let blocked = |url: &str, src: Option<&str>| is_blocked(&engine, &req(url, src, RequestType::Script));

    assert!(blocked("https://dom.test/x", Some("news.test")));
    assert!(blocked("https://dom.test/x", Some("www.news.test")));
    assert!(!blocked("https://dom.test/x", Some("sports.news.test")));
    assert!(!blocked("https://dom.test/x", Some("other.test")));
    assert!(!blocked("https://dom.test/x", None));

    assert!(blocked("https://multi.test/x", Some("a.test")));
    assert!(blocked("https://multi.test/x", Some("b.test")));
    assert!(!blocked("https://multi.test/x", Some("c.test")));
    assert!(!blocked("https://multi.test/x", None));
    // Comma-separated domain list followed by a real option.
    assert!(!is_blocked(&engine, &req("https://multi.test/x", Some("a.test"), RequestType::Image)));

    assert!(blocked("https://negs.test/x", Some("other.test")));
    assert!(blocked("https://negs.test/x", None));
    assert!(!blocked("https://negs.test/x", Some("quiet.test")));
    assert!(!blocked("https://negs.test/x", Some("sub.quiet.test")));
}

#[test]
fn exceptions_win_and_are_counted() {
    let mut engine = engine_with("||ex.test^\n||other.test^\n@@||ex.test/ok.js\n");
    let ok = req("https://ex.test/ok.js", Some("site.test"), RequestType::Script);
    assert_eq!(
        engine.evaluate(&ok, 1_000),
        Decision::Allowed {
            exception: Some("@@||ex.test/ok.js".to_string())
        }
    );
    let mut stats = engine.stats();
    assert_eq!(stats.blocked_total, 0);
    assert_eq!(stats.allowed_exceptions, 1);
    assert!(stats.last_blocked.is_none());

    let bad = req("https://ex.test/bad.js", Some("site.test"), RequestType::Script);
    assert_eq!(
        engine.evaluate(&bad, 2_000),
        Decision::Blocked {
            rule: "||ex.test^".to_string()
        }
    );
    stats = engine.stats();
    assert_eq!(stats.blocked_total, 1);
    assert_eq!(stats.allowed_exceptions, 1);
    let log = stats.last_blocked.expect("logged");
    assert_eq!(log.url, "https://ex.test/bad.js");
    assert_eq!(log.rule, "||ex.test^");
    assert_eq!(log.at_ms, 2_000);

    let other = req("https://other.test/x", None, RequestType::Image);
    assert!(matches!(engine.matches(&other), Decision::Blocked { .. }));
    let plain = req("https://unlisted.test/x", None, RequestType::Image);
    assert_eq!(
        engine.matches(&plain),
        Decision::Allowed { exception: None }
    );
}

#[test]
fn important_block_overrides_exception_in_either_order() {
    for rules in [
        "||imp.test^$important\n@@||imp.test^\n",
        "@@||imp.test^\n||imp.test^$important\n",
    ] {
        let engine = engine_with(rules);
        let d = engine.matches(&req("https://imp.test/ad.js", Some("site.test"), RequestType::Script));
        let rule = match d {
            Decision::Blocked { rule } => rule,
            other => panic!("expected blocked, got {other:?}"),
        };
        assert!(rule.contains("$important"), "rule: {rule}");
    }

    // Non-important block still loses to exception.
    let engine = engine_with("||imp2.test^\n@@||imp2.test^\n");
    assert_eq!(
        engine.matches(&req("https://imp2.test/ad.js", None, RequestType::Script)),
        Decision::Allowed {
            exception: Some("@@||imp2.test^".to_string())
        }
    );
}

#[test]
fn match_case_option() {
    let engine = engine_with("||case.test/AdBanner.js$match-case\n||nocase.test/AdBanner.js\n");
    assert!(is_blocked(&engine, &req("https://case.test/AdBanner.js", None, RequestType::Script)));
    assert!(!is_blocked(&engine, &req("https://case.test/adbanner.js", None, RequestType::Script)));
    assert!(is_blocked(&engine, &req("https://nocase.test/adbanner.js", None, RequestType::Script)));
    assert!(is_blocked(&engine, &req("https://NOCASE.test/ADBANNER.js", None, RequestType::Script)));
}

#[test]
fn badfilter_same_list_and_later_list() {
    let mut engine = AdblockEngine::new();
    let stats = engine.add_list("a", "||bf.test^\n||bf.test^$badfilter\n||keep.test^\n");
    assert_eq!(stats.rules_loaded, 1);
    assert!(!is_blocked(&engine, &req("https://bf.test/x", None, RequestType::Script)));
    assert!(is_blocked(&engine, &req("https://keep.test/x", None, RequestType::Script)));
    assert_eq!(engine.stats().rules_total, 1);

    // Badfilter arriving later disables an already-loaded rule.
    let stats = engine.add_list("b", "||keep.test^$badfilter\n");
    assert_eq!(stats.rules_loaded, 0);
    assert!(!is_blocked(&engine, &req("https://keep.test/x", None, RequestType::Script)));
    assert_eq!(engine.stats().rules_total, 0);

    // A rule added after its badfilter stays disabled (the badfilter from list
    // "a" is remembered across lists); a standing badfilter line is not a rule.
    let stats = engine.add_list("c", "||keep.test^\n||bf.test^$badfilter\n");
    assert_eq!(stats.rules_loaded, 0);
    assert!(!is_blocked(&engine, &req("https://bf.test/x", None, RequestType::Script)));
    assert!(!is_blocked(&engine, &req("https://keep.test/x", None, RequestType::Script)));
}

#[test]
fn badfilter_with_options_and_non_matching_text() {
    let mut engine = AdblockEngine::new();
    engine.add_list("a", "||opt.test^$script\n||other.test^\n");
    engine.add_list("b", "||opt.test^$script,badfilter\n||other.test^$badfilter,script\n");
    assert!(!is_blocked(&engine, &req("https://opt.test/x", None, RequestType::Script)));
    assert!(!is_blocked(&engine, &req("https://opt.test/x", None, RequestType::Image)));
    // `||other.test^` has different text than `||other.test^$script`, stays.
    assert!(is_blocked(&engine, &req("https://other.test/x", None, RequestType::Script)));
}

#[test]
fn unknown_restrictive_options_skip_whole_rule() {
    let list = "\
||u1.test^$redirect=noopjs
||u2.test^$csp=script-src
||u3.test^$removeparam=utm_source
||u4.test^$method=post
||u5.test^$header=x
||u6.test^$rewrite=abp-resource:blank-js
||u7.test^$sitekey=abc
||u8.test^$badunknown
||u9.test^$script,,image
||u10.test^$domain=
||u11.test^$third-party,first-party
||ok.test^$script
";
    let mut engine = AdblockEngine::new();
    let stats = engine.add_list("t", list);
    assert_eq!(stats.rules_loaded, 1);
    assert_eq!(stats.invalid_skipped, 11);
    assert_eq!(stats.cosmetic_skipped, 0);
    for i in 1..=11 {
        let url = format!("https://u{i}.test/x");
        assert!(!is_blocked(&engine, &req(&url, Some("site.test"), RequestType::Script)), "{url}");
        assert!(!is_blocked(&engine, &req(&url, Some("site.test"), RequestType::Image)), "{url}");
    }
    assert!(is_blocked(&engine, &req("https://ok.test/x", Some("site.test"), RequestType::Script)));
    assert_eq!(engine.stats().invalid_skipped, 11);
}

#[test]
fn cosmetic_rules_are_counted_and_skipped() {
    let list = "\
example.com##.ad-banner
example.com#@#.ad-banner
example.com#?#.ad:has(.x)
example.com#$#.ad { display: none; }
example.com#%#//scriptlet('abort')
##.generic-ad
||real.test^
";
    let mut engine = AdblockEngine::new();
    let stats = engine.add_list("cosmetic", list);
    assert_eq!(stats.cosmetic_skipped, 6);
    assert_eq!(stats.rules_loaded, 1);
    assert_eq!(stats.invalid_skipped, 0);
    assert_eq!(stats.total_lines, 7);
    assert!(is_blocked(&engine, &req("https://real.test/x", None, RequestType::Script)));
    assert_eq!(engine.stats().cosmetic_skipped, 6);
}

#[test]
fn comments_headers_blanks_and_malformed_lines() {
    let list = "\
! comment
[Adblock Plus 2.0]
   
@@
||
*
|http://|
||badregex.test/[
||ok.test^
";
    let mut engine = AdblockEngine::new();
    let stats = engine.add_list("mixed", list);
    // `@@`, `||`, `*` are rejected (empty or magic-only); `|http://|`,
    // `||badregex.test/[` (literal `[` escaped by regex::escape) and
    // `||ok.test^` compile and load.
    assert_eq!(stats.rules_loaded, 3, "stats: {stats:?}");
    assert_eq!(stats.invalid_skipped, 3, "stats: {stats:?}");
    assert_eq!(stats.total_lines, 9);
    assert!(is_blocked(&engine, &req("https://ok.test/x", None, RequestType::Script)));

    // Literal `[` is escaped by regex::escape, so it is a valid literal pattern.
    let mut e2 = AdblockEngine::new();
    let s2 = e2.add_list("t", "||badregex.test/[\n");
    assert_eq!(s2.rules_loaded, 1);
    assert_eq!(s2.invalid_skipped, 0);
}

#[test]
fn hosts_lines_parsed_in_mixed_list() {
    let list = "\
# hosts comment
0.0.0.0 ads.hosts.test
127.0.0.1 tracker.hosts.test extra.hosts.test
0.0.0.0 localhost
127.0.0.1 localhost.localdomain
0.0.0.0 broadcast
255.255.255.255 broadcasthost
0.0.0.0 255.255.255.255
bare.hosts.test
0.0.0.0 invalid!.hosts.test
||abp.hosts.test^
";
    let mut engine = AdblockEngine::new();
    let stats = engine.add_list("hosts-mixed", list);
    assert_eq!(stats.rules_loaded, 5, "stats: {stats:?}");
    assert_eq!(stats.invalid_skipped, 0);
    for host in ["ads.hosts.test", "tracker.hosts.test", "extra.hosts.test", "bare.hosts.test", "abp.hosts.test"] {
        let url = format!("https://{host}/x.js");
        assert!(is_blocked(&engine, &req(&url, None, RequestType::Script)), "{host}");
        let sub = format!("https://sub.{host}/x");
        assert!(is_blocked(&engine, &req(&sub, None, RequestType::Document)), "{sub}");
    }
    for host in ["localhost", "localhost.localdomain", "broadcast", "255.255.255.255"] {
        let url = format!("https://{host}/x");
        assert!(!is_blocked(&engine, &req(&url, None, RequestType::Script)), "{host}");
    }
}

#[test]
fn add_hosts_file_strict_mode() {
    let list = "\
# comment
0.0.0.0 h1.test
127.0.0.1 h2.test
bare.hosts
localhost
0.0.0.0 localhost
not a valid hosts line
example.com##ad
";
    let mut engine = AdblockEngine::new();
    let stats = engine.add_hosts_file("hosts", list);
    // `example.com##ad` is host `example.com` plus an inline `#` comment.
    assert_eq!(stats.rules_loaded, 4, "stats: {stats:?}");
    assert_eq!(stats.invalid_skipped, 1, "stats: {stats:?}");
    assert_eq!(stats.cosmetic_skipped, 0);
    assert_eq!(stats.total_lines, 8);
    for host in ["h1.test", "h2.test", "bare.hosts", "example.com"] {
        let url = format!("https://{host}/");
        assert!(is_blocked(&engine, &req(&url, None, RequestType::Document)));
    }
    // Synthesized raw text is the ABP host rule.
    let d = engine.matches(&req("https://h1.test/", None, RequestType::Document));
    assert_eq!(d, Decision::Blocked { rule: "||h1.test^".to_string() });
}

#[test]
fn same_site_third_party_logic() {
    let third = |url: &str, src: Option<&str>| req(url, src, RequestType::Script).third_party();

    assert!(!third("https://sub.example.com/", Some("example.com")));
    assert!(!third("https://example.com/", Some("sub.example.com")));
    assert!(!third("https://example.com/", Some("example.com")));
    assert!(third("https://example.com/", Some("example.org")));
    assert!(third("https://a.co.uk/", Some("b.co.uk")));
    assert!(third("https://notexample.com/", Some("example.com")));
    assert!(third("https://tracker.example.com/", Some("news.example.org")));
    assert!(!third("https://anything.example/", None));
}

#[test]
fn request_info_normalization_and_hints() {
    let r = req("HTTPS://Example.COM:443/Path/File.JS?q=1#frag", Some("WWW.Site.Test."), RequestType::Script);
    assert_eq!(r.url, "https://example.com/Path/File.JS?q=1");
    assert_eq!(r.host, "example.com");
    assert_eq!(r.source_host.as_deref(), Some("www.site.test"));
    assert!(r.third_party());
    assert!(RequestInfo::new("not a url", None, RequestType::Other).is_none());
    assert!(RequestInfo::new("mailto:a@b.test", None, RequestType::Other).is_none());

    // Trailing-dot host is normalized in both host field and URL text.
    let dotted = req("https://Trailing.Test./a?b=1#f", None, RequestType::Image);
    assert_eq!(dotted.host, "trailing.test");
    assert_eq!(dotted.url, "https://trailing.test/a?b=1");
    let engine = engine_with("||trailing.test^\n");
    assert!(is_blocked(&engine, &dotted));

    assert_eq!(RequestType::from_hint("script"), RequestType::Script);
    assert_eq!(RequestType::from_hint("IMAGE"), RequestType::Image);
    assert_eq!(RequestType::from_hint("css"), RequestType::Stylesheet);
    assert_eq!(RequestType::from_hint("xhr"), RequestType::XmlHttpRequest);
    assert_eq!(RequestType::from_hint("xmlhttprequest"), RequestType::XmlHttpRequest);
    assert_eq!(RequestType::from_hint("main_frame"), RequestType::Document);
    assert_eq!(RequestType::from_hint("sub_frame"), RequestType::Subdocument);
    assert_eq!(RequestType::from_hint("font"), RequestType::Font);
    assert_eq!(RequestType::from_hint("media"), RequestType::Media);
    assert_eq!(RequestType::from_hint("websocket"), RequestType::Websocket);
    assert_eq!(RequestType::from_hint("ping"), RequestType::Ping);
    assert_eq!(RequestType::from_hint("wat"), RequestType::Other);
    assert_eq!(RequestType::from_hint(""), RequestType::Other);
}

#[test]
fn allowlist_matching_removal_and_precedence() {
    let mut engine = engine_with("||ads.test^\n||example.com^\n@@||ads.test/ok\n");
    engine.allow_site("Example.COM.");
    assert!(engine.is_allowlisted("example.com"));
    assert!(engine.is_allowlisted("www.example.com"));
    assert!(engine.is_allowlisted("a.b.example.com"));
    assert!(!engine.is_allowlisted("notexample.com"));
    assert!(!engine.is_allowlisted("com"));
    assert!(!engine.is_allowlisted(""));

    // Allowlisted request host.
    let direct = req("https://example.com/x", Some("other.test"), RequestType::Script);
    assert_eq!(engine.matches(&direct), Decision::Allowlisted);
    // Allowlisted source site.
    let via_src = req("https://ads.test/x", Some("www.example.com"), RequestType::Script);
    assert_eq!(engine.matches(&via_src), Decision::Allowlisted);
    assert_eq!(engine.evaluate(&via_src, 5), Decision::Allowlisted);
    assert_eq!(engine.stats().blocked_total, 0);
    assert_eq!(engine.stats().allowed_exceptions, 0);

    assert!(engine.remove_site("EXAMPLE.com."));
    assert!(!engine.remove_site("example.com"));
    assert!(!engine.is_allowlisted("example.com"));
    assert!(matches!(engine.evaluate(&direct, 6), Decision::Blocked { .. }));
    assert!(matches!(engine.evaluate(&via_src, 6), Decision::Blocked { .. }));

    // Allowlist entry for a subdomain does not cover its parent.
    engine.allow_site("sub.only.test");
    assert!(engine.is_allowlisted("sub.only.test"));
    assert!(engine.is_allowlisted("deep.sub.only.test"));
    assert!(!engine.is_allowlisted("only.test"));
}

#[test]
fn disable_switch() {
    let mut engine = engine_with("||ads.test^\n@@||ads.test/ok\n");
    assert!(engine.enabled());
    engine.allow_site("allow.test");
    engine.set_enabled(false);
    assert!(!engine.enabled());
    let blocked_req = req("https://ads.test/x", Some("site.test"), RequestType::Script);
    assert_eq!(engine.matches(&blocked_req), Decision::Disabled);
    assert_eq!(engine.evaluate(&blocked_req, 10), Decision::Disabled);
    assert_eq!(
        engine.evaluate(&req("https://allow.test/", None, RequestType::Document), 11),
        Decision::Disabled
    );
    assert_eq!(engine.stats().blocked_total, 0);
    engine.set_enabled(true);
    assert!(matches!(engine.matches(&blocked_req), Decision::Blocked { .. }));
}

#[test]
fn stats_counters_reset_and_rule_truncation() {
    let long_rule = format!("||trunc.test/{}", "a".repeat(400));
    let mut engine = AdblockEngine::new();
    engine.add_list(
        "t",
        &format!("{long_rule}\n||ok.test^\n@@||ok.test/ok.js\ncosmetic.test##ad\n||bad.test^$redirect=noop\n"),
    );

    let url = format!("https://trunc.test/{}", "a".repeat(400));
    let r = req(&url, Some("site.test"), RequestType::Script);
    assert_eq!(engine.evaluate(&r, 1234), engine.matches(&r));
    let Decision::Blocked { rule } = engine.matches(&r) else {
        panic!("expected blocked");
    };
    assert_eq!(rule.chars().count(), 200);
    assert!(rule.starts_with("||trunc.test/"));

    let st = engine.stats();
    assert_eq!(st.blocked_total, 1);
    assert_eq!(st.by_host.get("trunc.test"), Some(&1));
    assert_eq!(st.rules_total, 3);
    assert_eq!(st.cosmetic_skipped, 1);
    assert_eq!(st.invalid_skipped, 1, "stats: {st:?}");
    assert_eq!(st.last_blocked.as_ref().map(|l| l.at_ms), Some(1234));
    assert_eq!(st.last_blocked.as_ref().map(|l| l.rule.chars().count()), Some(200));

    // Exception counter.
    let ok = req("https://ok.test/ok.js", None, RequestType::Script);
    assert!(matches!(engine.evaluate(&ok, 2), Decision::Allowed { exception: Some(_) }));
    assert_eq!(engine.stats().allowed_exceptions, 1);

    // Pure matches does not touch counters.
    let before = engine.stats();
    let _ = engine.matches(&r);
    assert_eq!(engine.stats(), before);

    engine.reset_stats();
    let st = engine.stats();
    assert_eq!(st.blocked_total, 0);
    assert_eq!(st.allowed_exceptions, 0);
    assert!(st.by_host.is_empty());
    assert!(st.last_blocked.is_none());
    assert_eq!(st.rules_total, 3);
    assert_eq!(st.cosmetic_skipped, 1);
    assert_eq!(st.invalid_skipped, 1);
}

#[test]
fn by_host_is_capped_with_other_bucket() {
    let mut engine = engine_with("|http$script\n");
    for i in 0..520 {
        let url = format!("http://h{i}.cap.test/x.js");
        let r = req(&url, None, RequestType::Script);
        assert!(matches!(engine.evaluate(&r, i as u64), Decision::Blocked { .. }), "{url}");
    }
    let st = engine.stats();
    assert_eq!(st.blocked_total, 520);
    assert_eq!(st.by_host.get("_other"), Some(&20));
    assert_eq!(st.by_host.get("h0.cap.test"), Some(&1));
    assert_eq!(st.by_host.get("h499.cap.test"), Some(&1));
    assert!(!st.by_host.contains_key("h500.cap.test"));
    assert_eq!(st.by_host.len(), 501);
}

#[test]
fn connect_time_evaluation() {
    let mut engine = AdblockEngine::new();
    engine.seed_builtin();
    assert!(matches!(engine.evaluate_connect("doubleclick.net", None, 1), Decision::Blocked { .. }));
    assert!(matches!(
        engine.evaluate_connect("stats.g.doubleclick.net", Some("news.test"), 2),
        Decision::Blocked { .. }
    ));
    assert_eq!(
        engine.evaluate_connect("example.com", Some("news.test"), 3),
        Decision::Allowed { exception: None }
    );
    let st = engine.stats();
    assert_eq!(st.blocked_total, 2);
    assert_eq!(st.by_host.get("doubleclick.net"), Some(&1));
    assert_eq!(st.by_host.get("stats.g.doubleclick.net"), Some(&1));

    // Resource-type restrictions: script rules do not fire at CONNECT; document rules do.
    let mut typed = engine_with("||conn.test^$script\n||doc.test^$document\n");
    assert_eq!(
        typed.evaluate_connect("conn.test", Some("site.test"), 1),
        Decision::Allowed { exception: None }
    );
    assert!(matches!(
        typed.evaluate_connect("doc.test", Some("site.test"), 2),
        Decision::Blocked { .. }
    ));

    // Third-party option works when source_host is known.
    let mut party = engine_with("||tp.test^$third-party\n");
    assert!(matches!(
        party.evaluate_connect("tp.test", Some("site.test"), 1),
        Decision::Blocked { .. }
    ));
    assert_eq!(
        party.evaluate_connect("tp.test", Some("tp.test"), 2),
        Decision::Allowed { exception: None }
    );
    assert_eq!(
        party.evaluate_connect("tp.test", None, 3),
        Decision::Allowed { exception: None }
    );

    // Allowlist on source host applies to CONNECT.
    party.allow_site("site.test");
    assert_eq!(
        party.evaluate_connect("tp.test", Some("www.site.test"), 4),
        Decision::Allowlisted
    );
    assert!(matches!(
        party.evaluate_connect("tp.test", Some("other.test"), 5),
        Decision::Blocked { .. }
    ));

    // Disabled engine and empty host.
    party.set_enabled(false);
    assert_eq!(party.evaluate_connect("tp.test", Some("other.test"), 6), Decision::Disabled);
    assert_eq!(party.evaluate_connect("", None, 7), Decision::Disabled);
    party.set_enabled(true);
    assert_eq!(party.evaluate_connect("", None, 8), Decision::Allowed { exception: None });
}

#[test]
fn seed_builtin_loads_and_blocks_known_trackers() {
    let mut engine = AdblockEngine::new();
    let stats = engine.seed_builtin();
    assert!((50..=100).contains(&stats.rules_loaded), "seed stats: {stats:?}");
    assert_eq!(stats.invalid_skipped, 0, "seed stats: {stats:?}");
    assert_eq!(stats.cosmetic_skipped, 0);
    assert!(!SEED_LIST.is_empty());

    for url in [
        "https://doubleclick.net/pagead/id",
        "https://ad.doubleclick.net/dda/ads.js",
        "https://google-analytics.com/analytics.js",
        "https://www.google-analytics.com/g/collect?v=1",
        "https://www.googletagmanager.com/gtm.js",
        "https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js",
        "https://static.criteo.net/js/ld/ld.js",
        "https://cdn.taboola.com/libtrc/x.js",
    ] {
        let r = req(url, Some("news.test"), RequestType::Script);
        assert!(is_blocked(&engine, &r), "{url}");
    }
    for url in [
        "https://example.com/",
        "https://news.example.com/article",
        "https://doubleclick.net.evil.org/x",
        "https://notdoubleclick.net/x",
        "https://cdn.example.com/app.js",
    ] {
        let r = req(url, Some("news.test"), RequestType::Script);
        assert!(!is_blocked(&engine, &r), "{url}");
    }

    // Idempotent seed.
    let before = engine.stats().rules_total;
    let second = engine.seed_builtin();
    assert_eq!(second.rules_loaded, 0);
    assert_eq!(second.total_lines, 0);
    assert_eq!(engine.stats().rules_total, before);

    // Seed's important rule beats an added exception; other hosts obey it.
    engine.add_list("exc", "@@||doubleclick.net^\n");
    let important = req(
        "https://doubleclick.net/instream/ad_status.js",
        Some("news.test"),
        RequestType::Script,
    );
    let d = engine.matches(&important);
    match d {
        Decision::Blocked { rule } => assert!(rule.contains("$important"), "rule: {rule}"),
        other => panic!("expected important block, got {other:?}"),
    }
    let normal = req("https://doubleclick.net/other.js", Some("news.test"), RequestType::Script);
    assert_eq!(
        engine.matches(&normal),
        Decision::Allowed { exception: Some("@@||doubleclick.net^".to_string()) }
    );
}

#[test]
fn filter_list_wrapper_and_clear_rules() {
    let mut engine = AdblockEngine::new();
    engine.allow_site("keep.test");
    engine.set_enabled(true);
    let list = FilterList::new("inline", "||fl.test^\ncosmetic.test##ad\n");
    let stats = engine.add_filter_list(&list);
    assert_eq!(stats.rules_loaded, 1);
    assert_eq!(stats.cosmetic_skipped, 1);
    assert!(is_blocked(&engine, &req("https://fl.test/", None, RequestType::Script)));
    engine.evaluate(&req("https://fl.test/", None, RequestType::Script), 1);
    assert_eq!(engine.stats().blocked_total, 1);

    engine.clear_rules();
    let st = engine.stats();
    assert_eq!(st.rules_total, 0);
    assert_eq!(st.cosmetic_skipped, 0);
    assert_eq!(st.invalid_skipped, 0);
    assert_eq!(st.blocked_total, 1); // runtime counters preserved
    assert!(!is_blocked(&engine, &req("https://fl.test/", None, RequestType::Script)));
    assert!(engine.is_allowlisted("keep.test"));
    assert!(engine.enabled());

    // Seed can be loaded again after clear_rules.
    assert!(engine.seed_builtin().rules_loaded > 0);
}

#[test]
fn generic_rules_and_query_patterns() {
    let engine = engine_with(
        "?ad_slot=*&utm_medium\n&utm_medium=cpc|\n/adserver/*\n||mixed.test^$script,third-party,domain=site.test\n",
    );
    assert!(is_blocked(&engine, &req("https://cdn.test/x?ad_slot=top&utm_medium=cpc", None, RequestType::XmlHttpRequest)));
    assert!(is_blocked(&engine, &req("https://cdn.test/x?ad_slot=top&utm_medium=cpc&more=1", None, RequestType::XmlHttpRequest)));
    assert!(!is_blocked(&engine, &req("https://cdn.test/x?ad_slot=top&x=1", None, RequestType::XmlHttpRequest)));
    assert!(is_blocked(&engine, &req("https://cdn.test/x?foo=1&utm_medium=cpc", None, RequestType::Other)));
    assert!(!is_blocked(&engine, &req("https://cdn.test/x?foo=1&utm_medium=cpc&more=1", None, RequestType::Other)));

    assert!(is_blocked(&engine, &req("https://cdn.test/adserver/banner.png", None, RequestType::Image)));
    assert!(!is_blocked(&engine, &req("https://cdn.test/other/banner.png", None, RequestType::Image)));

    assert!(is_blocked(&engine, &req("https://mixed.test/a.js", Some("site.test"), RequestType::Script)));
    assert!(!is_blocked(&engine, &req("https://mixed.test/a.js", Some("site.test"), RequestType::Image)));
    assert!(!is_blocked(&engine, &req("https://mixed.test/a.js", Some("mixed.test"), RequestType::Script)));
    assert!(!is_blocked(&engine, &req("https://mixed.test/a.js", Some("other.test"), RequestType::Script)));
}
