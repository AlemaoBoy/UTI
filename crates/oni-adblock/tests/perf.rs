//! Performance sanity: load 20k host rules, evaluate 5k requests, assert the
//! engine does not blow up (generous wall-clock ceiling only, no tight timing).

use std::time::Instant;

use oni_adblock::{AdblockEngine, Decision, RequestInfo, RequestType};

fn req(url: &str, src: Option<&str>, ty: RequestType) -> RequestInfo {
    RequestInfo::new(url, src, ty).expect("valid test url")
}

#[test]
fn twenty_thousand_rules_and_five_thousand_requests() {
    const RULES: usize = 20_000;
    const REQUESTS: usize = 5_000;

    let mut list = String::with_capacity(RULES * 32);
    for i in 0..RULES {
        // Mix plain host rules, third-party host rules and host+path rules;
        // all keep a fixed host literal so the host-suffix index applies.
        match i % 3 {
            0 => list.push_str(&format!("||ad{i}.perf.test^\n")),
            1 => list.push_str(&format!("||px{i}.perf.test/pixel.gif$third-party\n")),
            _ => list.push_str(&format!("||tr{i}.perf.test^$script,third-party\n")),
        }
    }

    let started = Instant::now();
    let mut engine = AdblockEngine::new();
    let stats = engine.add_list("perf", &list);
    assert_eq!(stats.rules_loaded, RULES);
    assert_eq!(stats.invalid_skipped, 0);
    assert_eq!(stats.cosmetic_skipped, 0);

    let mut blocked = 0usize;
    let mut allowed = 0usize;
    for i in 0..REQUESTS {
        let d = if i % 2 == 0 {
            // Hit a script rule (i%3==2 style) or a plain host rule.
            let hit = (i / 2) * 3; // multiples of 3 -> `||ad{hit}.perf.test^`
            let url = format!("https://ad{hit}.perf.test/app.js");
            let d = engine.evaluate(&req(&url, Some("site.test"), RequestType::Script), i as u64);
            assert!(matches!(d, Decision::Blocked { .. }), "expected block for {url}");
            blocked += 1;
            d
        } else {
            let url = format!("https://cdn{i}.perf.test/app.js");
            let d = engine.evaluate(&req(&url, Some("site.test"), RequestType::Script), i as u64);
            assert_eq!(d, Decision::Allowed { exception: None }, "expected allow for {url}");
            allowed += 1;
            d
        };
        let _ = d;
    }
    let elapsed = started.elapsed();

    let st = engine.stats();
    assert_eq!(st.blocked_total as usize, blocked);
    assert_eq!(blocked, REQUESTS / 2);
    assert_eq!(allowed, REQUESTS / 2);
    assert_eq!(st.rules_total, RULES);
    // blocked hosts = 2500 distinct -> capped at 500 + _other.
    assert_eq!(st.by_host.len(), 501, "by_host cap");
    assert_eq!(st.by_host.get("_other"), Some(&2000));
    // Generous ceiling: this normally finishes in well under a second in
    // release and a few seconds in debug even on slow CI.
    assert!(
        elapsed.as_secs() < 120,
        "perf sanity exceeded generous ceiling: {elapsed:?}"
    );
}

#[test]
fn host_index_hits_are_fast_and_accurate_with_many_rules() {
    let mut list = String::new();
    for i in 0..5_000 {
        list.push_str(&format!("||bulk{i}.index.test^\n"));
    }
    let mut engine = AdblockEngine::new();
    assert_eq!(engine.add_list("bulk", &list).rules_loaded, 5_000);

    assert!(matches!(
        engine.matches(&req("https://bulk4999.index.test/x", None, RequestType::Image)),
        Decision::Blocked { .. }
    ));
    assert!(matches!(
        engine.matches(&req("https://sub.bulk2500.index.test/x", Some("site.test"), RequestType::Script)),
        Decision::Blocked { .. }
    ));
    assert_eq!(
        engine.matches(&req("https://bulk5000.index.test/x", None, RequestType::Image)),
        Decision::Allowed { exception: None }
    );
    assert_eq!(
        engine.matches(&req("https://notbulk1.index.test/x", None, RequestType::Image)),
        Decision::Allowed { exception: None }
    );
}
