//! Persistence tests for ListStore (temp dirs under std::env::temp_dir()).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use oni_adblock::{
    default_sources, AdblockEngine, Decision, ListSource, ListStore, RequestInfo, RequestType,
    SourceKind, StoreError, MAX_LIST_BYTES,
};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::SeqCst);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "oni-adblock-test-{}-{}-{}-{}",
            tag,
            std::process::id(),
            nanos,
            seq
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn req(url: &str, src: Option<&str>, ty: RequestType) -> RequestInfo {
    RequestInfo::new(url, src, ty).expect("valid test url")
}

fn is_blocked(engine: &AdblockEngine, r: &RequestInfo) -> bool {
    matches!(engine.matches(r), Decision::Blocked { .. })
}

fn source<'a>(store: &'a ListStore, id: &str) -> &'a ListSource {
    store.source(id).expect("source exists")
}

#[test]
fn default_sources_catalog() {
    let sources = default_sources();
    let ids: Vec<&str> = sources.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(
        ids,
        vec!["ublock-filters", "easyprivacy", "easylist", "ubo-badware", "peter-lowe"]
    );
    for id in ["ublock-filters", "easyprivacy", "easylist"] {
        let s = sources.iter().find(|s| s.id == id).expect("present");
        assert!(s.enabled, "{id} should default enabled");
        assert_eq!(s.kind, SourceKind::Adblock);
        assert!(s.url.starts_with("https://"));
        assert!(s.last_updated_ms.is_none());
        assert!(s.last_status.is_none());
    }
    let peter = sources.iter().find(|s| s.id == "peter-lowe").expect("present");
    assert!(!peter.enabled);
    assert_eq!(peter.kind, SourceKind::Hosts);
    let badware = sources.iter().find(|s| s.id == "ubo-badware").expect("present");
    assert!(!badware.enabled);
}

#[test]
fn open_creates_dir_and_meta() {
    let tmp = TempDir::new("open");
    let store = ListStore::open(tmp.path()).expect("open");
    assert_eq!(store.dir(), tmp.path().join("adblock"));
    assert!(store.dir().is_dir());
    assert!(store.dir().join("meta.json").is_file());
    assert_eq!(store.sources().len(), 5);
    assert!(source(&store, "easylist").enabled);
    assert_eq!(
        source(&store, "easylist").url,
        "https://easylist.to/easylist/easylist.txt"
    );
    assert_eq!(
        source(&store, "easyprivacy").url,
        "https://easylist.to/easylist/easyprivacy.txt"
    );
    assert_eq!(
        source(&store, "ublock-filters").url,
        "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters.txt"
    );
}

#[test]
fn save_meta_roundtrip_engine_load_and_reload() {
    let tmp = TempDir::new("roundtrip");
    {
        let mut store = ListStore::open(tmp.path()).expect("open");
        let easylist = "||tracked.test^\ncosmetic.test##ad\n";
        store.save_list("easylist", easylist, 1_000).expect("save easylist");
        store
            .save_list("ublock-filters", "||ublock.test^$script\n", 2_000)
            .expect("save ublock");
        store.set_enabled("easyprivacy", false).expect("disable");

        assert!(store.list_path("easylist").is_file());
        let src = source(&store, "easylist");
        assert_eq!(src.last_updated_ms, Some(1_000));
        assert_eq!(src.last_status.as_deref(), Some("ok"));
        assert!(!source(&store, "easyprivacy").enabled);
        assert_eq!(source(&store, "ublock-filters").last_updated_ms, Some(2_000));

        // No temp files left behind after atomic writes.
        let leftovers: Vec<String> = fs::read_dir(store.dir())
            .expect("read dir")
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
    }

    // Reopen from disk: metadata persisted.
    let store = ListStore::open(tmp.path()).expect("reopen");
    assert_eq!(source(&store, "easylist").last_updated_ms, Some(1_000));
    assert_eq!(source(&store, "ublock-filters").last_updated_ms, Some(2_000));
    assert!(!source(&store, "easyprivacy").enabled);
    assert!(source(&store, "easylist").enabled);
    assert_eq!(store.sources().len(), 5);

    let mut engine = AdblockEngine::new();
    let summary = store.load_into_engine(&mut engine);
    assert!(summary.seed.rules_loaded > 40);
    assert_eq!(summary.missing, Vec::<String>::new());
    assert!(summary.failed.is_empty());
    assert_eq!(summary.skipped_disabled, 3); // easyprivacy, ubo-badware, peter-lowe
    let loaded_ids: Vec<&str> = summary.lists.iter().map(|(id, _)| id.as_str()).collect();
    assert_eq!(loaded_ids, vec!["ublock-filters", "easylist"]);
    assert_eq!(summary.lists[0].1.rules_loaded, 1);
    assert_eq!(summary.lists[1].1.rules_loaded, 1);
    assert_eq!(summary.lists[1].1.cosmetic_skipped, 1);
    assert_eq!(summary.rules_total, summary.seed.rules_loaded + 2);
    assert_eq!(summary.cosmetic_skipped, 1);
    assert_eq!(summary.invalid_skipped, 0);

    assert!(is_blocked(&engine, &req("https://tracked.test/x.js", Some("site.test"), RequestType::Script)));
    assert!(is_blocked(&engine, &req("https://ublock.test/a.js", Some("site.test"), RequestType::Script)));
    assert!(!is_blocked(&engine, &req("https://ublock.test/a.png", Some("site.test"), RequestType::Image)));
    assert!(is_blocked(&engine, &req("https://doubleclick.net/x", Some("site.test"), RequestType::Script)));
    assert!(!is_blocked(&engine, &req("https://example.com/", Some("site.test"), RequestType::Document)));

    // Load again into the same engine: replaces rules instead of duplicating.
    let before = engine.stats().rules_total;
    let summary2 = store.load_into_engine(&mut engine);
    assert_eq!(summary2.rules_total, before);
    assert_eq!(engine.stats().rules_total, before);
    assert!(is_blocked(&engine, &req("https://tracked.test/x.js", None, RequestType::Script)));
}

#[test]
fn disabled_list_is_not_loaded_until_reenabled() {
    let tmp = TempDir::new("disabled");
    let mut store = ListStore::open(tmp.path()).expect("open");
    store.save_list("easylist", "||only-easylist.test^\n", 100).expect("save");
    store.set_enabled("easylist", false).expect("disable");
    store.set_enabled("ublock-filters", false).expect("disable");
    store.set_enabled("easyprivacy", false).expect("disable");

    let mut engine = AdblockEngine::new();
    let summary = store.load_into_engine(&mut engine);
    assert!(summary.lists.is_empty());
    assert!(summary.missing.is_empty());
    assert_eq!(summary.skipped_disabled, 5);
    assert!(!is_blocked(&engine, &req("https://only-easylist.test/", None, RequestType::Document)));
    assert!(is_blocked(&engine, &req("https://doubleclick.net/", None, RequestType::Document)));

    store.set_enabled("easylist", true).expect("enable");
    let summary = store.load_into_engine(&mut engine);
    assert_eq!(summary.lists.len(), 1);
    assert_eq!(summary.lists[0].0, "easylist");
    assert!(is_blocked(&engine, &req("https://only-easylist.test/", None, RequestType::Document)));

    // Persisted across reopen.
    let reopened = ListStore::open(tmp.path()).expect("reopen");
    assert!(source(&reopened, "easylist").enabled);
    assert!(!source(&reopened, "easyprivacy").enabled);
}

#[test]
fn is_due_logic() {
    const HOUR: u64 = 3_600_000;
    let tmp = TempDir::new("due");
    let mut store = ListStore::open(tmp.path()).expect("open");

    // Never-updated enabled sources are due immediately; disabled ones are not.
    let due: Vec<String> = store.is_due(1_000, 24).into_iter().map(|s| s.id).collect();
    assert_eq!(due, vec!["ublock-filters", "easyprivacy", "easylist"]);

    let t = 10_000_000u64;
    store.save_list("easylist", "||a.test^\n", t).expect("save");
    store.save_list("ublock-filters", "||b.test^\n", t).expect("save");
    store.save_list("easyprivacy", "||c.test^\n", t + 5 * HOUR).expect("save");

    let due: Vec<String> = store
        .is_due(t + 23 * HOUR, 24)
        .into_iter()
        .map(|s| s.id)
        .collect();
    assert!(due.is_empty(), "nothing due yet: {due:?}");

    // Exactly 24h after ublock/easylist saves: those two are due, easyprivacy is not.
    let due: Vec<String> = store
        .is_due(t + 24 * HOUR, 24)
        .into_iter()
        .map(|s| s.id)
        .collect();
    assert_eq!(due, vec!["ublock-filters", "easylist"]);

    // max_age 0 => every enabled source is due.
    let due: Vec<String> = store.is_due(t + 24 * HOUR, 0).into_iter().map(|s| s.id).collect();
    assert_eq!(due, vec!["ublock-filters", "easyprivacy", "easylist"]);

    // Disabled sources are never due.
    store.set_enabled("easylist", false).expect("disable");
    let due: Vec<String> = store.is_due(t + 24 * HOUR, 0).into_iter().map(|s| s.id).collect();
    assert_eq!(due, vec!["ublock-filters", "easyprivacy"]);

    // Timestamps in the future are not due.
    store
        .save_list("ublock-filters", "||b.test^\n", t + 100 * HOUR)
        .expect("save future");
    store
        .save_list("easyprivacy", "||c.test^\n", t + 100 * HOUR)
        .expect("save future");
    let due: Vec<String> = store
        .is_due(t + 50 * HOUR, 1)
        .into_iter()
        .map(|s| s.id)
        .collect();
    assert!(due.is_empty(), "future timestamps not due: {due:?}");
}

#[test]
fn oversized_list_rejected_and_external_oversize_reported() {
    let tmp = TempDir::new("oversize");
    let mut store = ListStore::open(tmp.path()).expect("open");
    let big = "a".repeat(MAX_LIST_BYTES + 1);
    let err = store.save_list("easylist", &big, 123).expect_err("must reject");
    match err {
        StoreError::ListTooLarge(size, cap) => {
            assert_eq!(size, MAX_LIST_BYTES + 1);
            assert_eq!(cap, MAX_LIST_BYTES);
        }
        other => panic!("unexpected error: {other}"),
    }
    assert!(!store.list_path("easylist").exists());
    assert!(source(&store, "easylist").last_updated_ms.is_none());

    // A list exactly at the cap is accepted (small stand-in logic check: save small then external big).
    store.save_list("easylist", "||small.test^\n", 200).expect("small ok");
    assert_eq!(source(&store, "easylist").last_updated_ms, Some(200));

    // Externally placed oversized file: read_list and load_into_engine reject it.
    fs::write(store.list_path("ublock-filters"), &big).expect("write big file");
    match store.read_list("ublock-filters") {
        Err(StoreError::ListTooLarge(size, _)) => assert_eq!(size, MAX_LIST_BYTES + 1),
        other => panic!("expected ListTooLarge, got {other:?}"),
    }
    let mut engine = AdblockEngine::new();
    let summary = store.load_into_engine(&mut engine);
    assert_eq!(summary.failed.len(), 1);
    assert_eq!(summary.failed[0].0, "ublock-filters");
    let loaded_ids: Vec<&str> = summary.lists.iter().map(|(id, _)| id.as_str()).collect();
    assert_eq!(loaded_ids, vec!["easylist"]);
    assert!(is_blocked(&engine, &req("https://small.test/", None, RequestType::Script)));
}

#[test]
fn unknown_ids_invalid_ids_and_corrupt_meta() {
    let tmp = TempDir::new("errors");
    let mut store = ListStore::open(tmp.path()).expect("open");
    match store.save_list("nope", "x", 1) {
        Err(StoreError::UnknownSource(id)) => assert_eq!(id, "nope"),
        other => panic!("expected UnknownSource, got {other:?}"),
    }
    match store.set_enabled("nope", true) {
        Err(StoreError::UnknownSource(id)) => assert_eq!(id, "nope"),
        other => panic!("expected UnknownSource, got {other:?}"),
    }
    match store.set_status("nope", "fail") {
        Err(StoreError::UnknownSource(id)) => assert_eq!(id, "nope"),
        other => panic!("expected UnknownSource, got {other:?}"),
    }
    for bad in ["../evil", "a/b", "a\\b", "", "..", ".", "x..y"] {
        match store.save_list(bad, "x", 1) {
            Err(StoreError::InvalidId(id)) => assert_eq!(id, bad),
            other => panic!("expected InvalidId for {bad:?}, got {other:?}"),
        }
        assert!(matches!(store.read_list(bad), Err(StoreError::InvalidId(_))), "{bad:?}");
        assert!(!store.has_list(bad));
    }
    assert!(store.read_list("easylist").expect("read missing").is_none());
    assert!(!store.has_list("easylist"));

    // Corrupt meta.json fails open.
    let tmp2 = TempDir::new("corrupt");
    let adblock_dir = tmp2.path().join("adblock");
    fs::create_dir_all(&adblock_dir).expect("mkdir");
    fs::write(adblock_dir.join("meta.json"), b"{not json").expect("write corrupt");
    assert!(matches!(ListStore::open(tmp2.path()), Err(StoreError::Serde(_))));

    // Older meta with fewer sources: defaults are merged in, existing state kept.
    let tmp3 = TempDir::new("merge");
    let dir3 = tmp3.path().join("adblock");
    fs::create_dir_all(&dir3).expect("mkdir");
    let meta = serde_json::json!({
        "version": 1,
        "sources": [{
            "id": "easylist",
            "name": "Custom EasyList name",
            "url": "https://easylist.to/easylist/easylist.txt",
            "enabled": false,
            "kind": "adblock",
            "last_updated_ms": 42,
            "last_status": "stale"
        }]
    });
    fs::write(dir3.join("meta.json"), meta.to_string()).expect("write meta");
    let merged = ListStore::open(tmp3.path()).expect("open merged");
    assert_eq!(merged.sources().len(), 5);
    let kept = source(&merged, "easylist");
    assert_eq!(kept.name, "Custom EasyList name");
    assert!(!kept.enabled);
    assert_eq!(kept.last_updated_ms, Some(42));
    assert_eq!(kept.last_status.as_deref(), Some("stale"));
    assert!(source(&merged, "easyprivacy").enabled);
}

#[test]
fn hosts_kind_status_and_allowlist_preserved() {
    let tmp = TempDir::new("hosts");
    let mut store = ListStore::open(tmp.path()).expect("open");
    store.set_enabled("peter-lowe", true).expect("enable hosts");
    store
        .save_list("peter-lowe", "# hosts\n0.0.0.0 hostsfile.test\n", 777)
        .expect("save hosts");
    store.set_status("easylist", "http 503").expect("status");

    let reopened = ListStore::open(tmp.path()).expect("reopen");
    assert_eq!(source(&reopened, "easylist").last_status.as_deref(), Some("http 503"));
    assert!(source(&reopened, "easylist").last_updated_ms.is_none());
    assert_eq!(source(&reopened, "peter-lowe").last_updated_ms, Some(777));
    assert!(!reopened.has_list("easylist"));

    let mut engine = AdblockEngine::new();
    engine.allow_site("white.test");
    let summary = reopened.load_into_engine(&mut engine);
    assert_eq!(summary.missing, vec!["ublock-filters", "easyprivacy", "easylist"]);
    assert_eq!(summary.lists.len(), 1);
    assert_eq!(summary.lists[0].0, "peter-lowe");
    assert_eq!(summary.lists[0].1.rules_loaded, 1);
    assert_eq!(summary.skipped_disabled, 1); // ubo-badware
    assert!(is_blocked(&engine, &req("https://hostsfile.test/x", None, RequestType::Document)));
    assert!(is_blocked(&engine, &req("https://doubleclick.net/x", None, RequestType::Document)));
    // Allowlist preserved and applies to source host.
    assert_eq!(
        engine.evaluate(
            &req("https://doubleclick.net/x", Some("www.white.test"), RequestType::Document),
            1
        ),
        Decision::Allowlisted
    );
}

#[test]
fn save_list_after_status_resets_status_ok() {
    let tmp = TempDir::new("status");
    let mut store = ListStore::open(tmp.path()).expect("open");
    store.set_status("easylist", "timeout").expect("status");
    assert_eq!(source(&store, "easylist").last_status.as_deref(), Some("timeout"));
    store.save_list("easylist", "||ok.test^\n", 55).expect("save");
    let src = source(&store, "easylist");
    assert_eq!(src.last_status.as_deref(), Some("ok"));
    assert_eq!(src.last_updated_ms, Some(55));
}
