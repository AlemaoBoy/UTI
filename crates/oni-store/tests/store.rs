use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use oni_store::{HistoryEntry, HistoryStore, StoreError};
use serde_json::json;

/// Unique scratch directory per test; removed on drop (including during unwinding).
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::SeqCst);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "oni-store-test-{}-{}-{}-{}",
            tag,
            std::process::id(),
            nanos,
            seq
        ));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn file(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn entry(url: &str, title: &str, visited_at_ms: u64) -> HistoryEntry {
    HistoryEntry {
        url: url.to_owned(),
        title: title.to_owned(),
        visited_at_ms,
    }
}

fn obj(url: &str, title: &str, ts: u64) -> String {
    json!({ "url": url, "title": title, "visited_at_ms": ts }).to_string()
}

fn line(url: &str, title: &str, ts: u64) -> String {
    format!("{}\n", obj(url, title, ts))
}

#[test]
fn open_creates_parent_directories_and_file() {
    let tmp = TempDir::new("open");
    let path = tmp.path().join("nested").join("deeper").join("history.jsonl");

    let store = HistoryStore::open(&path).unwrap();

    assert_eq!(store.path(), path.as_path());
    assert!(path.is_file());
    assert_eq!(fs::metadata(&path).unwrap().len(), 0);
    assert!(store.entries().unwrap().is_empty());
}

#[test]
fn open_accepts_bare_file_name_without_parent_creation() {
    let tmp = TempDir::new("bare");
    let path = tmp.file("history.jsonl");

    let store = HistoryStore::open(&path).unwrap();

    assert_eq!(store.path(), path.as_path());
    assert!(path.is_file());
}

#[test]
fn open_does_not_truncate_existing_history() {
    let tmp = TempDir::new("existing");
    let path = tmp.file("history.jsonl");
    fs::write(&path, line("https://kept.example/", "Kept", 77)).unwrap();

    let store = HistoryStore::open(&path).unwrap();

    assert_eq!(store.entries().unwrap(), vec![entry("https://kept.example/", "Kept", 77)]);
    assert_eq!(fs::read_to_string(&path).unwrap(), line("https://kept.example/", "Kept", 77));
}

#[test]
fn append_and_entries_round_trip_with_unicode() {
    let tmp = TempDir::new("unicode");
    let path = tmp.file("history.jsonl");
    let mut store = HistoryStore::open(&path).unwrap();

    assert!(store
        .append("https://example.com/olá", "Olá — 世界 🚀", 1_700_000_000_000)
        .unwrap());
    assert!(store
        .append("https://example.org/путь", "Заголовок страницы", 1_700_000_001_000)
        .unwrap());
    assert!(store
        .append("https://例え.jp/", "日本語のタイトル", 1_700_000_002_000)
        .unwrap());

    let expected = vec![
        entry("https://example.com/olá", "Olá — 世界 🚀", 1_700_000_000_000),
        entry("https://example.org/путь", "Заголовок страницы", 1_700_000_001_000),
        entry("https://例え.jp/", "日本語のタイトル", 1_700_000_002_000),
    ];
    assert_eq!(store.entries().unwrap(), expected);

    // Raw file is UTF-8 JSONL: three lines, each a parseable JSON object.
    let raw = fs::read_to_string(&path).unwrap();
    let raw_lines: Vec<&str> = raw.lines().collect();
    assert_eq!(raw_lines.len(), 3);
    for raw_line in raw_lines {
        let parsed: HistoryEntry = serde_json::from_str(raw_line).unwrap();
        assert!(expected.contains(&parsed));
    }
}

#[test]
fn non_http_urls_are_skipped_without_writing() {
    let tmp = TempDir::new("schemes");
    let path = tmp.file("history.jsonl");
    let mut store = HistoryStore::open(&path).unwrap();

    let rejected = [
        "",
        "   ",
        "javascript:alert(1)",
        "JavaScript:void(0)",
        "file:///C:/Windows/win.ini",
        "about:blank",
        "about:srcdoc",
        "ftp://example.com/file",
        "mailto:user@example.com",
        "data:text/html,<h1>hi</h1>",
        "tel:+123456",
        "blob:https://example.com/uuid",
        "http:/example.com",
        "https//example.com",
        "httpx://example.com",
        "https:example.com",
        "view-source:https://example.com",
        "http",
        "https",
        "éhttps://example.com",
        "httpé://example.com",
        "httpsé://example.com",
        "日本語",
    ];

    for url in rejected {
        let written = store.append(url, "Title", 1_000).unwrap();
        assert!(!written, "url should be rejected: {url:?}");
    }

    assert!(store.entries().unwrap().is_empty());
    assert_eq!(fs::metadata(&path).unwrap().len(), 0);
    assert!(store.search("", 10).unwrap().is_empty());
}

#[test]
fn http_scheme_is_accepted_case_insensitively() {
    let tmp = TempDir::new("scheme-case");
    let mut store = HistoryStore::open(tmp.file("history.jsonl")).unwrap();

    let accepted = [
        ("http://", "empty host ok"),
        ("https://", "empty host ok"),
        ("http://a", "short"),
        ("HTTP://EXAMPLE.COM/A", "upper"),
        ("HtTpS://Example.com/B", "mixed"),
        ("hTtP://example.com/C", "lower/mixed"),
        ("HTTPS://example.com/D", "upper https"),
    ];
    for (index, (url, title)) in accepted.iter().enumerate() {
        let written = store.append(url, title, 1_000 + index as u64 * 10_000).unwrap();
        assert!(written, "url should be accepted: {url:?}");
    }

    let entries = store.entries().unwrap();
    assert_eq!(entries.len(), accepted.len());
    for (index, (url, _)) in accepted.iter().enumerate() {
        assert_eq!(entries[index].url, *url, "stored URL must be preserved verbatim");
    }
}

#[test]
fn duplicate_within_5s_is_skipped() {
    let tmp = TempDir::new("dedup");
    let path = tmp.file("history.jsonl");
    let mut store = HistoryStore::open(&path).unwrap();

    assert!(store.append("https://dup.example/", "Dup", 10_000).unwrap());
    assert!(!store.append("https://dup.example/", "Dup", 10_001).unwrap());
    assert!(!store.append("https://dup.example/", "Dup", 14_999).unwrap());
    assert!(!store.append("https://dup.example/", "Dup", 10_000).unwrap());

    let entries = store.entries().unwrap();
    assert_eq!(entries, vec![entry("https://dup.example/", "Dup", 10_000)]);
    let expected_raw = format!("{}\n", serde_json::to_string(&entry("https://dup.example/", "Dup", 10_000)).unwrap());
    assert_eq!(fs::read_to_string(&path).unwrap(), expected_raw);
}

#[test]
fn duplicate_at_exactly_5s_is_written() {
    let tmp = TempDir::new("dedup-edge");
    let mut store = HistoryStore::open(tmp.file("history.jsonl")).unwrap();

    assert!(store.append("https://edge.example/", "Edge", 10_000).unwrap());
    assert!(!store.append("https://edge.example/", "Edge", 14_999).unwrap());
    assert!(store.append("https://edge.example/", "Edge", 15_000).unwrap());
    assert!(!store.append("https://edge.example/", "Edge", 19_999).unwrap());
    assert!(store.append("https://edge.example/", "Edge", 20_000).unwrap());

    let stamps: Vec<u64> = store.entries().unwrap().iter().map(|e| e.visited_at_ms).collect();
    assert_eq!(stamps, vec![10_000, 15_000, 20_000]);
}

#[test]
fn different_url_within_5s_is_written() {
    let tmp = TempDir::new("dedup-different");
    let mut store = HistoryStore::open(tmp.file("history.jsonl")).unwrap();

    assert!(store.append("https://one.example/", "One", 1_000).unwrap());
    assert!(store.append("https://two.example/", "Two", 1_001).unwrap());
    assert!(store.append("https://three.example/", "Three", 1_002).unwrap());

    assert_eq!(store.entries().unwrap().len(), 3);
}

#[test]
fn duplicate_detection_uses_immediately_preceding_entry() {
    let tmp = TempDir::new("dedup-adjacent");
    let mut store = HistoryStore::open(tmp.file("history.jsonl")).unwrap();

    assert!(store.append("https://a.example/", "A", 1_000).unwrap());
    assert!(store.append("https://b.example/", "B", 1_001).unwrap());
    // Previous valid entry is b, so the quick return to a is a real navigation.
    assert!(store.append("https://a.example/", "A", 1_002).unwrap());
    // Now the previous entry is a, so a quick repeat collapses.
    assert!(!store.append("https://a.example/", "A", 1_003).unwrap());

    let urls: Vec<String> = store.entries().unwrap().into_iter().map(|e| e.url).collect();
    assert_eq!(
        urls,
        vec!["https://a.example/", "https://b.example/", "https://a.example/"]
    );
}

#[test]
fn duplicate_with_backwards_timestamp_is_skipped_by_saturating_sub() {
    let tmp = TempDir::new("dedup-backwards");
    let mut store = HistoryStore::open(tmp.file("history.jsonl")).unwrap();

    assert!(store.append("https://clock.example/", "Clock", 10_000).unwrap());
    assert!(!store.append("https://clock.example/", "Clock", 9_000).unwrap());
    assert!(!store.append("https://clock.example/", "Clock", 5_000).unwrap());
    assert!(store.append("https://clock.example/", "Clock", 20_000).unwrap());

    let stamps: Vec<u64> = store.entries().unwrap().iter().map(|e| e.visited_at_ms).collect();
    assert_eq!(stamps, vec![10_000, 20_000]);
}

#[test]
fn non_http_attempt_does_not_disturb_dedup_state() {
    let tmp = TempDir::new("dedup-skip-state");
    let mut store = HistoryStore::open(tmp.file("history.jsonl")).unwrap();

    assert!(store.append("https://keep.example/", "Keep", 1_000).unwrap());
    assert!(!store.append("javascript:alert(1)", "nope", 2_000).unwrap());
    // Last valid entry is still https://keep.example/ at 1000.
    assert!(!store.append("https://keep.example/", "Keep", 2_000).unwrap());

    assert_eq!(store.entries().unwrap().len(), 1);
}

#[test]
fn dedup_state_is_seeded_from_existing_file_and_skips_corrupt_tail() {
    let tmp = TempDir::new("dedup-seed");
    let path = tmp.file("history.jsonl");
    let mut raw = String::new();
    raw.push_str(&line("https://seed.example/", "Seed", 10_000));
    raw.push_str("{\"url\":\"https://partial.example/\",\"title\":\"cut");
    fs::write(&path, raw).unwrap();

    let mut store = HistoryStore::open(&path).unwrap();

    // Seeded from the last valid line, not from the corrupt tail.
    assert!(!store.append("https://seed.example/", "Seed", 10_001).unwrap());
    assert!(!store.append("https://seed.example/", "Seed", 14_999).unwrap());
    assert!(store.append("https://seed.example/", "Seed", 15_000).unwrap());

    let stamps: Vec<u64> = store.entries().unwrap().iter().map(|e| e.visited_at_ms).collect();
    assert_eq!(stamps, vec![10_000, 15_000]);
}

#[test]
fn corrupt_and_partial_lines_are_skipped() {
    let tmp = TempDir::new("corrupt");
    let path = tmp.file("history.jsonl");

    let mut bytes: Vec<u8> = Vec::new();
    bytes.extend_from_slice(line("https://a.example/", "A", 1).as_bytes());
    bytes.extend_from_slice(b"\n");
    bytes.extend_from_slice(b"not json at all\n");
    bytes.extend_from_slice(b"{\"url\":\"https://missing-fields.example/\"}\n");
    bytes.extend_from_slice(b"{\"url\":\"https://wrong-type.example/\",\"title\":\"x\",\"visited_at_ms\":\"soon\"}\n");
    bytes.extend_from_slice(b"{\"url\":\"https://negative.example/\",\"title\":\"x\",\"visited_at_ms\":-5}\n");
    bytes.extend_from_slice(b"   \n");
    bytes.extend_from_slice(b"\xff\xfe{\"url\":\"https://bad-utf8.example/\"}\n");
    bytes.extend_from_slice(line("https://b.example/", "B", 2).as_bytes());
    bytes.extend_from_slice(b"{\"url\":\"https://partial.example/\",\"title\":\"cut");
    fs::write(&path, bytes).unwrap();

    let store = HistoryStore::open(&path).unwrap();

    assert_eq!(
        store.entries().unwrap(),
        vec![entry("https://a.example/", "A", 1), entry("https://b.example/", "B", 2)]
    );
}

#[test]
fn valid_final_line_without_trailing_newline_is_read() {
    let tmp = TempDir::new("no-newline");
    let path = tmp.file("history.jsonl");
    let mut raw = line("https://first.example/", "First", 1);
    raw.push_str(&obj("https://last.example/", "Last", 2)); // no trailing \n
    fs::write(&path, raw).unwrap();

    let store = HistoryStore::open(&path).unwrap();

    assert_eq!(
        store.entries().unwrap(),
        vec![
            entry("https://first.example/", "First", 1),
            entry("https://last.example/", "Last", 2)
        ]
    );
}

#[test]
fn append_after_unterminated_tail_starts_a_new_line() {
    let tmp = TempDir::new("unterminated-append");
    let path = tmp.file("history.jsonl");
    // Valid final line without a trailing newline, as left by an interrupted writer.
    fs::write(&path, obj("https://first.example/", "First", 1)).unwrap();

    let mut store = HistoryStore::open(&path).unwrap();
    assert!(store.append("https://second.example/", "Second", 2).unwrap());

    assert_eq!(
        store.entries().unwrap(),
        vec![
            entry("https://first.example/", "First", 1),
            entry("https://second.example/", "Second", 2)
        ]
    );
    let raw = fs::read_to_string(&path).unwrap();
    let raw_lines: Vec<&str> = raw.lines().collect();
    assert_eq!(raw_lines.len(), 2);
    let first: HistoryEntry = serde_json::from_str(raw_lines[0]).unwrap();
    assert_eq!(first, entry("https://first.example/", "First", 1));
}

#[test]
fn file_with_only_corrupt_content_reads_as_empty() {
    let tmp = TempDir::new("all-corrupt");
    let path = tmp.file("history.jsonl");
    fs::write(&path, b"garbage\n{}\n[]\n\"string\"\n\x00\x01\x02").unwrap();

    let store = HistoryStore::open(&path).unwrap();

    assert!(store.entries().unwrap().is_empty());
    assert!(store.search("", 10).unwrap().is_empty());
    assert!(store.search("anything", 10).unwrap().is_empty());
}

#[test]
fn missing_file_returns_empty_for_entries_and_search() {
    let tmp = TempDir::new("missing");
    let path = tmp.file("history.jsonl");
    let store = HistoryStore::open(&path).unwrap();
    fs::remove_file(&path).unwrap();

    assert!(store.entries().unwrap().is_empty());
    assert!(store.search("anything", 10).unwrap().is_empty());
    assert!(store.search("", 10).unwrap().is_empty());
}

#[test]
fn search_matches_url_case_insensitively() {
    let tmp = TempDir::new("search-url");
    let mut store = HistoryStore::open(tmp.file("history.jsonl")).unwrap();
    assert!(store.append("https://Rust-Lang.org/Docs", "Home", 1).unwrap());
    assert!(store.append("https://example.com/", "Example", 2).unwrap());

    let hits = store.search("rust-lang", 10).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].url, "https://Rust-Lang.org/Docs");

    let hits = store.search("RUST-LANG.ORG/DOCS", 10).unwrap();
    assert_eq!(hits.len(), 1);

    // Case-insensitive match on the URL when the title is unrelated.
    let hits = store.search("EXAMPLE.COM", 10).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].url, "https://example.com/");
}

#[test]
fn search_matches_title_case_insensitively() {
    let tmp = TempDir::new("search-title");
    let mut store = HistoryStore::open(tmp.file("history.jsonl")).unwrap();
    assert!(store
        .append("https://doc.rust-lang.org/", "The Rust Programming Language", 1)
        .unwrap());
    assert!(store
        .append("https://example.org/", "Café Ölçü Birimi", 2)
        .unwrap());
    assert!(store
        .append("https://unrelated.example/", "Nothing relevant", 3)
        .unwrap());

    let hits = store.search("PROGRAMMING", 10).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].title, "The Rust Programming Language");

    // Unicode case folding (to_lowercase) on both query and stored text.
    let hits = store.search("ölçü", 10).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].url, "https://example.org/");

    let hits = store.search("CAFÉ", 10).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].url, "https://example.org/");
}

#[test]
fn search_matches_substrings_of_url_or_title_only() {
    let tmp = TempDir::new("search-scope");
    let mut store = HistoryStore::open(tmp.file("history.jsonl")).unwrap();
    assert!(store.append("https://example.com/path", "Title", 123_456).unwrap());

    // Matches any substring of the url or the title.
    assert_eq!(store.search("xampl", 10).unwrap().len(), 1);
    assert_eq!(store.search("itl", 10).unwrap().len(), 1);
    // Timestamp digits must not be searchable.
    assert!(store.search("123456", 10).unwrap().is_empty());
    // Neither url nor title.
    assert!(store.search("zzzz", 10).unwrap().is_empty());
}

#[test]
fn search_returns_newest_first_and_filters_preserving_order() {
    let tmp = TempDir::new("search-order");
    let mut store = HistoryStore::open(tmp.file("history.jsonl")).unwrap();
    assert!(store.append("https://one.example/", "rust intro", 1).unwrap());
    assert!(store.append("https://two.example/", "other topic", 2).unwrap());
    assert!(store.append("https://three.example/", "More Rust", 3).unwrap());
    assert!(store.append("https://four.example/", "misc rust bits", 4).unwrap());

    let all = store.search("", 10).unwrap();
    let urls: Vec<&str> = all.iter().map(|e| e.url.as_str()).collect();
    assert_eq!(
        urls,
        vec![
            "https://four.example/",
            "https://three.example/",
            "https://two.example/",
            "https://one.example/"
        ]
    );

    let hits = store.search("rust", 10).unwrap();
    let urls: Vec<&str> = hits.iter().map(|e| e.url.as_str()).collect();
    assert_eq!(
        urls,
        vec!["https://four.example/", "https://three.example/", "https://one.example/"]
    );
}

#[test]
fn entries_and_search_follow_file_order_even_with_unordered_timestamps() {
    let tmp = TempDir::new("file-order");
    let mut store = HistoryStore::open(tmp.file("history.jsonl")).unwrap();
    assert!(store.append("https://first.example/", "First", 500).unwrap());
    assert!(store.append("https://second.example/", "Second", 100).unwrap());
    assert!(store.append("https://third.example/", "Third", 300).unwrap());

    let entries = store.entries().unwrap();
    let urls: Vec<&str> = entries.iter().map(|e| e.url.as_str()).collect();
    assert_eq!(
        urls,
        vec!["https://first.example/", "https://second.example/", "https://third.example/"]
    );

    let newest = store.search("", 10).unwrap();
    let urls: Vec<&str> = newest.iter().map(|e| e.url.as_str()).collect();
    assert_eq!(
        urls,
        vec!["https://third.example/", "https://second.example/", "https://first.example/"]
    );
}

#[test]
fn search_empty_and_whitespace_query_returns_newest_entries() {
    let tmp = TempDir::new("search-empty");
    let mut store = HistoryStore::open(tmp.file("history.jsonl")).unwrap();
    for (index, url) in ["https://a.example/", "https://b.example/", "https://c.example/"]
        .iter()
        .enumerate()
    {
        assert!(store.append(url, "Title", index as u64).unwrap());
    }

    let top_two = store.search("", 2).unwrap();
    let urls: Vec<&str> = top_two.iter().map(|e| e.url.as_str()).collect();
    assert_eq!(urls, vec!["https://c.example/", "https://b.example/"]);

    let from_whitespace = store.search("  \t  ", 2).unwrap();
    assert_eq!(from_whitespace, top_two);

    assert_eq!(store.search("", 10).unwrap().len(), 3);
}

#[test]
fn search_query_is_trimmed() {
    let tmp = TempDir::new("search-trim");
    let mut store = HistoryStore::open(tmp.file("history.jsonl")).unwrap();
    assert!(store.append("https://trim.example/", "Rust notes", 1).unwrap());

    assert_eq!(store.search("  rust  ", 10).unwrap().len(), 1);
    assert_eq!(store.search("\trust notes\n", 10).unwrap().len(), 1);
    assert_eq!(store.search("rust", 10).unwrap().len(), 1);
}

#[test]
fn search_limit_behavior_and_zero_limit() {
    let tmp = TempDir::new("search-limit");
    let mut store = HistoryStore::open(tmp.file("history.jsonl")).unwrap();
    for index in 0..5u64 {
        assert!(store
            .append(&format!("https://site{index}.example/"), "match", index)
            .unwrap());
    }

    assert!(store.search("match", 0).unwrap().is_empty());
    assert!(store.search("", 0).unwrap().is_empty());
    assert!(store.search("no-such-thing", 0).unwrap().is_empty());

    let one = store.search("match", 1).unwrap();
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].url, "https://site4.example/");

    let two = store.search("match", 2).unwrap();
    let urls: Vec<&str> = two.iter().map(|e| e.url.as_str()).collect();
    assert_eq!(urls, vec!["https://site4.example/", "https://site3.example/"]);

    assert_eq!(store.search("match", 5).unwrap().len(), 5);
    assert_eq!(store.search("match", 100).unwrap().len(), 5);
}

#[test]
fn search_limit_zero_with_missing_file_is_ok() {
    let tmp = TempDir::new("limit-zero-missing");
    let path = tmp.file("history.jsonl");
    let store = HistoryStore::open(&path).unwrap();
    fs::remove_file(&path).unwrap();

    assert!(store.search("x", 0).unwrap().is_empty());
}

#[test]
fn title_empty_or_whitespace_is_stored_as_empty_string() {
    let tmp = TempDir::new("title-blank");
    let mut store = HistoryStore::open(tmp.file("history.jsonl")).unwrap();

    assert!(store.append("https://a.example/", "", 1).unwrap());
    assert!(store.append("https://b.example/", "   ", 2).unwrap());
    assert!(store.append("https://c.example/", "\t \n ", 3).unwrap());
    assert!(store.append("https://d.example/", "  Kept padding  ", 4).unwrap());
    assert!(store.append("https://e.example/", "Olá 世界 🚀", 5).unwrap());

    let titles: Vec<String> = store.entries().unwrap().into_iter().map(|e| e.title).collect();
    assert_eq!(
        titles,
        vec!["", "", "", "  Kept padding  ", "Olá 世界 🚀"]
    );
}

#[test]
fn each_entry_is_one_json_line_and_embedded_newlines_round_trip() {
    let tmp = TempDir::new("jsonl-shape");
    let path = tmp.file("history.jsonl");
    let mut store = HistoryStore::open(&path).unwrap();

    let tricky_title = "line1\nline2\r\nline3\t\\ \"quoted\"";
    assert!(store.append("https://example.com/path", tricky_title, 42).unwrap());
    assert!(store.append("https://second.example/", "Second", 50).unwrap());

    let raw = fs::read_to_string(&path).unwrap();
    assert_eq!(raw.matches('\n').count(), 2, "one newline per entry");
    assert!(raw.ends_with('\n'));
    assert!(!raw.contains('\r'));
    let raw_lines: Vec<&str> = raw.lines().collect();
    assert_eq!(raw_lines.len(), 2);

    let first: HistoryEntry = serde_json::from_str(raw_lines[0]).unwrap();
    assert_eq!(first.title, tricky_title);
    assert_eq!(
        store.entries().unwrap(),
        vec![
            entry("https://example.com/path", tricky_title, 42),
            entry("https://second.example/", "Second", 50)
        ]
    );
}

#[test]
fn unknown_extra_json_fields_are_ignored() {
    let tmp = TempDir::new("extra-fields");
    let path = tmp.file("history.jsonl");
    fs::write(
        &path,
        "{\"url\":\"https://future.example/\",\"title\":\"Future\",\"visited_at_ms\":5,\"future_field\":true}\n",
    )
    .unwrap();

    let store = HistoryStore::open(&path).unwrap();

    assert_eq!(
        store.entries().unwrap(),
        vec![entry("https://future.example/", "Future", 5)]
    );
}

#[test]
fn clear_empties_file_keeps_it_and_resets_dedup_state() {
    let tmp = TempDir::new("clear");
    let path = tmp.file("history.jsonl");
    let mut store = HistoryStore::open(&path).unwrap();
    assert!(store.append("https://a.example/", "A", 1_000).unwrap());
    assert!(store.append("https://b.example/", "B", 2_000).unwrap());

    store.clear().unwrap();

    assert!(path.is_file());
    assert_eq!(fs::metadata(&path).unwrap().len(), 0);
    assert!(store.entries().unwrap().is_empty());
    assert!(store.search("", 10).unwrap().is_empty());

    // Dedup cache was reset: the first entry after clear is always written.
    assert!(store.append("https://b.example/", "B", 2_000).unwrap());
    assert_eq!(store.entries().unwrap(), vec![entry("https://b.example/", "B", 2_000)]);

    // Clear is idempotent.
    store.clear().unwrap();
    assert!(store.entries().unwrap().is_empty());
    assert!(path.is_file());
}

#[test]
fn clear_on_missing_file_is_ok_and_does_not_create_it() {
    let tmp = TempDir::new("clear-missing");
    let path = tmp.file("history.jsonl");
    let mut store = HistoryStore::open(&path).unwrap();
    fs::remove_file(&path).unwrap();

    store.clear().unwrap();

    assert!(!path.exists());
    assert!(store.entries().unwrap().is_empty());

    // Appending afterwards recreates the file.
    assert!(store.append("https://recreated.example/", "Back", 10).unwrap());
    assert!(path.is_file());
    assert_eq!(store.entries().unwrap().len(), 1);
}

#[test]
fn reopen_persists_entries_and_dedup_state() {
    let tmp = TempDir::new("reopen");
    let path = tmp.file("history.jsonl");

    {
        let mut store = HistoryStore::open(&path).unwrap();
        assert!(store.append("https://a.example/", "A", 1_000).unwrap());
        assert!(store.append("https://b.example/", "B", 2_000).unwrap());
    }

    {
        let mut store = HistoryStore::open(&path).unwrap();
        assert_eq!(
            store.entries().unwrap(),
            vec![entry("https://a.example/", "A", 1_000), entry("https://b.example/", "B", 2_000)]
        );
        // Reload right after reopening collapses against the persisted tail.
        assert!(!store.append("https://b.example/", "B", 2_500).unwrap());
        assert!(store.append("https://b.example/", "B", 7_000).unwrap());
    }

    let store = HistoryStore::open(&path).unwrap();
    let stamps: Vec<u64> = store.entries().unwrap().iter().map(|e| e.visited_at_ms).collect();
    assert_eq!(stamps, vec![1_000, 2_000, 7_000]);
}

#[test]
fn append_recreates_file_removed_after_open() {
    let tmp = TempDir::new("recreate");
    let path = tmp.file("history.jsonl");
    let mut store = HistoryStore::open(&path).unwrap();
    fs::remove_file(&path).unwrap();

    assert!(store.append("https://fresh.example/", "Fresh", 1).unwrap());

    assert!(path.is_file());
    assert_eq!(store.entries().unwrap(), vec![entry("https://fresh.example/", "Fresh", 1)]);
}

#[test]
fn invalid_paths_return_invalid_path_error() {
    assert!(matches!(HistoryStore::open(""), Err(StoreError::InvalidPath)));
    assert!(matches!(HistoryStore::open("."), Err(StoreError::InvalidPath)));
    assert!(matches!(HistoryStore::open(".."), Err(StoreError::InvalidPath)));
    assert_eq!(StoreError::InvalidPath.to_string(), "invalid store path");
}

#[test]
fn open_on_existing_directory_returns_io_error() {
    let tmp = TempDir::new("is-dir");
    let result = HistoryStore::open(tmp.path());

    match result {
        Err(StoreError::Io(_)) => {}
        Err(other) => panic!("expected Io error, got {other:?}"),
        Ok(_) => panic!("opening a directory as a store must fail"),
    }
}

#[test]
fn store_error_messages_match_contract() {
    let io_err = StoreError::Io(std::io::Error::new(std::io::ErrorKind::Other, "boom"));
    assert_eq!(io_err.to_string(), "io error: boom");

    let serde_err: StoreError = serde_json::from_str::<HistoryEntry>("{").unwrap_err().into();
    assert!(matches!(serde_err, StoreError::Serde(_)));
    assert!(serde_err.to_string().starts_with("serialization error: "));
}

#[test]
fn history_entry_is_serializable_and_comparable() {
    let original = entry("https://eq.example/", "Eq", 9);
    let json = serde_json::to_string(&original).unwrap();
    let decoded: HistoryEntry = serde_json::from_str(&json).unwrap();

    assert_eq!(decoded, original.clone());
    assert_ne!(decoded, entry("https://eq.example/", "Other", 9));
}

#[test]
fn prune_older_than_keeps_order_and_resets_dedup_state() {
    let tmp = TempDir::new("prune");
    let path = tmp.file("history.jsonl");
    let mut store = HistoryStore::open(&path).unwrap();
    assert!(store.append("https://old.example/", "Old", 100).unwrap());
    assert!(store.append("https://edge.example/", "Edge", 200).unwrap());
    assert!(store.append("https://mid.example/", "Mid", 300).unwrap());
    assert!(store.append("https://new.example/", "New", 400).unwrap());

    // Strictly older than cutoff: 200 stays.
    assert_eq!(store.prune_older_than(200).unwrap(), 1);
    let kept: Vec<String> = store.entries().unwrap().into_iter().map(|e| e.url).collect();
    assert_eq!(
        kept,
        vec![
            "https://edge.example/",
            "https://mid.example/",
            "https://new.example/"
        ]
    );
    assert!(!fs::read_to_string(&path).unwrap().contains("old.example"));
    assert!(!tmp.file("history.jsonl.tmp").exists());

    // Reopened store sees the same entries.
    let reopened = HistoryStore::open(&path).unwrap();
    assert_eq!(reopened.entries().unwrap().len(), 3);

    // Dedup state was reset: the first kept entry is now the tail, so a visit
    // to the last URL within the dedup window is still suppressed.
    assert!(!store.append("https://new.example/", "Reload", 401).unwrap());
    // A second prune with a later cutoff removes the rest.
    assert_eq!(store.prune_older_than(1_000).unwrap(), 3);
    assert!(store.entries().unwrap().is_empty());
    assert_eq!(store.prune_older_than(1_000).unwrap(), 0);
}

#[test]
fn prune_older_than_noop_keeps_file_and_handles_missing_file() {
    let tmp = TempDir::new("prune-noop");
    let path = tmp.file("history.jsonl");
    let mut store = HistoryStore::open(&path).unwrap();
    assert!(store.append("https://keep.example/", "Keep", 500).unwrap());
    let before = fs::read(&path).unwrap();
    assert_eq!(store.prune_older_than(0).unwrap(), 0);
    assert_eq!(fs::read(&path).unwrap(), before);

    fs::remove_file(&path).unwrap();
    assert_eq!(store.prune_older_than(100).unwrap(), 0);
}
