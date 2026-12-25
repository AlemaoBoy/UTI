use super::*;

const ALL_PAGES: [Page; 12] = [
    Page::Start,
    Page::Version,
    Page::Licenses,
    Page::Tor,
    Page::Leak,
    Page::History,
    Page::Downloads,
    Page::Permissions,
    Page::Adblock,
    Page::Settings,
    Page::Error,
    Page::NotFound,
];

const EXPECTED_CSP: &str = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'";

fn history_row(title: &str, url: &str, ms: u64) -> HistoryRow {
    HistoryRow {
        title: title.to_string(),
        url: url.to_string(),
        visited_at_ms: ms,
    }
}

fn download_row(filename: &str, url: &str, state: &str, path: Option<&str>) -> DownloadRow {
    DownloadRow {
        filename: filename.to_string(),
        url: url.to_string(),
        state: state.to_string(),
        path: path.map(str::to_string),
    }
}

// 1. page_url and parse_oni_url

#[test]
fn page_url_is_exact_for_every_page() {
    assert_eq!(page_url(Page::Start), "oni://start");
    assert_eq!(page_url(Page::Version), "oni://version");
    assert_eq!(page_url(Page::Licenses), "oni://licenses");
    assert_eq!(page_url(Page::Tor), "oni://tor");
    assert_eq!(page_url(Page::Leak), "oni://leak");
    assert_eq!(page_url(Page::History), "oni://history");
    assert_eq!(page_url(Page::Downloads), "oni://downloads");
    assert_eq!(page_url(Page::Permissions), "oni://permissoes");
    assert_eq!(page_url(Page::Adblock), "oni://adblock");
    assert_eq!(page_url(Page::Settings), "oni://configuracoes");
    assert_eq!(page_url(Page::Error), "oni://error");
    assert_eq!(page_url(Page::NotFound), "oni://notfound");
    assert_eq!(ONI_SCHEME, "oni");
}

#[test]
fn parse_oni_url_all_pages_and_variants() {
    let pairs = [
        ("start", Page::Start),
        ("version", Page::Version),
        ("licenses", Page::Licenses),
        ("tor", Page::Tor),
        ("leak", Page::Leak),
        ("history", Page::History),
        ("downloads", Page::Downloads),
        ("permissoes", Page::Permissions),
        ("adblock", Page::Adblock),
        ("configuracoes", Page::Settings),
        ("error", Page::Error),
    ];
    for (slug, page) in pairs {
        assert_eq!(parse_oni_url(&format!("oni://{slug}")), Some(page));
        assert_eq!(parse_oni_url(&format!("oni://{slug}/")), Some(page));
        assert_eq!(parse_oni_url(&format!("oni://{slug}/sub/path")), Some(page));
        assert_eq!(parse_oni_url(&format!("oni://{slug}?x=1")), Some(page));
        assert_eq!(parse_oni_url(&format!("oni://{slug}#y")), Some(page));
        assert_eq!(parse_oni_url(&format!("oni://{slug}?x=1#y")), Some(page));
        let upper = format!("ONI://{}", slug.to_ascii_uppercase());
        assert_eq!(parse_oni_url(&upper), Some(page));
        let mixed = format!("OnI://{}/?Q#F", slug.to_ascii_uppercase());
        assert_eq!(parse_oni_url(&mixed), Some(page));
        // page_url round-trips.
        assert_eq!(parse_oni_url(page_url(page)), Some(page));
    }
    assert_eq!(parse_oni_url("oni://notfound"), Some(Page::NotFound));
}

#[test]
fn parse_oni_url_unknown_and_empty_hosts_are_not_found() {
    assert_eq!(parse_oni_url("oni://unknown"), Some(Page::NotFound));
    assert_eq!(parse_oni_url("oni://unknown/path?x#y"), Some(Page::NotFound));
    assert_eq!(parse_oni_url("oni://"), Some(Page::NotFound));
    assert_eq!(parse_oni_url("oni:///start"), Some(Page::NotFound));
    assert_eq!(parse_oni_url("oni://?x"), Some(Page::NotFound));
    assert_eq!(parse_oni_url("oni://#y"), Some(Page::NotFound));
    assert_eq!(parse_oni_url("oni://start.evil.com"), Some(Page::NotFound));
}

#[test]
fn parse_oni_url_rejects_non_oni_urls() {
    for url in [
        "",
        "https://example.com",
        "http://oni.tor",
        "oni:/tor",
        "oni:tor",
        "about:tor",
        "ftp://oni.tor",
        "javascript:alert(1)",
        "not a url",
    ] {
        assert_eq!(parse_oni_url(url), None, "url = {url:?}");
    }
}

// 2. parse_internal_input

#[test]
fn parse_internal_input_oni_urls() {
    assert_eq!(
        parse_internal_input("oni://tor").as_deref(),
        Some("oni://tor")
    );
    assert_eq!(
        parse_internal_input("  oni://TOR/?x=1#y  ").as_deref(),
        Some("oni://tor")
    );
    assert_eq!(
        parse_internal_input("ONI://History/").as_deref(),
        Some("oni://history")
    );
    assert_eq!(
        parse_internal_input("oni://start").as_deref(),
        Some("oni://start")
    );
    assert_eq!(
        parse_internal_input("oni://does-not-exist?x").as_deref(),
        Some("oni://notfound")
    );
    assert_eq!(
        parse_internal_input("oni://").as_deref(),
        Some("oni://notfound")
    );
}

#[test]
fn parse_internal_input_about_aliases() {
    let aliases = [
        ("about:version", "oni://version"),
        ("about:licenses", "oni://licenses"),
        ("about:tor", "oni://tor"),
        ("about:leak", "oni://leak"),
        ("about:history", "oni://history"),
        ("about:downloads", "oni://downloads"),
        ("about:permissoes", "oni://permissoes"),
        ("about:permissions", "oni://permissoes"),
        ("about:adblock", "oni://adblock"),
        ("about:configuracoes", "oni://configuracoes"),
        ("about:settings", "oni://configuracoes"),
        ("about:config", "oni://configuracoes"),
        ("about:start", "oni://start"),
        ("about:newtab", "oni://start"),
        ("about:home", "oni://start"),
        ("about:blank", "oni://start"),
    ];
    for (input, expected) in aliases {
        assert_eq!(
            parse_internal_input(input).as_deref(),
            Some(expected),
            "input = {input:?}"
        );
        let upper = input.to_ascii_uppercase();
        assert_eq!(
            parse_internal_input(&upper).as_deref(),
            Some(expected),
            "input = {upper:?}"
        );
        let with_slash = format!("{input}/");
        assert_eq!(
            parse_internal_input(&with_slash).as_deref(),
            Some(expected),
            "input = {with_slash:?}"
        );
        let with_query = format!("  {input}?x=1#y ");
        assert_eq!(
            parse_internal_input(&with_query).as_deref(),
            Some(expected),
            "input = {with_query:?}"
        );
    }
}

#[test]
fn parse_internal_input_rejects_unknown_and_non_internal() {
    for input in [
        "",
        "   ",
        "about:",
        "about:unknown",
        "about:plugins",
        "about://tor",
        "about:tor.evil",
        "oni:tor",
        "oni:/tor",
        "example.com",
        "https://example.com",
        "tor",
        "javascript:alert(1)",
    ] {
        assert_eq!(parse_internal_input(input), None, "input = {input:?}");
    }
}

// 3. canonicalize and to_workaround_url

#[test]
fn canonicalize_and_workaround_roundtrip_all_pages() {
    for page in ALL_PAGES {
        let canonical = page_url(page);
        let workaround = to_workaround_url(canonical).expect("oni url must have workaround");
        assert_eq!(workaround, format!("http://oni.{}", page.slug()));
        assert_eq!(canonicalize(&workaround).as_deref(), Some(canonical));
        assert_eq!(canonicalize(canonical).as_deref(), Some(canonical));
    }
}

#[test]
fn canonicalize_variants_and_workaround_paths() {
    assert_eq!(
        canonicalize("oni://tor?x=1#y").as_deref(),
        Some("oni://tor")
    );
    assert_eq!(canonicalize("ONI://TOR/").as_deref(), Some("oni://tor"));
    assert_eq!(
        canonicalize("http://oni.tor/anything/here?x=1#y").as_deref(),
        Some("oni://tor")
    );
    assert_eq!(
        canonicalize("HTTP://ONI.START").as_deref(),
        Some("oni://start")
    );
    assert_eq!(
        canonicalize("http://oni.start").as_deref(),
        Some("oni://start")
    );
    assert_eq!(
        canonicalize("http://oni.history/").as_deref(),
        Some("oni://history")
    );
    assert_eq!(
        canonicalize("http://oni.unknown").as_deref(),
        Some("oni://notfound")
    );
    assert_eq!(
        canonicalize("http://oni.").as_deref(),
        Some("oni://notfound")
    );

    // to_workaround_url variants
    assert_eq!(
        to_workaround_url("oni://tor?x#y").as_deref(),
        Some("http://oni.tor")
    );
    assert_eq!(
        to_workaround_url("oni://unknown?x").as_deref(),
        Some("http://oni.notfound")
    );
    assert_eq!(
        to_workaround_url("ONI://HISTORY/").as_deref(),
        Some("http://oni.history")
    );
    assert_eq!(to_workaround_url("http://oni.tor"), None);
    assert_eq!(to_workaround_url("https://example.com"), None);
    assert_eq!(to_workaround_url(""), None);
}

#[test]
fn canonicalize_does_not_match_lookalike_hosts() {
    // `onion.com` does not start with `oni.` -> not an internal URL.
    assert_eq!(canonicalize("http://onion.com"), None);
    assert_eq!(canonicalize("http://onion.com/start"), None);
    // Starts with `oni.` but the remainder is not a known page -> notfound.
    assert_eq!(
        canonicalize("http://oni.example.com/x").as_deref(),
        Some("oni://notfound")
    );
    assert_eq!(
        canonicalize("http://oni.start.evil.com/x").as_deref(),
        Some("oni://notfound")
    );
    // Documented rule: any `http://oni.*` host maps to a canonical internal
    // URL (notfound when unknown); anything else returns None.
    assert_eq!(
        canonicalize("http://oni.tor.evil.com").as_deref(),
        Some("oni://notfound")
    );
    for url in [
        "https://example.com",
        "https://oni.tor",
        "javascript:alert(1)",
        "data:text/html,hi",
        "file:///C:/oni.html",
        "about:blank",
        "",
    ] {
        assert_eq!(canonicalize(url), None, "url = {url:?}");
    }
    // `oni://` with an empty host is still an oni URL -> NotFound.
    assert_eq!(canonicalize("oni:///tor").as_deref(), Some("oni://notfound"));
}

// 4. render across all pages

fn assert_safe_document(html: &str, page: Page) {
    assert!(html.starts_with("<!doctype html>"), "page {page:?}");
    assert!(html.contains("<html lang=\"pt-BR\">"), "page {page:?}");
    assert!(html.contains("<meta charset=\"utf-8\">"), "page {page:?}");
    assert!(html.contains("name=\"viewport\""), "page {page:?}");
    assert!(
        html.contains("<meta name=\"color-scheme\" content=\"dark\">"),
        "page {page:?}"
    );
    assert!(
        html.contains(&format!(
            "<meta http-equiv=\"Content-Security-Policy\" content=\"{EXPECTED_CSP}\">"
        )),
        "page {page:?} missing exact CSP"
    );
    assert!(html.contains("<title>"), "page {page:?}");
    assert!(html.contains("</title>"), "page {page:?}");
    assert!(html.contains("<style>"), "page {page:?}");
    assert!(html.contains("</style>"), "page {page:?}");
    assert!(html.contains("<script>"), "page {page:?}");
    assert!(html.contains("<script>"), "page {page:?}");

    // No remote or disallowed primitives.
    for banned in [
        "<script src",
        "<link rel=\"stylesheet\"",
        "<link ",
        "fetch(",
        "XMLHttpRequest",
        "innerHTML",
        "outerHTML",
        "localStorage",
        "sessionStorage",
        "eval(",
        "document.cookie",
        "<iframe",
        "<img",
        "http://",
        "https://fonts",
        "src=\"http",
    ] {
        if banned == "http://" || banned == "src=\"http" {
            // External links are checked separately; only flags that would
            // load remote resources are forbidden.
            assert!(!html.contains("src=\"http"), "page {page:?} remote src");
            continue;
        }
        assert!(!html.contains(banned), "page {page:?} contains {banned:?}");
    }

    // Common shell.
    assert!(html.contains("class=\"brand\" href=\"oni://start\">oni</a>"));
    assert!(html.contains("páginas internas locais · nenhuma requisição de rede"));
    assert!(html.contains("window.ipc.postMessage"));
    assert!(html.contains("type:\"internal\""));
    assert!(html.contains("action:\"navigate\""));
    assert!(html.contains("a[href^=\"oni://\"]"));

    // Internal nav links and aria-current.
    let nav_pages = [
        ("oni://start", "Início"),
        ("oni://tor", "Tor"),
        ("oni://leak", "Diagnóstico"),
        ("oni://history", "Histórico"),
        ("oni://downloads", "Downloads"),
        ("oni://permissoes", "Permissões"),
        ("oni://adblock", "Adblock"),
        ("oni://configuracoes", "Configurações"),
        ("oni://version", "Versão"),
        ("oni://licenses", "Licenças"),
    ];
    for (href, label) in nav_pages {
        assert!(
            html.contains(&format!("href=\"{href}\"")),
            "page {page:?} missing nav link {href}"
        );
        assert!(
            html.contains(&format!(">{label}</a>")),
            "page {page:?} missing nav label {label}"
        );
    }
    // Count only the attribute as rendered on a nav link (`...">`), not the
    // CSS selector `[aria-current="page"]`.
    let current_count = html.matches("aria-current=\"page\">").count();
    if page == Page::NotFound || page == Page::Error {
        assert_eq!(current_count, 0, "{page:?} should have no current nav");
    } else {
        assert_eq!(current_count, 1, "page {page:?} should mark exactly one nav");
        assert!(
            html.contains(&format!(
                "href=\"{}\" aria-current=\"page\">",
                page_url(page)
            )),
            "page {page:?} wrong aria-current"
        );
    }
}

#[test]
fn render_every_page_is_self_contained_shell() {
    let mut data = Data::default();
    data.version = "2.0.0".to_string();
    for page in ALL_PAGES {
        let html = render(page, &data);
        assert_safe_document(&html, page);
        assert!(
            html.contains("oni v2.0.0 · páginas internas locais · nenhuma requisição de rede"),
            "page {page:?} missing footer version"
        );
    }
}

#[test]
fn render_for_url_routes_and_falls_back_to_not_found() {
    let data = Data::default();
    for page in ALL_PAGES {
        assert_eq!(
            render_for_url(page_url(page), &data),
            render(page, &data),
            "canonical url for {page:?}"
        );
    }
    assert_eq!(
        render_for_url("https://example.com/", &data),
        render(Page::NotFound, &data)
    );
    assert_eq!(
        render_for_url("oni://bogus?x", &data),
        render(Page::NotFound, &data)
    );
    assert_eq!(
        render_for_url("", &data),
        render(Page::NotFound, &data)
    );
}

#[test]
fn render_not_found_has_links_home_and_version() {
    let html = render(Page::NotFound, &Data::default());
    assert!(html.contains("Página interna não encontrada"));
    assert!(html.contains("href=\"oni://start\""));
    assert!(html.contains("href=\"oni://version\""));
    assert!(html.contains("Ir para o Início"));
    assert!(html.contains("Ver a versão"));
}

// 5. Escaping and href sanitization

#[test]
fn render_escapes_dynamic_text_everywhere() {
    let evil_title = "<script>alert(1)</script>";
    let evil_url_title = "\"><img src=x onerror=alert(2)>";
    let mut data = Data::default();
    data.version = "<script>alert(9)</script>".to_string();
    data.tor_state = TorStateView::Error("falha <b>x</b> & \"y\" 'z'".to_string());
    data.history = vec![
        history_row(evil_title, "javascript:alert(1)", 1_700_000_000_000),
        history_row(
            evil_url_title,
            "https://example.com/?q=\"><script>alert(3)</script>",
            1_700_000_000_001,
        ),
    ];
    data.downloads = vec![
        download_row(
            "<img src=x onerror=alert(4)>.exe",
            "javascript:alert(5)",
            "<script>alert(6)</script>",
            Some("<b>path</b>"),
        ),
        download_row("a&b.txt", "data:text/html,<script>alert(7)</script>", "ok", None),
    ];
    data.permissions = vec![PermissionRow {
        host: "<b>host</b>\" onmouseover=alert(8)".to_string(),
        kind: "<script>alert(10)</script>".to_string(),
        allowed: true,
    }];
    data.adblock_last_error = Some("erro <b>x</b>".to_string());
    data.adblock_update_status = Some("status <script>alert(12)</script>".to_string());
    data.adblock_allowlist = vec!["<b>site</b>\" onmouseover=alert(13)".to_string()];
    data.adblock_stats.by_host = vec![AdblockHostRow {
        host: "<script>alert(14)</script>".to_string(),
        blocked: 3,
    }];
    data.adblock_stats.last_blocked = Some(AdblockBlockedView {
        url: "https://x.test/\" onmouseover=alert(15)".to_string(),
        rule: "<script>alert(16)</script>".to_string(),
        at_ms: 1_700_000_000_000,
    });
    data.adblock_sources = vec![AdblockSourceRow {
        id: "src\" onmouseover=alert(17)".to_string(),
        name: "<script>alert(18)</script>".to_string(),
        url: "https://list.test/<script>alert(19)</script>".to_string(),
        enabled: true,
        last_updated_ms: Some(1_700_000_000_000),
        last_status: Some("<b>ok</b>".to_string()),
    }];

    for page in ALL_PAGES {
        let html = render(page, &data);
        assert!(
            !html.contains("<script>alert(1)</script>"),
            "raw script injected on {page:?}"
        );
        assert!(
            !html.contains("<script>alert(9)</script>"),
            "raw version script on {page:?}"
        );
        assert!(
            !html.contains("<img src=x"),
            "raw img injected on {page:?}"
        );
        for raw in [
            "alert(12)</script>",
            "alert(14)</script>",
            "alert(16)</script>",
            "alert(18)</script>",
            "alert(19)</script>",
            "<b>x</b>",
            "<b>ok</b>",
            "<b>site</b>\"",
            "<script>alert(1",
        ] {
            assert!(!html.contains(raw), "raw {raw:?} on {page:?}");
        }
        assert!(
            !html.contains("onerror=alert(2)>"),
            "raw attr breakout on {page:?}"
        );
        assert!(
            !html.contains("alert(3)</script>"),
            "raw url script on {page:?}"
        );
        assert!(
            !html.contains("<b>x</b>"),
            "raw tor error html on {page:?}"
        );
        // Dynamic hrefs never carry javascript:/data:.
        let lower = html.to_ascii_lowercase();
        assert!(!lower.contains("href=\"javascript:"), "page {page:?}");
        assert!(!lower.contains("href=\"data:"), "page {page:?}");
        assert!(!html.contains("href=\"<"), "page {page:?}");
    }

    let start = render(Page::Start, &data);
    assert!(start.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!start.contains("<img"));
    assert!(!start.contains("<script>alert"));

    let history = render(Page::History, &data);
    assert!(history.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(history.contains("&quot;&gt;&lt;img src=x onerror=alert(2)&gt;"));
    assert!(history.contains("javascript:alert(1)"));
    assert!(history.contains(
        "https://example.com/?q=&quot;&gt;&lt;script&gt;alert(3)&lt;/script&gt;"
    ));

    let downloads = render(Page::Downloads, &data);
    assert!(downloads.contains("javascript:alert(5)"));
    assert!(downloads.contains("&lt;img src=x onerror=alert(4)&gt;.exe"));
    assert!(downloads.contains("&lt;script&gt;alert(6)&lt;/script&gt;"));
    assert!(downloads.contains("&lt;b&gt;path&lt;/b&gt;"));
    assert!(downloads.contains("a&amp;b.txt"));

    let tor = render(Page::Tor, &data);
    assert!(tor.contains("falha &lt;b&gt;x&lt;/b&gt; &amp; &quot;y&quot; &#39;z&#39;"));

    let version = render(Page::Version, &data);
    assert!(version.contains("&lt;script&gt;alert(9)&lt;/script&gt;"));

    let permissions = render(Page::Permissions, &data);
    assert!(permissions.contains("&lt;b&gt;host&lt;/b&gt;&quot; onmouseover=alert(8)"));
    assert!(permissions.contains("&lt;script&gt;alert(10)&lt;/script&gt;"));
    assert!(!permissions.contains("<b>host</b>"));
    assert!(!permissions.contains("<script>alert(10)</script>"));

    let error = render_for_url("oni://error?url=%3Cscript%3Ealert(11)%3C%2Fscript%3E&reason=dns", &data);
    assert!(error.contains("&lt;script&gt;alert(11)&lt;/script&gt;"));
    assert!(!error.contains("<script>alert(11)</script>"));
    assert!(!error.contains("Tentar novamente"));
}

#[test]
fn external_urls_only_allow_http_https_oni() {
    let mut data = Data::default();
    data.history = vec![
        history_row("Seguro", "https://example.com/a", 1),
        history_row("Http", "http://example.com/b", 2),
        history_row("Interno", "oni://tor", 3),
        history_row("JsUpper", "JavaScript:alert(1)", 4),
        history_row("Data", "data:text/html,x", 5),
        history_row("File", "file:///C:/x", 6),
        history_row("Vb", "vbscript:msgbox(1)", 7),
        history_row("Relativo", "/local/path", 8),
    ];
    let html = render(Page::History, &data);
    assert!(html.contains("href=\"https://example.com/a\" target=\"_blank\" rel=\"noopener noreferrer\""));
    assert!(html.contains("href=\"http://example.com/b\" target=\"_blank\" rel=\"noopener noreferrer\""));
    assert!(html.contains("href=\"oni://tor\" target=\"_blank\" rel=\"noopener noreferrer\""));
    for bad in [
        "href=\"JavaScript:",
        "href=\"javascript:",
        "href=\"data:",
        "href=\"file:",
        "href=\"vbscript:",
        "href=\"/local/path\"",
    ] {
        assert!(!html.contains(bad), "unexpected {bad} in history html");
    }
    for text in ["JavaScript:alert(1)", "data:text/html,x", "file:///C:/x", "vbscript:msgbox(1)"] {
        assert!(html.contains(text), "unsafe url should still render as text: {text}");
    }
}

// 6. Tor page states

#[test]
fn tor_page_off_state() {
    let mut data = Data::default();
    data.tor_state = TorStateView::Off;
    let html = render(Page::Tor, &data);
    assert!(html.contains(">Desligado</span>"));
    assert!(html.contains("data-oni-action=\"torStart\">Ligar motor Tor</button>"));
    assert!(!html.contains("data-oni-action=\"torStop\""));
    assert!(html.contains("id=\"route-all\">"));
    assert!(!html.contains("id=\"route-all\" checked"));
    assert!(!html.contains("Sites normais bloqueados"));
    assert!(html.contains("href=\"oni://leak\""));
    assert!(html.contains("sobe sob demanda"));
    assert!(html.contains("Sites normais vão direto"));
}

#[test]
fn tor_page_starting_state() {
    let mut data = Data::default();
    data.tor_state = TorStateView::Starting { percent: 42 };
    let html = render(Page::Tor, &data);
    assert!(html.contains("Iniciando 42%"));
    assert!(html.contains("42%"));
    assert!(html.contains("Conectando ao Tor… 42%"));
    assert!(html.contains("role=\"progressbar\""));
    assert!(html.contains("aria-valuenow=\"42\""));
    assert!(html.contains("width:42%"));
    assert!(html.contains("data-oni-action=\"torStop\">Cancelar</button>"));
    assert!(!html.contains("data-oni-action=\"torStart\""));
}

#[test]
fn tor_page_ready_state() {
    let mut data = Data::default();
    data.tor_state = TorStateView::Ready;
    let html = render(Page::Tor, &data);
    assert!(html.contains(">Ativo</span>"));
    assert!(html.contains("data-oni-action=\"torStop\">Desligar motor Tor</button>"));
    assert!(!html.contains("data-oni-action=\"torStart\""));
}

#[test]
fn tor_page_error_state_escapes_message() {
    let mut data = Data::default();
    data.tor_state = TorStateView::Error("falha <x>".to_string());
    let html = render(Page::Tor, &data);
    assert!(html.contains(">Erro</span>"));
    assert!(html.contains("falha &lt;x&gt;"));
    assert!(!html.contains("falha <x>"));
    assert!(html.contains("data-oni-action=\"torStart\">Ligar motor Tor</button>"));
    assert!(!html.contains("data-oni-action=\"torStop\""));
}

#[test]
fn tor_page_fail_closed_warning_only_when_route_all_and_not_ready() {
    let states = [
        (TorStateView::Off, true),
        (TorStateView::Starting { percent: 10 }, true),
        (TorStateView::Ready, false),
        (TorStateView::Error("x".to_string()), true),
    ];
    for (state, expected) in states {
        let mut data = Data::default();
        data.route_clearnet_via_tor = true;
        data.tor_state = state.clone();
        let html = render(Page::Tor, &data);
        assert_eq!(
            html.contains("Sites normais bloqueados"),
            expected,
            "state = {state:?}"
        );
        assert_eq!(
            html.contains("bloqueados até o motor Tor ficar ativo"),
            expected,
            "state = {state:?}"
        );
        assert!(html.contains("id=\"route-all\" checked"));
    }

    // route off: never shows the warning, checkbox unchecked.
    for state in [
        TorStateView::Off,
        TorStateView::Starting { percent: 10 },
        TorStateView::Error("x".to_string()),
    ] {
        let mut data = Data::default();
        data.route_clearnet_via_tor = false;
        data.tor_state = state;
        let html = render(Page::Tor, &data);
        assert!(!html.contains("Sites normais bloqueados"));
        assert!(html.contains("id=\"route-all\">"));
        assert!(!html.contains("id=\"route-all\" checked"));
    }
}

// 7. Leak page

#[test]
fn leak_page_clearnet_dns_follows_route_flag() {
    let mut data = Data::default();
    data.route_clearnet_via_tor = false;
    let html = render(Page::Leak, &data);
    assert!(html.contains("Resolvedor do sistema (conexão direta — não usa Tor)"));
    assert!(!html.contains("Resolvido dentro da rede Tor (sem DNS local)"));
    assert!(html.contains("Nunca resolvido localmente — o proxy só encaminha .onion pelo Tor ou recusa"));

    data.route_clearnet_via_tor = true;
    let html = render(Page::Leak, &data);
    assert!(html.contains("Resolvido dentro da rede Tor (sem DNS local)"));
    assert!(!html.contains("Resolvedor do sistema"));
    assert!(html.contains("Nunca resolvido localmente — o proxy só encaminha .onion pelo Tor ou recusa"));
}

#[test]
fn leak_page_flags_change_rows() {
    let mut data = Data::default();
    // Defaults: all protections on, no proxy, Tor off.
    assert!(data.disable_quic && data.disable_webrtc && data.deny_device_permissions);
    let html = render(Page::Leak, &data);
    assert!(html.contains("<th scope=\"row\">Proxy local</th><td>inativo</td>"));
    assert!(html.contains("<th scope=\"row\">QUIC</th><td>Desativado</td>"));
    assert!(html.contains("<th scope=\"row\">WebRTC</th><td>UDP fora do proxy bloqueado</td>"));
    assert!(html.contains("<th scope=\"row\">Permissões de dispositivo</th><td>Negadas por padrão</td>"));
    assert!(html.contains("Desligado"));

    data.proxy_port = Some(9050);
    data.tor_state = TorStateView::Ready;
    data.disable_quic = false;
    data.disable_webrtc = false;
    data.deny_device_permissions = false;
    let html = render(Page::Leak, &data);
    assert!(html.contains("<code>socks5://127.0.0.1:9050</code> ativo"));
    assert!(html.contains("<th scope=\"row\">Estado do Tor</th><td><span class=\"badge badge-ok\">Ativo</span></td>"));
    assert!(html.contains("<th scope=\"row\">QUIC</th><td>Ativo</td>"));
    assert!(html.contains("<th scope=\"row\">WebRTC</th><td>Não restrito</td>"));
    assert!(html.contains("<th scope=\"row\">Permissões de dispositivo</th><td>Padrão do WebView2</td>"));
    assert!(!html.contains("Desativado"));
    assert!(!html.contains("UDP fora do proxy bloqueado"));
    assert!(!html.contains("Negadas por padrão"));

    // Individual toggles are independent.
    let mut only_webrtc = Data::default();
    only_webrtc.disable_quic = false;
    let html = render(Page::Leak, &only_webrtc);
    assert!(html.contains("<th scope=\"row\">QUIC</th><td>Ativo</td>"));
    assert!(html.contains("UDP fora do proxy bloqueado"));
    assert!(html.contains("Negadas por padrão"));
}

#[test]
fn leak_page_has_external_check_link_and_honest_note() {
    let html = render(Page::Leak, &Data::default());
    assert!(html.contains(
        "href=\"https://check.torproject.org/\" target=\"_blank\" rel=\"noopener noreferrer\""
    ));
    assert!(html.contains("O teste externo só mostra Tor se 'tudo pelo Tor' estiver ligado e o motor ativo; com o padrão (sites normais diretos), o .onion vai pelo Tor mas o clearnet continua saindo pela sua conexão."));
}

// 8. History page

#[test]
fn history_page_empty_state() {
    let html = render(Page::History, &Data::default());
    assert!(html.contains("Nenhuma página no histórico."));
    assert!(html.contains("0 itens"));
    assert!(html.contains("id=\"clear-history\""));
    assert!(html.contains("Limpar histórico"));
    assert!(html.contains("disabled>Limpar histórico</button>"));
    assert!(!html.contains("<time data-ms="));
    assert!(html.contains("Confirmar limpeza?"));
    assert!(html.contains("historyClear"));
    assert!(html.contains("4000"));
}

#[test]
fn history_page_lists_items_with_links_count_and_time() {
    let mut data = Data::default();
    data.history = vec![
        history_row("Exemplo", "https://www.example.com/path/", 1_700_000_000_000),
        history_row("Outro", "http://outro.test/", 1_700_000_111_000),
    ];
    let html = render(Page::History, &data);
    assert!(html.contains("2 itens"));
    assert!(html.contains("href=\"https://www.example.com/path/\" target=\"_blank\" rel=\"noopener noreferrer\">Exemplo</a>"));
    assert!(html.contains("href=\"http://outro.test/\" target=\"_blank\" rel=\"noopener noreferrer\">Outro</a>"));
    assert!(html.contains("example.com/path"));
    assert!(html.contains("data-ms=\"1700000000000\""));
    assert!(html.contains("data-ms=\"1700000111000\""));
    assert!(html.contains("<time data-ms=\"1700000000000\">"));
    assert!(html.contains("id=\"clear-history\""));
    assert!(html.contains("Limpar histórico"));
    assert!(!html.contains("disabled>Limpar histórico</button>"));
    assert!(!html.contains("Nenhuma página no histórico."));

    // Newest-first order is preserved as given.
    let first = html.find("Exemplo").unwrap();
    let second = html.find("Outro").unwrap();
    assert!(first < second);
}

#[test]
fn history_page_single_item_count() {
    let mut data = Data::default();
    data.history = vec![history_row("Um", "https://one.test", 5)];
    let html = render(Page::History, &data);
    assert!(html.contains("1 item"));
    assert!(!html.contains("1 itens"));
}

// 9. Start page

#[test]
fn start_page_limits_recent_to_eight() {
    let mut data = Data::default();
    data.history = (0..10)
        .map(|i| {
            history_row(
                &format!("RecenteX{i}"),
                &format!("https://site{i}.test/"),
                1_700_000_000_000 + i as u64,
            )
        })
        .collect();
    let html = render(Page::Start, &data);
    for i in 0..8 {
        assert!(html.contains(&format!("RecenteX{i}")), "missing recent {i}");
    }
    assert!(!html.contains("RecenteX8"));
    assert!(!html.contains("RecenteX9"));
    assert!(!html.contains("Nenhuma página recente."));
    // The recent items are external links in a new tab.
    assert!(html.contains(
        "href=\"https://site0.test/\" target=\"_blank\" rel=\"noopener noreferrer\">RecenteX0</a>"
    ));
    assert!(html.contains("data-ms=\"1700000000000\""));
}

#[test]
fn start_page_empty_recent_and_search_form() {
    let html = render(Page::Start, &Data::default());
    assert!(html.contains("Nenhuma página recente."));
    assert!(html.contains("id=\"search-form\""));
    assert!(html.contains("id=\"q\""));
    assert!(html.contains("autocomplete=\"off\""));
    assert!(html.contains("spellcheck=\"false\""));
    assert!(html.contains("aria-label=\"Pesquisar ou digitar endereço\""));
    assert!(html.contains("action:\"search\""));
    assert!(html.contains("Navegador com Tor sob demanda"));
    assert!(html.contains("class=\"hero-brand\">oni</h1>"));

    // Shortcuts grid and its descriptions.
    for (href, title) in [
        ("oni://configuracoes", "Configurações"),
        ("oni://history", "Histórico"),
        ("oni://downloads", "Downloads"),
        ("oni://adblock", "Adblock"),
        ("oni://tor", "Motor Tor"),
        ("oni://leak", "Diagnóstico de vazamento"),
        ("oni://version", "Versão"),
        ("oni://licenses", "Licenças"),
    ] {
        assert!(html.contains(&format!("href=\"{href}\"")), "missing shortcut {href}");
        assert!(html.contains(&format!("class=\"shortcut-title\">{title}</span>")));
    }
}

#[test]
fn start_page_chips_reflect_state() {
    // Default: Tor off, no proxy, all protections on.
    let html = render(Page::Start, &Data::default());
    assert!(html.contains(">Tor: Desligado</span>"));
    assert!(html.contains(">Proxy local ativo</span>") == false);
    assert!(html.contains(">QUIC bloqueado</span>"));
    assert!(html.contains(">WebRTC restrito</span>"));
    assert!(html.contains(">Permissões de dispositivo negadas</span>"));

    // Starting with proxy and protections off.
    let mut data = Data::default();
    data.tor_state = TorStateView::Starting { percent: 7 };
    data.proxy_port = Some(9050);
    data.disable_quic = false;
    data.disable_webrtc = false;
    data.deny_device_permissions = false;
    let html = render(Page::Start, &data);
    assert!(html.contains(">Tor: Conectando 7%</span>"));
    assert!(html.contains(">Proxy local ativo</span>"));
    assert!(html.contains(">QUIC bloqueado</span>") == false);
    assert!(html.contains(">WebRTC restrito</span>") == false);
    assert!(html.contains(">Permissões de dispositivo negadas</span>") == false);

    // Ready and Error.
    let mut data = Data::default();
    data.tor_state = TorStateView::Ready;
    assert!(render(Page::Start, &data).contains(">Tor: Ativo</span>"));
    data.tor_state = TorStateView::Error("x".to_string());
    assert!(render(Page::Start, &data).contains(">Tor: Erro</span>"));
}

// 10. Downloads page

#[test]
fn downloads_page_empty_state() {
    let html = render(Page::Downloads, &Data::default());
    assert!(html.contains("Nenhum download registrado nesta sessão."));
}

#[test]
fn downloads_page_lists_items_and_sanitizes_urls() {
    let mut data = Data::default();
    data.downloads = vec![
        download_row(
            "oni-setup.exe",
            "https://example.com/oni-setup.exe",
            "Concluído",
            Some("C:\\Users\\oni\\Downloads\\oni-setup.exe"),
        ),
        download_row(
            "solto.bin",
            "javascript:alert(1)",
            "Em andamento",
            None,
        ),
        download_row("sem-href.zip", "data:application/zip;base64,AAAA", "Falhou", None),
    ];
    let html = render(Page::Downloads, &data);
    assert!(html.contains("oni-setup.exe"));
    assert!(html.contains("Concluído"));
    assert!(html.contains("C:\\Users\\oni\\Downloads\\oni-setup.exe"));
    assert!(html.contains("Em andamento"));
    assert!(html.contains("Falhou"));
    assert!(html.contains("solto.bin"));
    assert!(html.contains("sem-href.zip"));
    assert!(html.contains(
        "href=\"https://example.com/oni-setup.exe\" target=\"_blank\" rel=\"noopener noreferrer\""
    ));
    assert!(html.contains("javascript:alert(1)"));
    assert!(html.contains("data:application/zip;base64,AAAA"));
    let lower = html.to_ascii_lowercase();
    assert!(!lower.contains("href=\"javascript:"));
    assert!(!lower.contains("href=\"data:"));
    assert!(!html.contains("Nenhum download registrado nesta sessão."));
}

#[test]
fn render_url_fallback_and_version_details() {
    let mut data = Data::default();
    data.version = "2.3.4".to_string();
    data.proxy_port = Some(1080);
    let html = render(Page::Version, &data);
    assert!(html.contains(">oni</p>"));
    assert!(html.contains("versão 2.3.4"));
    assert!(html.contains("navegador com Tor sob demanda"));
    assert!(html.contains("WebView2 (Chromium) — runtime do sistema"));
    assert!(html.contains("Arti 0.49 embutido (sob demanda)"));
    assert!(html.contains("<code>socks5://127.0.0.1:1080</code>"));
    assert!(html.contains("oni-policy, oni-store, oni-config, oni-about, oni-netd"));
    assert!(html.contains("código fechado; componentes de terceiros em"));
    assert!(html.contains("href=\"oni://licenses\">Licenças</a>"));

    data.proxy_port = None;
    let html = render(Page::Version, &data);
    assert!(html.contains("<tr><th scope=\"row\">Proxy local</th><td>inativo</td></tr>"));
}

#[test]
fn licenses_page_has_components_and_licenses() {
    let html = render(Page::Licenses, &Data::default());
    for needle in [
        "oni",
        "Proprietário — código fechado, todos os direitos reservados.",
        "Rust standard library",
        "MIT OR Apache-2.0",
        "tao",
        "wry",
        "Apache-2.0 OR MIT",
        "Arti e crates Tor",
        "WebView2 Runtime",
        "Microsoft — sujeito aos termos do próprio runtime",
    ] {
        assert!(html.contains(needle), "licenses missing {needle:?}");
    }
    assert!(html.contains("target=\"_blank\" rel=\"noopener noreferrer\""));
}

// 11. Query preservation, error page, permissions page, history filter

#[test]
fn error_query_is_preserved_and_dropped_for_other_pages() {
    let raw = "oni://error?url=https%3A%2F%2Fexample.com%2Fa%3Fb%3D1&reason=dns&code=13";
    assert_eq!(parse_oni_url(raw), Some(Page::Error));
    assert_eq!(parse_internal_input(raw).as_deref(), Some(raw));
    assert_eq!(
        canonicalize("http://oni.error?url=https%3A%2F%2Fexample.com%2Fa%3Fb%3D1&reason=dns&code=13")
            .as_deref(),
        Some(raw)
    );
    assert_eq!(
        to_workaround_url(raw).as_deref(),
        Some("http://oni.error?url=https%3A%2F%2Fexample.com%2Fa%3Fb%3D1&reason=dns&code=13")
    );
    assert_eq!(canonicalize(raw).as_deref(), Some(raw));
    // Empty or absent query stays bare.
    assert_eq!(parse_internal_input("oni://error").as_deref(), Some("oni://error"));
    assert_eq!(
        parse_internal_input("oni://error#frag").as_deref(),
        Some("oni://error")
    );
    assert_eq!(
        to_workaround_url("oni://error").as_deref(),
        Some("http://oni.error")
    );
    // Other pages drop queries as before.
    assert_eq!(canonicalize("http://oni.tor?x=1").as_deref(), Some("oni://tor"));
    assert_eq!(
        to_workaround_url("oni://permissoes?x=1").as_deref(),
        Some("http://oni.permissoes")
    );
    assert_eq!(
        canonicalize("oni://error/?url=x").as_deref(),
        Some("oni://error?url=x")
    );
}

#[test]
fn error_page_renders_reason_retry_link_and_display_url() {
    let url = "oni://error?url=https%3A%2F%2Fexample.com%2Fmissing%3Fx%3D1%26y%3D2&reason=dns&code=13";
    let html = render_for_url(url, &Data::default());
    assert!(html.contains("Endereço não encontrado"));
    assert!(html.contains("<p class=\"code\">13</p>"));
    assert!(html.contains("https://example.com/missing?x=1&amp;y=2"));
    assert!(html.contains(
        "href=\"https://example.com/missing?x=1&amp;y=2\" target=\"_blank\" rel=\"noopener noreferrer\">Tentar novamente</a>"
    ));
    assert!(html.contains("href=\"oni://start\""));
    assert!(html.contains("Ir para o Início"));
    assert_eq!(html.matches("aria-current=\"page\">").count(), 0);

    // Non-retryable target: no retry link, target still shown escaped.
    let bad = "oni://error?url=javascript%3Aalert(1)&reason=cert";
    let html = render_for_url(bad, &Data::default());
    assert!(html.contains("Certificado inválido"));
    assert!(html.contains("javascript:alert(1)"));
    assert!(!html.contains("Tentar novamente"));
    assert!(!html.contains("href=\"javascript:"));
    assert!(html.contains("<p class=\"code\">!</p>"));

    // Unknown reason falls back to generic.
    let other = "oni://error?reason=whatever";
    let html = render_for_url(other, &Data::default());
    assert!(html.contains("Erro de navegação"));
    assert!(html.contains("Ocorreu um erro ao carregar esta página."));
    assert!(html.contains("Sem conexão") == false);

    // Bare oni://error is the generic error page.
    let bare = render(Page::Error, &Data::default());
    assert!(bare.contains("Erro de navegação"));
    assert!(!bare.contains("Tentar novamente"));
}

#[test]
fn error_reason_slugs_and_texts() {
    for (slug, title) in [
        ("dns", "Endereço não encontrado"),
        ("connect", "Falha de conexão"),
        ("timeout", "Tempo esgotado"),
        ("cert", "Certificado inválido"),
        ("reset", "Conexão interrompida"),
        ("offline", "Sem conexão"),
        ("other", "Erro de navegação"),
        ("???", "Erro de navegação"),
    ] {
        let info = parse_error_info(Some(&format!("reason={slug}")));
        assert_eq!(info.reason.title(), title, "slug = {slug}");
    }
    assert_eq!(parse_error_info(None), ErrorInfo::default());
}

#[test]
fn permissions_page_empty_and_listed_rules() {
    let empty = render(Page::Permissions, &Data::default());
    assert!(empty.contains("Permissões de site"));
    assert!(empty.contains("0 regras"));
    assert!(empty.contains("Nenhuma regra de permissão salva."));
    assert!(empty.contains("id=\"perm-form\""));
    assert!(empty.contains("id=\"perm-host\""));
    assert!(empty.contains("id=\"perm-kind\""));
    assert!(empty.contains("id=\"perm-allowed\""));
    assert!(empty.contains("Salvar regra"));
    assert!(empty.contains("action: \"permissionSet\""));
    assert!(empty.contains("action: \"permissionClear\""));
    assert!(!empty.contains("data-perm-remove data-host="));

    let mut data = Data::default();
    data.permissions = vec![
        PermissionRow {
            host: "example.com".to_string(),
            kind: "microfone".to_string(),
            allowed: true,
        },
        PermissionRow {
            host: "outro.test".to_string(),
            kind: "localizacao".to_string(),
            allowed: false,
        },
    ];
    let html = render(Page::Permissions, &data);
    assert!(html.contains("2 regras"));
    assert!(html.contains(">example.com</span>"));
    assert!(html.contains("Microfone"));
    assert!(html.contains(">Permitido</span>"));
    assert!(html.contains(">outro.test</span>"));
    assert!(html.contains("Localização"));
    assert!(html.contains(">Negado</span>"));
    assert!(html.contains("data-perm-remove data-host=\"example.com\" data-kind=\"microfone\""));
    assert!(html.contains("data-perm-remove data-host=\"outro.test\" data-kind=\"localizacao\""));
    assert!(html.contains("href=\"oni://permissoes\" aria-current=\"page\">"));
    assert!(html.contains("aria-current=\"page\"") && html.contains("href=\"oni://permissoes\""));
    assert!(!html.contains("Nenhuma regra de permissão salva."));
    // Known kinds are offered in the form.
    for (key, _) in crate::pages::PERMISSION_KINDS {
        assert!(html.contains(&format!("<option value=\"{key}\">")), "missing kind {key}");
    }
}

#[test]
fn adblock_page_empty_and_disabled_states() {
    let data = Data::default();
    assert!(data.adblock_enabled);
    assert_eq!(data.adblock_stats, AdblockStatsView::default());
    let html = render(Page::Adblock, &data);
    assert!(html.contains("<h1>Adblock</h1>"));
    assert!(html.contains(">Ativo</span>"));
    assert!(html.contains("id=\"adblock-toggle\" checked>"));
    assert!(html.contains("id=\"adblock-allow-form\""));
    assert!(html.contains("id=\"adblock-allow-host\""));
    assert!(html.contains("data-oni-action=\"adblockUpdate\">Atualizar listas via Tor</button>"));
    assert!(html.contains("data-oni-action=\"adblockReset\">Zerar contador</button>"));
    assert!(html.contains("Nenhuma requisição bloqueada ainda."));
    assert!(html.contains("Nenhum bloqueio registrado."));
    assert!(html.contains("Nenhum site na allowlist."));
    assert!(html.contains("Store de listas indisponível."));
    assert!(html.contains("<span class=\"stat-value\">0</span><span class=\"stat-label\">Bloqueados</span>"));
    assert!(html.contains("action: \"adblockAllow\""));
    assert!(html.contains("action: \"adblockRemove\""));
    assert!(html.contains("action: \"adblockToggle\""));
    assert!(html.contains("action: \"adblockSourceToggle\""));
    assert!(html.contains("action:\"adblockReset\""));
    assert!(html.contains("action:\"adblockUpdate\""));
    assert!(html.contains("data-adblock-remove data-host=") == false);
    assert!(!html.contains("data-adblock-source data-id="));
    assert!(!html.contains("<span class=\"badge badge-err\">"));

    let mut off = Data::default();
    off.adblock_enabled = false;
    let html = render(Page::Adblock, &off);
    assert!(html.contains(">Desligado</span>"));
    assert!(html.contains("id=\"adblock-toggle\">"));
    assert!(!html.contains("id=\"adblock-toggle\" checked>"));
}

#[test]
fn adblock_page_populated_state() {
    let mut data = Data::default();
    data.adblock_stats = AdblockStatsView {
        blocked_total: 42,
        allowed_exceptions: 3,
        rules_total: 1234,
        cosmetic_skipped: 56,
        invalid_skipped: 7,
        by_host: vec![
            AdblockHostRow {
                host: "doubleclick.net".to_string(),
                blocked: 30,
            },
            AdblockHostRow {
                host: "google-analytics.com".to_string(),
                blocked: 12,
            },
        ],
        last_blocked: Some(AdblockBlockedView {
            url: "https://doubleclick.net/ad.js".to_string(),
            rule: "||doubleclick.net^".to_string(),
            at_ms: 1_700_000_000_000,
        }),
    };
    data.adblock_allowlist = vec!["example.com".to_string()];
    data.adblock_sources = vec![
        AdblockSourceRow {
            id: "ublock-filters".to_string(),
            name: "uBlock Origin filters".to_string(),
            url: "https://example.test/filters.txt".to_string(),
            enabled: true,
            last_updated_ms: Some(1_700_000_000_000),
            last_status: Some("ok".to_string()),
        },
        AdblockSourceRow {
            id: "easylist".to_string(),
            name: "EasyList".to_string(),
            url: "https://example.test/easylist.txt".to_string(),
            enabled: false,
            last_updated_ms: None,
            last_status: Some("erro: tempo esgotado".to_string()),
        },
    ];
    data.adblock_update_status = Some("1 lista(s) atualizada(s) via Tor".to_string());
    data.adblock_update_ok = Some(true);
    data.adblock_last_error = Some("falha ao carregar lista(s): easylist: corrompida".to_string());

    let html = render(Page::Adblock, &data);
    assert!(html.contains("<span class=\"stat-value\">42</span><span class=\"stat-label\">Bloqueados</span>"));
    assert!(html.contains("<span class=\"stat-value\">3</span><span class=\"stat-label\">Exceções</span>"));
    assert!(html.contains("<span class=\"stat-value\">1234</span><span class=\"stat-label\">Regras carregadas</span>"));
    assert!(html.contains("<span class=\"stat-value\">56</span><span class=\"stat-label\">Cosméticos ignorados</span>"));
    assert!(html.contains("<span class=\"stat-value\">7</span><span class=\"stat-label\">Inválidos ignorados</span>"));
    assert!(html.contains("<code>https://doubleclick.net/ad.js</code>"));
    assert!(html.contains("<code>||doubleclick.net^</code>"));
    assert!(html.contains("data-ms=\"1700000000000\""));
    assert!(html.contains("<tr><td><code>doubleclick.net</code></td><td class=\"count-cell\">30</td></tr>"));
    assert!(html.contains("<tr><td><code>google-analytics.com</code></td><td class=\"count-cell\">12</td></tr>"));
    assert!(html.contains("data-adblock-remove data-host=\"example.com\""));
    assert!(html.contains("id=\"src-ublock-filters\" data-adblock-source data-id=\"ublock-filters\" checked>"));
    assert!(html.contains("id=\"src-easylist\" data-adblock-source data-id=\"easylist\">"));
    assert!(html.contains("uBlock Origin filters"));
    assert!(html.contains("EasyList"));
    assert!(html.contains("status: <code>ok</code>"));
    assert!(html.contains("status: <code>erro: tempo esgotado</code>"));
    assert!(html.contains("Atualizada: <time data-ms=\"1700000000000\">—</time>"));
    assert!(html.contains("Atualizada: nunca"));
    assert!(html.contains("1 lista(s) atualizada(s) via Tor"));
    assert!(html.contains("falha ao carregar lista(s): easylist: corrompida"));
    assert!(!html.contains("Nenhuma requisição bloqueada ainda."));
    assert!(!html.contains("Nenhum bloqueio registrado."));
    assert!(!html.contains("Nenhum site na allowlist."));

    data.adblock_update_ok = Some(false);
    data.adblock_update_status = Some("0 atualizada(s), 1 com falha".to_string());
    let html = render(Page::Adblock, &data);
    assert!(html.contains("<span class=\"badge badge-err\">Atualização</span> 0 atualizada(s), 1 com falha"));
}

#[test]
fn adblock_canonical_urls_and_workaround() {
    assert_eq!(parse_oni_url("oni://adblock?x=1"), Some(Page::Adblock));
    assert_eq!(parse_internal_input("about:adblock").as_deref(), Some("oni://adblock"));
    assert_eq!(
        canonicalize("http://oni.adblock/anything").as_deref(),
        Some("oni://adblock")
    );
    assert_eq!(
        to_workaround_url("oni://adblock").as_deref(),
        Some("http://oni.adblock")
    );
    assert!(Page::NAV.contains(&Page::Adblock));
    assert!(Page::NAV.contains(&Page::Settings));
    let nav: Vec<Page> = Page::NAV.to_vec();
    assert_eq!(nav.len(), 10);
    assert_eq!(nav[0], Page::Start);
    assert_eq!(nav[7], Page::Settings);
    assert_eq!(nav[9], Page::Licenses);
}

#[test]
fn settings_page_has_real_privacy_toggles() {
    let data = Data::default();
    assert!(data.https_only && data.block_third_party_cookies && data.trim_referrer);
    let html = render(Page::Settings, &data);
    assert!(html.contains("<h1>Configurações</h1>"));
    assert!(html.contains("href=\"oni://configuracoes\" aria-current=\"page\">"));
    for (id, action) in [
        ("https-only", "setHttpsOnly"),
        ("block-third-party-cookies", "setBlockThirdPartyCookies"),
        ("trim-referrer", "setTrimReferrer"),
        ("disable-quic", "setDisableQuic"),
        ("disable-webrtc", "setDisableWebrtc"),
        ("deny-device-permissions", "setDenyDevicePermissions"),
    ] {
        assert!(
            html.contains(&format!(
                "<input type=\"checkbox\" id=\"{id}\" data-privacy-action=\"{action}\" checked>"
            )),
            "missing toggle {id}"
        );
    }
    assert!(html.contains("data-privacy-action"));
    assert!(html.contains("config.json"));
    assert!(html.contains("HTTPS-Only"));
    assert!(html.contains("Bloquear cookies de terceiros"));
    assert!(html.contains("Reduzir Referer"));

    let mut off = Data::default();
    off.https_only = false;
    off.block_third_party_cookies = false;
    off.trim_referrer = false;
    off.disable_quic = false;
    off.disable_webrtc = false;
    off.deny_device_permissions = false;
    let html = render(Page::Settings, &off);
    assert!(!html.contains("data-privacy-action=\"setHttpsOnly\" checked>"));
    assert!(!html.contains("data-privacy-action=\"setBlockThirdPartyCookies\" checked>"));
    assert!(!html.contains("data-privacy-action=\"setTrimReferrer\" checked>"));
    assert!(!html.contains("data-privacy-action=\"setDisableQuic\" checked>"));
    assert!(!html.contains("data-privacy-action=\"setDisableWebrtc\" checked>"));
    assert!(!html.contains("data-privacy-action=\"setDenyDevicePermissions\" checked>"));

    // Start page reflects the new protection chips.
    let on = render(Page::Start, &Data::default());
    assert!(on.contains(">HTTPS-Only</span>"));
    assert!(on.contains(">Cookies de terceiros bloqueados</span>"));
    assert!(on.contains(">Referer reduzido</span>"));
    let off_start = render(Page::Start, &off);
    assert!(!off_start.contains(">HTTPS-Only</span>"));
    assert!(!off_start.contains(">Cookies de terceiros bloqueados</span>"));
    assert!(!off_start.contains(">Referer reduzido</span>"));
}

#[test]
fn settings_page_has_data_management_controls() {
    let mut data = Data::default();
    assert_eq!(
        (
            data.retention_history_days,
            data.retention_captures_days,
            data.retention_reports_days
        ),
        (90, 30, 180)
    );
    data.findings_total = 4;
    data.findings_critico = 2;
    data.backup_exists = true;
    data.backup_size_bytes = 4096;
    data.data_status = Some("Backup criado: backups/oni-backup.oni".to_string());
    data.data_ok = Some(true);
    let html = render(Page::Settings, &data);
    for needle in [
        "id=\"retention-form\"",
        "id=\"retention-history\"",
        "value=\"90\"",
        "id=\"retention-captures\"",
        "value=\"30\"",
        "id=\"retention-reports\"",
        "value=\"180\"",
        "max=\"36500\"",
        "data-data-action=\"exportReports\"",
        "id=\"backup-form\"",
        "id=\"backup-password\"",
        "id=\"restore-backup\"",
        "id=\"wipe-data\"",
        "id=\"data-status\"",
        "Achados no vault: <strong>4</strong>",
        ">2</strong> CRITICO",
        "criado (4096 bytes em backups/oni-backup.oni)",
        "Backup criado: backups/oni-backup.oni",
        "Confirmar wipe?",
        "\"setRetention\"",
        "\"createBackup\"",
        "\"restoreBackup\"",
        "\"wipeData\"",
        "confirm: true",
        "não são apagados por retenção automática",
        "apenas por ação manual com confirmação",
    ] {
        assert!(html.contains(needle), "missing {needle}");
    }
    let empty = render(Page::Settings, &Data::default());
    assert!(empty.contains("nenhum backup criado ainda"));
    assert!(!empty.contains("id=\"data-status\""));

    let mut evil = Data::default();
    evil.data_status = Some("falha <script>alert(1)</script>".to_string());
    evil.data_ok = Some(false);
    let escaped = render(Page::Settings, &evil);
    assert!(!escaped.contains("<script>alert(1)</script>"));
    assert!(escaped.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(escaped.contains("style=\"color:#f87171\""));
}

#[test]
fn history_page_has_client_side_filter() {
    let mut data = Data::default();
    data.history = vec![
        history_row("Exemplo", "https://www.example.com/path/", 1_700_000_000_000),
        history_row("Outro", "http://outro.test/", 1_700_000_111_000),
    ];
    let html = render(Page::History, &data);
    assert!(html.contains("id=\"history-filter\""));
    assert!(html.contains("id=\"history-list\""));
    assert!(html.contains("id=\"history-no-match\""));
    assert!(html.contains("placeholder=\"Filtrar por título ou endereço\""));
    assert!(html.contains("data-filter=\"exemplo https://www.example.com/path/ example.com/path\""));
    assert!(html.contains("<li data-filter=\"outro http://outro.test/ outro.test\">"));
    assert!(html.contains("applyFilter"));
    assert!(html.contains("Nenhum item corresponde ao filtro."));

    let empty = render(Page::History, &Data::default());
    assert!(!empty.contains("id=\"history-filter\""));
    assert!(empty.contains("Nenhuma página no histórico."));
}
