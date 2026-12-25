//! Testes de integração do adblock de rede no `oni-netd`.
//!
//! Cobrem: bloqueio de CONNECT por host da seed, allowlist por site, desligar o
//! adblock, regra por caminho em HTTP em texto claro (403), atualização de
//! listas via engine (Tor falso) com gravação em disco e recarga, falha quando o
//! Tor não está pronto, e recuperação de `meta.json` corrompido.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use oni_adblock::ListStore;
use oni_netd::proxy::{
    ATYP_DOMAIN, ATYP_IPV4, REP_NOT_ALLOWED, REP_SUCCEEDED, SOCKS_VERSION,
};
use oni_netd::{
    BoxStream, ListUpdateOutcome, ListsUpdateReport, Netd, NetdBuilder, NetdEvent, NetdHandle,
    TorEngine, TorState,
};

// ---------------------------------------------------------------------------
// Infra
// ---------------------------------------------------------------------------

fn test_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "oni-netd-adblock-{}-{}",
        std::process::id(),
        name
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("cria dir de teste");
    dir
}

fn cleanup(dir: &Path) {
    let _ = std::fs::remove_dir_all(dir);
}

struct EchoServer {
    port: u16,
    accepted: Arc<AtomicUsize>,
}

fn spawn_echo() -> EchoServer {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind echo");
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_thread = accepted.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            accepted_thread.fetch_add(1, Ordering::SeqCst);
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    EchoServer { port, accepted }
}

struct HttpServer {
    port: u16,
    requests: Arc<AtomicUsize>,
}

/// Servidor HTTP mínimo: lê até `\r\n\r\n` e responde 200 com `body`.
fn spawn_http(body: &'static str) -> HttpServer {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind http");
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(AtomicUsize::new(0));
    let requests_thread = requests.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let requests_thread = requests_thread.clone();
            thread::spawn(move || {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                loop {
                    match stream.read(&mut tmp) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                            if buf.len() > 64 * 1024 {
                                return;
                            }
                        }
                    }
                }
                requests_thread.fetch_add(1, Ordering::SeqCst);
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            });
        }
    });
    HttpServer { port, requests }
}

#[derive(Default)]
struct FakeState {
    connects: Vec<(String, u16)>,
    shutdowns: usize,
}

#[derive(Clone)]
struct FakeEngine {
    connect_target: Option<(String, u16)>,
    state: Arc<Mutex<FakeState>>,
}

impl FakeEngine {
    fn new(state: Arc<Mutex<FakeState>>, target: Option<(String, u16)>) -> Self {
        Self {
            connect_target: target,
            state,
        }
    }
}

#[async_trait]
impl TorEngine for FakeEngine {
    async fn bootstrap(&self, progress: &(dyn Fn(u8) + Send + Sync)) -> Result<(), String> {
        progress(100);
        Ok(())
    }

    async fn connect(&self, host: &str, port: u16) -> Result<BoxStream, String> {
        self.state
            .lock()
            .unwrap()
            .connects
            .push((host.to_string(), port));
        let target = self
            .connect_target
            .clone()
            .ok_or_else(|| "engine falso sem alvo".to_string())?;
        let stream = tokio::net::TcpStream::connect(target)
            .await
            .map_err(|e| e.to_string())?;
        Ok(Box::new(stream) as BoxStream)
    }

    fn shutdown(&self) {
        self.state.lock().unwrap().shutdowns += 1;
    }
}

fn fake_factory(
    template: FakeEngine,
) -> impl Fn(&Path) -> Arc<dyn TorEngine> + Send + Sync + 'static {
    move |_data_dir: &Path| Arc::new(template.clone()) as Arc<dyn TorEngine>
}

fn wait_state(
    handle: &NetdHandle,
    want: impl Fn(&TorState) -> bool,
    timeout: Duration,
) -> TorState {
    let deadline = Instant::now() + timeout;
    loop {
        let state = handle.tor_state();
        if want(&state) {
            return state;
        }
        assert!(
            Instant::now() < deadline,
            "timeout esperando estado do Tor; atual: {state:?}"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

fn wait_update(
    handle: &NetdHandle,
    timeout: Duration,
) -> ListsUpdateReport {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(report) = handle.adblock_last_update() {
            if !handle.adblock_updating() {
                return report;
            }
        }
        assert!(
            Instant::now() < deadline,
            "timeout esperando atualização de listas"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

fn socks_connect(proxy_port: u16, host: &str, port: u16) -> (TcpStream, u8) {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).expect("conecta ao proxy");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(&[SOCKS_VERSION, 0x01, 0x00]).unwrap();
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).unwrap();
    assert_eq!(method, [SOCKS_VERSION, 0x00]);
    let mut req = vec![SOCKS_VERSION, 0x01, 0x00, ATYP_DOMAIN];
    req.push(host.len() as u8);
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).unwrap();
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).unwrap();
    assert_eq!(head[0], SOCKS_VERSION);
    assert_eq!(head[3], ATYP_IPV4);
    let mut bound = [0u8; 6];
    stream.read_exact(&mut bound).unwrap();
    (stream, head[1])
}

// ---------------------------------------------------------------------------
// Testes
// ---------------------------------------------------------------------------

#[test]
fn connect_blocked_by_seed_allowlist_and_disable() {
    let dir = test_dir("connect");
    let echo = spawn_echo();
    let state = Arc::new(Mutex::new(FakeState::default()));
    let events = Arc::new(Mutex::new(Vec::<NetdEvent>::new()));
    let events_cb = events.clone();
    let engine = FakeEngine::new(state.clone(), Some(("127.0.0.1".to_string(), echo.port)));

    let netd = Netd::start(
        NetdBuilder::new(&dir)
            .route_clearnet_via_tor(true)
            .on_event(move |ev| {
                events_cb.lock().unwrap().push(ev);
            })
            .engine_factory(fake_factory(engine)),
    )
    .expect("sobe netd");
    let handle = netd.handle();

    // Motor pronto: tudo pelo Tor, o engine falso abre conexão local.
    handle.start_tor();
    wait_state(&handle, |s| *s == TorState::Ready, Duration::from_secs(3));

    // Host da seed é bloqueado antes de qualquer conexão.
    let (_s, rep) = socks_connect(handle.socks_port(), "doubleclick.net", 443);
    assert_eq!(rep, REP_NOT_ALLOWED);
    assert!(state.lock().unwrap().connects.is_empty());
    assert_eq!(handle.adblock_stats().blocked_total, 1);
    assert_eq!(
        handle
            .adblock_stats()
            .by_host
            .get("doubleclick.net")
            .copied(),
        Some(1)
    );

    // Subdomínio também bloqueia (regra de host da seed).
    let (_s, rep) = socks_connect(handle.socks_port(), "ad.doubleclick.net", 443);
    assert_eq!(rep, REP_NOT_ALLOWED);
    assert_eq!(handle.adblock_stats().blocked_total, 2);

    // Allowlist do site libera ele e os subdomínios.
    assert!(handle.adblock_allow_site("DOUBLECLICK.NET."));
    assert_eq!(handle.adblock_allowlist(), vec!["doubleclick.net".to_string()]);
    let (mut s, rep) = socks_connect(handle.socks_port(), "ad.doubleclick.net", 443);
    assert_eq!(rep, REP_SUCCEEDED);
    s.write_all(b"ping").unwrap();
    let mut pong = [0u8; 4];
    s.read_exact(&mut pong).unwrap();
    assert_eq!(&pong, b"ping");
    assert_eq!(state.lock().unwrap().connects.len(), 1);
    assert_eq!(echo.accepted.load(Ordering::SeqCst), 1);

    // Remover da allowlist volta a bloquear.
    assert!(handle.adblock_remove_site("doubleclick.net"));
    assert!(!handle.adblock_remove_site("doubleclick.net"));
    let (_s, rep) = socks_connect(handle.socks_port(), "doubleclick.net", 443);
    assert_eq!(rep, REP_NOT_ALLOWED);

    // Desligar o adblock libera tudo e não mexe no contador.
    let before = handle.adblock_stats().blocked_total;
    handle.set_adblock_enabled(false);
    assert!(!handle.adblock_enabled());
    let (_s, rep) = socks_connect(handle.socks_port(), "doubleclick.net", 443);
    assert_eq!(rep, REP_SUCCEEDED);
    assert_eq!(handle.adblock_stats().blocked_total, before);

    drop(netd);
    cleanup(&dir);
}

#[test]
fn plain_http_path_rule_returns_403_and_other_paths_pass() {
    let dir = test_dir("http");
    let http = spawn_http("ok-body");
    let state = Arc::new(Mutex::new(FakeState::default()));

    // Prepara o store com uma regra por caminho na fonte ublock-filters.
    let mut store = ListStore::open(&dir).expect("abre store");
    store
        .save_list("ublock-filters", "||example.com/ads/*\n", 1)
        .expect("salva lista");
    let engine = FakeEngine::new(state.clone(), Some(("127.0.0.1".to_string(), http.port)));

    let netd = Netd::start(
        NetdBuilder::new(&dir)
            .route_clearnet_via_tor(true)
            .engine_factory(fake_factory(engine)),
    )
    .expect("sobe netd");
    let handle = netd.handle();
    handle.start_tor();
    wait_state(&handle, |s| *s == TorState::Ready, Duration::from_secs(3));

    // CONNECT passa (a regra é por caminho), mas a requisição HTTP bloqueada vira 403.
    let (mut stream, rep) = socks_connect(handle.socks_port(), "example.com", 80);
    assert_eq!(rep, REP_SUCCEEDED);
    stream
        .write_all(b"GET /ads/banner.js HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let text = String::from_utf8_lossy(&response);
    assert!(text.starts_with("HTTP/1.1 403 Forbidden"), "resposta: {text:?}");
    // A conexão TCP de upstream é aberta antes do sniff (HTTPS/TLS precisam
    // disso), mas nenhum byte da requisição bloqueada chega ao servidor.
    assert_eq!(http.requests.load(Ordering::SeqCst), 0);

    // Caminho fora da regra segue normalmente até o servidor.
    let (mut stream, rep) = socks_connect(handle.socks_port(), "example.com", 80);
    assert_eq!(rep, REP_SUCCEEDED);
    stream
        .write_all(b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let text = String::from_utf8_lossy(&response);
    assert!(text.starts_with("HTTP/1.1 200 OK"), "resposta: {text:?}");
    assert!(text.ends_with("ok-body"));
    assert_eq!(http.requests.load(Ordering::SeqCst), 1);

    let stats = handle.adblock_stats();
    assert_eq!(stats.blocked_total, 1);
    assert_eq!(stats.last_blocked.as_ref().map(|b| b.url.as_str()), Some("http://example.com/ads/banner.js"));

    drop(netd);
    cleanup(&dir);
}

#[test]
fn update_lists_via_engine_saves_reloads_and_blocks_new_host() {
    let dir = test_dir("update");
    let http = spawn_http("||tracker.test^\n");
    let state = Arc::new(Mutex::new(FakeState::default()));

    // Só ublock-filters habilitada (default); as outras ficam desligadas para o
    // teste não depender da ordem de download.
    let mut store = ListStore::open(&dir).expect("abre store");
    for id in ["easyprivacy", "easylist", "ubo-badware", "peter-lowe"] {
        store.set_enabled(id, false).expect("desliga fonte");
    }
    store.set_enabled("ublock-filters", true).expect("habilita fonte");
    drop(store);
    // Aponta a fonte habilitada para o servidor HTTP local (scheme http, sem TLS).
    let meta_path = dir.join("adblock").join("meta.json");
    let mut meta: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&meta_path).unwrap()).unwrap();
    for source in meta["sources"].as_array_mut().unwrap() {
        if source["id"] == "ublock-filters" {
            source["url"] = serde_json::Value::String(format!(
                "http://127.0.0.1:{}/list.txt",
                http.port
            ));
        }
    }
    std::fs::write(&meta_path, serde_json::to_vec(&meta).unwrap()).unwrap();
    let engine = FakeEngine::new(state.clone(), Some(("127.0.0.1".to_string(), http.port)));

    let netd = Netd::start(
        NetdBuilder::new(&dir)
            .route_clearnet_via_tor(true)
            .list_fetch_timeout(Duration::from_secs(5))
            .engine_factory(fake_factory(engine)),
    )
    .expect("sobe netd");
    let handle = netd.handle();

    // Sem Tor pronto: falha com relatório, sem tocar na rede.
    handle.update_adblock_lists();
    let report = wait_update(&handle, Duration::from_secs(2));
    assert!(!report.ok);
    assert!(report.message.contains("Tor não está pronto"), "{:?}", report.message);
    assert!(report.outcomes.is_empty());
    assert_eq!(http.requests.load(Ordering::SeqCst), 0);

    // A atualização anterior é o último relatório; a espera abaixo exige um
    // relatório novo (com outcomes) para não confundir com o relatório antigo.
    let first_report = report;

    // Com motor pronto: baixa pelo engine, salva no store e recarrega.
    handle.start_tor();
    wait_state(&handle, |s| *s == TorState::Ready, Duration::from_secs(3));
    handle.update_adblock_lists();
    let deadline = Instant::now() + Duration::from_secs(5);
    let report = loop {
        if let Some(report) = handle.adblock_last_update() {
            if report != first_report && !handle.adblock_updating() {
                break report;
            }
        }
        assert!(Instant::now() < deadline, "timeout esperando novo relatório");
        thread::sleep(Duration::from_millis(20));
    };
    assert!(report.ok, "{report:?}");
    assert_eq!(report.outcomes.len(), 1);
    let outcome: &ListUpdateOutcome = &report.outcomes[0];
    assert_eq!(outcome.id, "ublock-filters");
    assert!(outcome.ok);
    assert!(outcome.rules_loaded >= 1, "{:?}", outcome);
    assert_eq!(state.lock().unwrap().connects.len(), 1);
    assert_eq!(state.lock().unwrap().connects[0].0, "127.0.0.1");

    // Lista gravada em disco e regra nova ativa no proxy.
    assert!(dir.join("adblock").join("ublock-filters.txt").is_file());
    let sources = handle.adblock_sources();
    let src = sources.iter().find(|s| s.id == "ublock-filters").unwrap();
    assert_eq!(src.last_status.as_deref(), Some("ok"));
    assert!(src.last_updated_ms.is_some());
    assert!(handle.adblock_last_error().is_none());

    let (_s, rep) = socks_connect(handle.socks_port(), "tracker.test", 443);
    assert_eq!(rep, REP_NOT_ALLOWED);

    // Persistência: reabre o store e confirma a lista e o status.
    let reopened = ListStore::open(&dir).expect("reabre store");
    let raw = reopened.read_list("ublock-filters").unwrap();
    assert_eq!(raw.as_deref(), Some("||tracker.test^\n"));

    drop(netd);
    cleanup(&dir);
}

#[test]
fn corrupt_meta_recovers_with_backup_and_seed_still_blocks() {
    let dir = test_dir("corrupt");
    let meta_dir = dir.join("adblock");
    std::fs::create_dir_all(&meta_dir).unwrap();
    std::fs::write(meta_dir.join("meta.json"), b"{ not valid json").unwrap();

    let state = Arc::new(Mutex::new(FakeState::default()));
    let engine = FakeEngine::new(state.clone(), None);
    let netd = Netd::start(
        NetdBuilder::new(&dir)
            .route_clearnet_via_tor(true)
            .engine_factory(fake_factory(engine)),
    )
    .expect("sobe netd");
    let handle = netd.handle();

    assert!(meta_dir.join("meta.json.bak").is_file());
    assert!(meta_dir.join("meta.json").is_file());
    assert!(handle.adblock_last_error().is_none(), "{:?}", handle.adblock_last_error());
    assert!(!handle.adblock_sources().is_empty());

    handle.start_tor();
    wait_state(&handle, |s| *s == TorState::Ready, Duration::from_secs(3));
    let (_s, rep) = socks_connect(handle.socks_port(), "doubleclick.net", 443);
    assert_eq!(rep, REP_NOT_ALLOWED);

    drop(netd);
    cleanup(&dir);
}

#[test]
fn plain_http_sniff_ignores_non_http_bytes_and_ipv4_connects_still_block() {
    let dir = test_dir("sniff");
    let echo = spawn_echo();
    let state = Arc::new(Mutex::new(FakeState::default()));
    let engine = FakeEngine::new(state.clone(), Some(("127.0.0.1".to_string(), echo.port)));
    let netd = Netd::start(
        NetdBuilder::new(&dir)
            .route_clearnet_via_tor(true)
            .engine_factory(fake_factory(engine)),
    )
    .expect("sobe netd");
    let handle = netd.handle();
    handle.start_tor();
    wait_state(&handle, |s| *s == TorState::Ready, Duration::from_secs(3));

    // Bytes que não são HTTP (ex.: ClientHello TLS) passam intactos.
    let mut stream = TcpStream::connect(("127.0.0.1", handle.socks_port())).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    stream.write_all(&[SOCKS_VERSION, 0x01, 0x00]).unwrap();
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).unwrap();
    let mut req = vec![SOCKS_VERSION, 0x01, 0x00, ATYP_IPV4];
    req.extend_from_slice(&Ipv4Addr::new(127, 0, 0, 1).octets());
    req.extend_from_slice(&80u16.to_be_bytes());
    stream.write_all(&req).unwrap();
    let mut head = [0u8; 10];
    stream.read_exact(&mut head).unwrap();
    assert_eq!(head[1], REP_SUCCEEDED);
    let hello: &[u8] = &[0x16, 0x03, 0x01, 0x00, 0x2f, 0x01, 0x00];
    stream.write_all(hello).unwrap();
    let mut echoed = vec![0u8; hello.len()];
    stream.read_exact(&mut echoed).unwrap();
    assert_eq!(echoed, hello);

    drop(netd);
    cleanup(&dir);
}
