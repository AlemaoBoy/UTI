//! Testes de integração do HTTPS-Only no `oni-netd`.
//!
//! Cobrem: redirecionamento 301 de HTTP puro na porta 80 para HTTPS sem
//! encaminhar a requisição ao upstream, toggle em runtime, porta não-80 e
//! `.onion` fora do redirecionamento, e bytes não-HTTP (TLS) passando intactos.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use oni_netd::proxy::{
    ATYP_DOMAIN, ATYP_IPV4, REP_SUCCEEDED, SOCKS_VERSION,
};
use oni_netd::{
    BoxStream, Netd, NetdBuilder, NetdHandle, TorEngine, TorState,
};

fn test_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "oni-netd-httpsonly-{}-{}",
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

fn wait_ready(handle: &NetdHandle, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        if handle.tor_state() == TorState::Ready {
            return;
        }
        assert!(Instant::now() < deadline, "timeout esperando TorState::Ready");
        thread::sleep(Duration::from_millis(10));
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

fn http_roundtrip(proxy_port: u16, host: &str, port: u16, request: &[u8]) -> String {
    let (mut stream, rep) = socks_connect(proxy_port, host, port);
    assert_eq!(rep, REP_SUCCEEDED);
    stream.write_all(request).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    String::from_utf8_lossy(&response).into_owned()
}

#[test]
fn https_only_redirects_port_80_and_toggles_at_runtime() {
    let dir = test_dir("redirect");
    let http = spawn_http("plain-ok");
    let state = Arc::new(Mutex::new(FakeState::default()));
    let engine = FakeEngine::new(state.clone(), Some(("127.0.0.1".to_string(), http.port)));

    let netd = Netd::start(
        NetdBuilder::new(&dir)
            .route_clearnet_via_tor(true)
            .https_only(true)
            .engine_factory(fake_factory(engine)),
    )
    .expect("sobe netd");
    let handle = netd.handle();
    assert!(handle.https_only());
    handle.start_tor();
    wait_ready(&handle, Duration::from_secs(3));

    // HTTP puro na porta 80: 301 para HTTPS, nada chega ao upstream.
    let text = http_roundtrip(
        handle.socks_port(),
        "example.com",
        80,
        b"GET /path/page?x=1 HTTP/1.1\r\nHost: example.com\r\n\r\n",
    );
    assert!(
        text.starts_with("HTTP/1.1 301 Moved Permanently\r\n"),
        "resposta: {text:?}"
    );
    assert!(
        text.contains("Location: https://example.com/path/page?x=1\r\n"),
        "resposta: {text:?}"
    );
    assert_eq!(http.requests.load(Ordering::SeqCst), 0);

    // Forma absoluta com :80 explícito também normaliza a Location.
    let text = http_roundtrip(
        handle.socks_port(),
        "example.com",
        80,
        b"GET http://example.com:80/abs HTTP/1.1\r\nHost: example.com\r\n\r\n",
    );
    assert!(
        text.contains("Location: https://example.com/abs\r\n"),
        "resposta: {text:?}"
    );
    assert_eq!(http.requests.load(Ordering::SeqCst), 0);

    // Porta diferente de 80 não é redirecionada.
    let text = http_roundtrip(
        handle.socks_port(),
        "example.com",
        8080,
        b"GET /alt HTTP/1.1\r\nHost: example.com\r\n\r\n",
    );
    assert!(text.starts_with("HTTP/1.1 200 OK"), "resposta: {text:?}");
    assert!(text.ends_with("plain-ok"));
    assert_eq!(http.requests.load(Ordering::SeqCst), 1);

    // `.onion` fica fora do HTTPS-Only (HTTP puro passa).
    let text = http_roundtrip(
        handle.socks_port(),
        "abcdef.onion",
        80,
        b"GET / HTTP/1.1\r\nHost: abcdef.onion\r\n\r\n",
    );
    assert!(text.starts_with("HTTP/1.1 200 OK"), "resposta: {text:?}");
    assert_eq!(http.requests.load(Ordering::SeqCst), 2);

    // Desligar em runtime: HTTP puro passa.
    handle.set_https_only(false);
    assert!(!handle.https_only());
    let text = http_roundtrip(
        handle.socks_port(),
        "example.com",
        80,
        b"GET /plain HTTP/1.1\r\nHost: example.com\r\n\r\n",
    );
    assert!(text.starts_with("HTTP/1.1 200 OK"), "resposta: {text:?}");
    assert_eq!(http.requests.load(Ordering::SeqCst), 3);

    // Religar em runtime: volta a redirecionar.
    handle.set_https_only(true);
    let text = http_roundtrip(
        handle.socks_port(),
        "example.com",
        80,
        b"GET /again HTTP/1.1\r\nHost: example.com\r\n\r\n",
    );
    assert!(text.starts_with("HTTP/1.1 301 Moved Permanently"), "resposta: {text:?}");
    assert!(text.contains("Location: https://example.com/again\r\n"));
    assert_eq!(http.requests.load(Ordering::SeqCst), 3);

    drop(netd);
    cleanup(&dir);
}

#[test]
fn https_only_leaves_tls_like_bytes_untouched_on_port_80() {
    let dir = test_dir("tls");
    let echo = spawn_echo();
    let state = Arc::new(Mutex::new(FakeState::default()));
    let engine = FakeEngine::new(state.clone(), Some(("127.0.0.1".to_string(), echo.port)));

    let netd = Netd::start(
        NetdBuilder::new(&dir)
            .route_clearnet_via_tor(true)
            .https_only(true)
            .engine_factory(fake_factory(engine)),
    )
    .expect("sobe netd");
    let handle = netd.handle();
    handle.start_tor();
    wait_ready(&handle, Duration::from_secs(3));

    // ClientHello falso (0x16 0x03 0x01) na porta 80 não é HTTP: passa direto.
    let (mut stream, rep) = socks_connect(handle.socks_port(), "example.com", 80);
    assert_eq!(rep, REP_SUCCEEDED);
    let hello = [0x16u8, 0x03, 0x01, 0x00, 0x2a, 0xde, 0xad, 0xbe, 0xef];
    stream.write_all(&hello).unwrap();
    let mut echoed = [0u8; 9];
    stream.read_exact(&mut echoed).unwrap();
    assert_eq!(echoed, hello);
    assert_eq!(echo.accepted.load(Ordering::SeqCst), 1);

    drop(netd);
    cleanup(&dir);
}
