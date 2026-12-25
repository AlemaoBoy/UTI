//! Testes de integraÃ§Ã£o do `oni-netd` com engine Tor falso e servidor echo local.
//!
//! Cobrem: negociaÃ§Ã£o SOCKS5 (somente no-auth, somente CONNECT), recusa de `.onion`
//! sem Tor, rota Tor para `.onion` e para "tudo pelo Tor", fail-closed de clearnet,
//! progresso/erro/retry do bootstrap, parada do motor e bloqueio de host nÃ£o-ASCII.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use oni_netd::proxy::{
    ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6, REP_ADDRESS_TYPE_NOT_SUPPORTED, REP_COMMAND_NOT_SUPPORTED,
    REP_GENERAL_FAILURE, REP_NOT_ALLOWED, REP_SUCCEEDED, SOCKS_VERSION,
};
use oni_netd::{
    BoxStream, Netd, NetdBuilder, NetdEvent, NetdHandle, TorEngine, TorState,
};

// ---------------------------------------------------------------------------
// Infra de teste
// ---------------------------------------------------------------------------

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

#[derive(Default)]
struct FakeState {
    connects: Vec<(String, u16)>,
    shutdowns: usize,
    bootstrap_calls: usize,
}

#[derive(Clone)]
struct FakeEngine {
    /// Alvo TCP local aberto por `connect`; `None` faz `connect` falhar.
    connect_target: Option<(String, u16)>,
    bootstrap_delay: Duration,
    fail_first: bool,
    progress: Vec<u8>,
    state: Arc<Mutex<FakeState>>,
}

impl FakeEngine {
    fn new(state: Arc<Mutex<FakeState>>) -> Self {
        Self {
            connect_target: None,
            bootstrap_delay: Duration::ZERO,
            fail_first: false,
            progress: Vec::new(),
            state,
        }
    }
}

#[async_trait]
impl TorEngine for FakeEngine {
    async fn bootstrap(&self, progress: &(dyn Fn(u8) + Send + Sync)) -> Result<(), String> {
        let call = {
            let mut st = self.state.lock().unwrap();
            st.bootstrap_calls += 1;
            st.bootstrap_calls
        };
        for percent in &self.progress {
            progress(*percent);
        }
        if !self.bootstrap_delay.is_zero() {
            tokio::time::sleep(self.bootstrap_delay).await;
        }
        if self.fail_first && call == 1 {
            return Err("falha simulada de bootstrap".to_string());
        }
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

fn greet(proxy_port: u16, methods: &[u8]) -> (TcpStream, [u8; 2]) {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).expect("conecta ao proxy");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut hello = vec![SOCKS_VERSION, methods.len() as u8];
    hello.extend_from_slice(methods);
    stream.write_all(&hello).unwrap();
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).unwrap();
    (stream, reply)
}

/// LÃª a resposta SOCKS5 do nosso servidor (sempre ATYP IPv4 + 6 bytes).
fn read_reply(stream: &mut TcpStream) -> u8 {
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).unwrap();
    assert_eq!(head[0], SOCKS_VERSION);
    assert_eq!(head[3], ATYP_IPV4);
    let mut bound = [0u8; 6];
    stream.read_exact(&mut bound).unwrap();
    head[1]
}

fn request_bytes(atyp: u8, host: &str, port: u16) -> Vec<u8> {
    let mut req = vec![SOCKS_VERSION, 0x01, 0x00, atyp];
    match atyp {
        ATYP_IPV4 => req.extend_from_slice(&host.parse::<Ipv4Addr>().unwrap().octets()),
        ATYP_IPV6 => req.extend_from_slice(&host.parse::<Ipv6Addr>().unwrap().octets()),
        ATYP_DOMAIN => {
            req.push(host.len() as u8);
            req.extend_from_slice(host.as_bytes());
        }
        _ => {}
    }
    req.extend_from_slice(&port.to_be_bytes());
    req
}

fn socks_connect(proxy_port: u16, atyp: u8, host: &str, port: u16) -> (TcpStream, u8) {
    let (mut stream, method) = greet(proxy_port, &[0x00]);
    assert_eq!(method, [SOCKS_VERSION, 0x00]);
    stream.write_all(&request_bytes(atyp, host, port)).unwrap();
    let rep = read_reply(&mut stream);
    (stream, rep)
}

fn assert_echo(stream: &mut TcpStream, payload: &[u8]) {
    stream.write_all(payload).unwrap();
    let mut buf = vec![0u8; payload.len()];
    stream.read_exact(&mut buf).unwrap();
    assert_eq!(buf, payload);
}

// ---------------------------------------------------------------------------
// Testes
// ---------------------------------------------------------------------------

#[test]
fn slow_bootstrap_reports_progress_routes_onion_and_stops() {
    let echo = spawn_echo();
    let state = Arc::new(Mutex::new(FakeState::default()));
    let events = Arc::new(Mutex::new(Vec::<TorState>::new()));
    let events_cb = events.clone();

    let mut template = FakeEngine::new(state.clone());
    template.connect_target = Some(("127.0.0.1".to_string(), echo.port));
    template.bootstrap_delay = Duration::from_millis(700);
    template.progress = vec![20, 55];

    let netd = Netd::start(
        NetdBuilder::new("oni-netd-test-slow")
            .on_event(move |ev| {
                if let NetdEvent::TorState(s) = ev {
                    events_cb.lock().unwrap().push(s);
                }
            })
            .engine_factory(fake_factory(template)),
    )
    .expect("sobe netd");
    let handle = netd.handle();
    assert_eq!(handle.tor_state(), TorState::Off);
    assert!(handle.socks_port() != 0);

    // Sem motor: `.onion` Ã© recusado e o engine nem Ã© chamado.
    let (_s, rep) = socks_connect(handle.socks_port(), ATYP_DOMAIN, "abcdef.onion", 80);
    assert_eq!(rep, REP_NOT_ALLOWED);
    assert!(state.lock().unwrap().connects.is_empty());

    // Inicia o bootstrap e observa o estado Starting (progresso jÃ¡ emitido).
    handle.start_tor();
    let starting = wait_state(
        &handle,
        |s| matches!(s, TorState::Starting { .. }),
        Duration::from_secs(3),
    );
    assert!(matches!(starting, TorState::Starting { .. }));
    {
        let seen = events.lock().unwrap();
        assert_eq!(seen.first(), Some(&TorState::Starting { percent: 0 }));
        assert!(seen.contains(&TorState::Starting { percent: 20 }));
    }

    // Durante Starting, `.onion` continua recusado (fail-closed).
    assert!(!handle.tor_state().is_ready());
    let (_s, rep) = socks_connect(handle.socks_port(), ATYP_DOMAIN, "abcdef.onion", 80);
    assert_eq!(rep, REP_NOT_ALLOWED);
    assert!(state.lock().unwrap().connects.is_empty());

    // Aguarda Ready.
    wait_state(&handle, TorState::is_ready, Duration::from_secs(5));
    {
        let seen = events.lock().unwrap();
        assert!(seen.contains(&TorState::Starting { percent: 20 }));
        assert!(seen.contains(&TorState::Starting { percent: 55 }));
        for s in seen.iter() {
            if let TorState::Starting { percent } = s {
                assert!(*percent < 100, "Starting nunca deve reportar 100");
            }
        }
        assert_eq!(seen.last(), Some(&TorState::Ready));
    }

    // Com Ready, `.onion` vai pelo engine Tor com o hostname intacto.
    let (mut stream, rep) = socks_connect(handle.socks_port(), ATYP_DOMAIN, "abcdef.onion", 8080);
    assert_eq!(rep, REP_SUCCEEDED);
    assert_echo(&mut stream, b"onion-ok");
    drop(stream);
    {
        let st = state.lock().unwrap();
        assert_eq!(st.connects, vec![("abcdef.onion".to_string(), 8080)]);
    }
    assert_eq!(echo.accepted.load(Ordering::SeqCst), 1);

    // Clearnet no modo padrÃ£o permanece direto (nÃ£o passa pelo engine).
    let (mut stream, rep) = socks_connect(handle.socks_port(), ATYP_DOMAIN, "127.0.0.1", echo.port);
    assert_eq!(rep, REP_SUCCEEDED);
    assert_echo(&mut stream, b"direct-ok");
    drop(stream);
    assert_eq!(state.lock().unwrap().connects.len(), 1);
    assert_eq!(echo.accepted.load(Ordering::SeqCst), 2);

    // Stop: volta para Off, desliga o engine e volta a recusar `.onion`.
    handle.stop_tor();
    wait_state(&handle, |s| *s == TorState::Off, Duration::from_secs(3));
    assert!(state.lock().unwrap().shutdowns >= 1);
    let (_s, rep) = socks_connect(handle.socks_port(), ATYP_DOMAIN, "abcdef.onion", 80);
    assert_eq!(rep, REP_NOT_ALLOWED);
    assert_eq!(state.lock().unwrap().connects.len(), 1);

    drop(netd);
}

#[test]
fn clearnet_fail_closed_when_route_all_and_tor_not_ready() {
    let echo = spawn_echo();
    let state = Arc::new(Mutex::new(FakeState::default()));
    let mut template = FakeEngine::new(state.clone());
    template.connect_target = Some(("127.0.0.1".to_string(), echo.port));

    let netd = Netd::start(
        NetdBuilder::new("oni-netd-test-route-all")
            .route_clearnet_via_tor(true)
            .engine_factory(fake_factory(template)),
    )
    .expect("sobe netd");
    let handle = netd.handle();
    assert!(handle.route_clearnet_via_tor());

    // Tor off + "tudo pelo Tor": clearnet recusado, sem conexÃ£o direta.
    let (_s, rep) = socks_connect(handle.socks_port(), ATYP_DOMAIN, "example.com", 80);
    assert_eq!(rep, REP_NOT_ALLOWED);
    let (_s, rep) = socks_connect(handle.socks_port(), ATYP_IPV4, "127.0.0.1", echo.port);
    assert_eq!(rep, REP_NOT_ALLOWED);
    assert_eq!(echo.accepted.load(Ordering::SeqCst), 0);

    // Com Tor pronto, clearnet tambÃ©m vai pelo engine Tor.
    handle.start_tor();
    wait_state(&handle, TorState::is_ready, Duration::from_secs(3));
    let (mut stream, rep) = socks_connect(handle.socks_port(), ATYP_DOMAIN, "example.com", 80);
    assert_eq!(rep, REP_SUCCEEDED);
    assert_echo(&mut stream, b"via-tor");
    drop(stream);
    assert_eq!(
        state.lock().unwrap().connects,
        vec![("example.com".to_string(), 80)]
    );
    assert_eq!(echo.accepted.load(Ordering::SeqCst), 1);

    // Desligando o modo, clearnet volta a ser direto (mesmo com o motor pronto).
    handle.set_route_clearnet_via_tor(false);
    // A aplicaÃ§Ã£o do comando Ã© assÃ­ncrona no supervisor; aguarda refletir.
    let deadline = Instant::now() + Duration::from_secs(2);
    while handle.route_clearnet_via_tor() {
        assert!(Instant::now() < deadline, "timeout aguardando rota direta");
        thread::sleep(Duration::from_millis(5));
    }
    let (mut stream, rep) = socks_connect(handle.socks_port(), ATYP_IPV4, "127.0.0.1", echo.port);
    assert_eq!(rep, REP_SUCCEEDED);
    assert_echo(&mut stream, b"direct-again");
    drop(stream);
    assert_eq!(state.lock().unwrap().connects.len(), 1);
    assert_eq!(echo.accepted.load(Ordering::SeqCst), 2);

    drop(netd);
}

#[test]
fn bootstrap_failure_reports_error_shuts_down_engine_and_retry_recovers() {
    let echo = spawn_echo();
    let state = Arc::new(Mutex::new(FakeState::default()));
    let events = Arc::new(Mutex::new(Vec::<TorState>::new()));
    let events_cb = events.clone();

    let mut template = FakeEngine::new(state.clone());
    template.connect_target = Some(("127.0.0.1".to_string(), echo.port));
    template.fail_first = true;
    template.progress = vec![10];

    let netd = Netd::start(
        NetdBuilder::new("oni-netd-test-retry")
            .on_event(move |ev| {
                if let NetdEvent::TorState(s) = ev {
                    events_cb.lock().unwrap().push(s);
                }
            })
            .engine_factory(fake_factory(template)),
    )
    .expect("sobe netd");
    let handle = netd.handle();

    handle.start_tor();
    let error_state = wait_state(
        &handle,
        |s| matches!(s, TorState::Error(_)),
        Duration::from_secs(3),
    );
    match error_state {
        TorState::Error(message) => assert!(message.contains("falha simulada")),
        other => panic!("esperava Error, veio {other:?}"),
    }
    assert_eq!(state.lock().unwrap().shutdowns, 1);
    assert!(matches!(
        events.lock().unwrap().last(),
        Some(TorState::Error(_))
    ));

    // Em Error, `.onion` continua recusado.
    let (_s, rep) = socks_connect(handle.socks_port(), ATYP_DOMAIN, "abcdef.onion", 80);
    assert_eq!(rep, REP_NOT_ALLOWED);

    // Novo Start cria outro engine e recupera.
    handle.start_tor();
    wait_state(&handle, TorState::is_ready, Duration::from_secs(3));
    assert_eq!(state.lock().unwrap().bootstrap_calls, 2);
    assert_eq!(state.lock().unwrap().shutdowns, 1);
    assert_eq!(events.lock().unwrap().last(), Some(&TorState::Ready));

    let (mut stream, rep) = socks_connect(handle.socks_port(), ATYP_DOMAIN, "abcdef.onion", 80);
    assert_eq!(rep, REP_SUCCEEDED);
    assert_echo(&mut stream, b"retry-ok");
    drop(stream);

    drop(netd);
}

#[test]
fn socks5_only_no_auth_only_connect_and_ascii_domains() {
    let echo = spawn_echo();
    let state = Arc::new(Mutex::new(FakeState::default()));
    let template = FakeEngine::new(state.clone());
    let netd = Netd::start(
        NetdBuilder::new("oni-netd-test-socks").engine_factory(fake_factory(template)),
    )
    .expect("sobe netd");
    let port = netd.socks_port();

    // MÃ©todo que nÃ£o seja no-auth: 0x05 0xFF e fecha.
    let (mut stream, method) = greet(port, &[0x02]);
    assert_eq!(method, [SOCKS_VERSION, 0xFF]);
    let mut byte = [0u8; 1];
    assert_eq!(stream.read(&mut byte).unwrap(), 0);
    drop(stream);

    // Comando diferente de CONNECT (BIND = 0x02): REP 0x07.
    let (mut stream, method) = greet(port, &[0x00]);
    assert_eq!(method, [SOCKS_VERSION, 0x00]);
    stream
        .write_all(&[SOCKS_VERSION, 0x02, 0x00, ATYP_IPV4, 127, 0, 0, 1, 0, 80])
        .unwrap();
    assert_eq!(read_reply(&mut stream), REP_COMMAND_NOT_SUPPORTED);
    drop(stream);

    // ATYP desconhecido (0x09): REP 0x08.
    let (mut stream, method) = greet(port, &[0x00]);
    assert_eq!(method, [SOCKS_VERSION, 0x00]);
    stream
        .write_all(&[SOCKS_VERSION, 0x01, 0x00, 0x09, 0, 0, 0, 0, 0, 0])
        .unwrap();
    assert_eq!(read_reply(&mut stream), REP_ADDRESS_TYPE_NOT_SUPPORTED);
    drop(stream);

    // DomÃ­nio nÃ£o-ASCII (ponto ideogrÃ¡fico) Ã© recusado antes de qualquer DNS/conexÃ£o.
    let hostile = "localhost\u{3002}";
    let (mut stream, method) = greet(port, &[0x00]);
    assert_eq!(method, [SOCKS_VERSION, 0x00]);
    stream
        .write_all(&request_bytes(ATYP_DOMAIN, hostile, echo.port))
        .unwrap();
    assert_eq!(read_reply(&mut stream), REP_GENERAL_FAILURE);
    assert_eq!(echo.accepted.load(Ordering::SeqCst), 0);
    drop(stream);

    // DomÃ­nio com espaÃ§o tambÃ©m Ã© recusado.
    let (mut stream, method) = greet(port, &[0x00]);
    assert_eq!(method, [SOCKS_VERSION, 0x00]);
    stream
        .write_all(&request_bytes(ATYP_DOMAIN, "local host", echo.port))
        .unwrap();
    assert_eq!(read_reply(&mut stream), REP_GENERAL_FAILURE);
    assert_eq!(echo.accepted.load(Ordering::SeqCst), 0);
    drop(stream);

    // IPv4 e domÃ­nio ASCII direto funcionam (sem Tor).
    let (mut stream, rep) = socks_connect(port, ATYP_IPV4, "127.0.0.1", echo.port);
    assert_eq!(rep, REP_SUCCEEDED);
    assert_echo(&mut stream, b"v4");
    drop(stream);
    let (mut stream, rep) = socks_connect(port, ATYP_DOMAIN, "127.0.0.1", echo.port);
    assert_eq!(rep, REP_SUCCEEDED);
    assert_echo(&mut stream, b"domain");
    drop(stream);
    assert_eq!(echo.accepted.load(Ordering::SeqCst), 2);

    drop(netd);
}

#[test]
fn drop_shuts_down_runtime_and_ignores_late_commands() {
    let state = Arc::new(Mutex::new(FakeState::default()));
    let template = FakeEngine::new(state.clone());
    let netd = Netd::start(
        NetdBuilder::new("oni-netd-test-drop").engine_factory(fake_factory(template)),
    )
    .expect("sobe netd");
    let handle = netd.handle();
    drop(netd);
    handle.start_tor();
    handle.stop_tor();
    thread::sleep(Duration::from_millis(50));
    assert_eq!(handle.tor_state(), TorState::Off);
    assert_eq!(state.lock().unwrap().bootstrap_calls, 0);
}
