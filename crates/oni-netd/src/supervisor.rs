//! Supervisor do motor Tor e ciclo de vida do `oni-netd`.
//!
//! O supervisor é a única tarefa que altera `tor_state`/`engine` no estado
//! compartilhado. O proxy apenas lê esse estado para decidir a rota. O bootstrap
//! roda em uma tarefa separada, com geração (`generation`) para que progresso ou
//! conclusão atrasados de um bootstrap cancelado sejam descartados.

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::proxy::{accept_loop, ProxyContext, Shared};
use crate::tor::{ArtiEngine, TorEngine, TorState};

/// Teto de conexões simultâneas no proxy local.
pub const DEFAULT_MAX_CONNECTIONS: usize = 512;
/// Tempo máximo para completar o handshake SOCKS5 (negociação + pedido).
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Tempo máximo para conexão TCP direta (clearnet no modo padrão).
pub const DEFAULT_DIRECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Tempo máximo para abrir um stream pelo motor Tor (inclui circuitos/hs).
pub const DEFAULT_TOR_CONNECT_TIMEOUT: Duration = Duration::from_secs(60);

/// Eventos emitidos pelo daemon para a UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetdEvent {
    /// Mudança de estado do motor Tor (inclui progresso do bootstrap).
    TorState(TorState),
}

/// Callback de eventos (chamado na thread do runtime do `oni-netd`; deve ser rápido).
pub type EventCallback = Arc<dyn Fn(NetdEvent) + Send + Sync>;

/// Fábrica de engines Tor. Produção usa [`ArtiEngine`]; testes usam um engine falso.
pub type EngineFactory = Arc<dyn Fn(&Path) -> Arc<dyn TorEngine> + Send + Sync>;

/// Erros de inicialização do daemon.
#[derive(Debug, thiserror::Error)]
pub enum NetdError {
    #[error("falha ao criar o runtime do oni-netd: {0}")]
    Runtime(std::io::Error),
    #[error("falha ao abrir o proxy SOCKS5 local: {0}")]
    Bind(std::io::Error),
}

/// Configuração de inicialização do `oni-netd`.
#[derive(Clone)]
pub struct NetdBuilder {
    /// Diretório de dados do perfil (estado/cache do Arti ficam em `<data_dir>/tor`).
    pub data_dir: PathBuf,
    /// Encaminhar clearnet pelo Tor quando o motor estiver pronto (fail-closed).
    pub route_clearnet_via_tor: bool,
    /// Observador de eventos de estado.
    pub on_event: Option<EventCallback>,
    pub handshake_timeout: Duration,
    pub direct_timeout: Duration,
    pub tor_connect_timeout: Duration,
    pub max_connections: usize,
    /// Sobrescreve o engine (testes e backends alternativos).
    pub engine_factory: Option<EngineFactory>,
}

impl NetdBuilder {
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            route_clearnet_via_tor: false,
            on_event: None,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            direct_timeout: DEFAULT_DIRECT_TIMEOUT,
            tor_connect_timeout: DEFAULT_TOR_CONNECT_TIMEOUT,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            engine_factory: None,
        }
    }

    pub fn route_clearnet_via_tor(mut self, enabled: bool) -> Self {
        self.route_clearnet_via_tor = enabled;
        self
    }

    pub fn on_event(mut self, callback: impl Fn(NetdEvent) + Send + Sync + 'static) -> Self {
        self.on_event = Some(Arc::new(callback));
        self
    }

    pub fn engine_factory(
        mut self,
        factory: impl Fn(&Path) -> Arc<dyn TorEngine> + Send + Sync + 'static,
    ) -> Self {
        self.engine_factory = Some(Arc::new(factory));
        self
    }

    pub fn handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    pub fn direct_timeout(mut self, timeout: Duration) -> Self {
        self.direct_timeout = timeout;
        self
    }

    pub fn tor_connect_timeout(mut self, timeout: Duration) -> Self {
        self.tor_connect_timeout = timeout;
        self
    }

    pub fn max_connections(mut self, max: usize) -> Self {
        self.max_connections = max;
        self
    }
}

#[derive(Debug, Clone, Copy)]
enum Command {
    StartTor,
    StopTor,
    SetRouteClearnetViaTor(bool),
    Shutdown,
}

enum Msg {
    Command(Command),
    BootstrapProgress {
        generation: u64,
        percent: u8,
    },
    BootstrapDone {
        generation: u64,
        result: Result<(), String>,
    },
}

/// Controle externo do daemon (clonável; envie comandos de qualquer thread).
#[derive(Clone)]
pub struct NetdHandle {
    tx: mpsc::UnboundedSender<Msg>,
    shared: Arc<RwLock<Shared>>,
    socks_port: u16,
}

impl NetdHandle {
    /// Porta loopback em que o proxy SOCKS5 está escutando.
    pub fn socks_port(&self) -> u16 {
        self.socks_port
    }

    /// Estado atual do motor Tor.
    pub fn tor_state(&self) -> TorState {
        self.shared
            .read()
            .unwrap_or_else(|poison| poison.into_inner())
            .tor_state
            .clone()
    }

    /// Se o clearnet está sendo encaminhado pelo Tor (quando pronto).
    pub fn route_clearnet_via_tor(&self) -> bool {
        self.shared
            .read()
            .unwrap_or_else(|poison| poison.into_inner())
            .route_clearnet_via_tor
    }

    /// Pede o bootstrap do motor Tor (idempotente enquanto inicia ou pronto).
    pub fn start_tor(&self) {
        let _ = self.tx.send(Msg::Command(Command::StartTor));
    }

    /// Cancela bootstrap/derruba o motor e volta para [`TorState::Off`].
    pub fn stop_tor(&self) {
        let _ = self.tx.send(Msg::Command(Command::StopTor));
    }

    /// Liga/desliga o modo "tudo pelo Tor" (fail-closed quando não pronto).
    pub fn set_route_clearnet_via_tor(&self, enabled: bool) {
        let _ = self
            .tx
            .send(Msg::Command(Command::SetRouteClearnetViaTor(enabled)));
    }
}

/// Daemon de rede: proxy SOCKS5 local + supervisor do motor Tor.
///
/// Ao ser descartado, envia `Shutdown` ao supervisor (que desliga o engine) e
/// encerra o runtime em até 300 ms, derrubando o listener e as conexões.
pub struct Netd {
    handle: NetdHandle,
    runtime: Option<tokio::runtime::Runtime>,
}

impl Netd {
    /// Sobe o proxy local em `127.0.0.1:0` e inicia o runtime/supervisor.
    /// O motor Tor **não** é iniciado aqui: só após [`NetdHandle::start_tor`].
    pub fn start(builder: NetdBuilder) -> Result<Self, NetdError> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("oni-netd")
            .enable_all()
            .build()
            .map_err(NetdError::Runtime)?;

        let listener = runtime
            .block_on(tokio::net::TcpListener::bind(("127.0.0.1", 0)))
            .map_err(NetdError::Bind)?;
        let socks_port = listener.local_addr().map_err(NetdError::Bind)?.port();

        let (tx, rx) = mpsc::unbounded_channel();
        let shared = Arc::new(RwLock::new(Shared::new(builder.route_clearnet_via_tor)));
        let proxy_ctx = ProxyContext {
            shared: shared.clone(),
            handshake_timeout: builder.handshake_timeout,
            direct_timeout: builder.direct_timeout,
            tor_timeout: builder.tor_connect_timeout,
        };
        let handle = NetdHandle {
            tx: tx.clone(),
            shared: shared.clone(),
            socks_port,
        };

        let factory = builder.engine_factory.clone().unwrap_or_else(|| {
            Arc::new(|data_dir: &Path| {
                let root = data_dir.join("tor");
                Arc::new(ArtiEngine::new(root.join("state"), root.join("cache")))
                    as Arc<dyn TorEngine>
            }) as EngineFactory
        });

        runtime.spawn(accept_loop(listener, proxy_ctx, builder.max_connections));
        runtime.spawn(supervise(
            rx,
            tx,
            shared,
            builder.data_dir,
            factory,
            builder.on_event,
        ));

        Ok(Self {
            handle,
            runtime: Some(runtime),
        })
    }

    pub fn handle(&self) -> NetdHandle {
        self.handle.clone()
    }

    pub fn socks_port(&self) -> u16 {
        self.handle.socks_port()
    }

    pub fn tor_state(&self) -> TorState {
        self.handle.tor_state()
    }
}

impl Drop for Netd {
    fn drop(&mut self) {
        let _ = self
            .handle
            .tx
            .send(Msg::Command(Command::Shutdown));
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_timeout(Duration::from_millis(300));
        }
    }
}

fn publish(shared: &RwLock<Shared>, on_event: &Option<EventCallback>, next: TorState) {
    {
        let mut guard = shared.write().unwrap_or_else(|poison| poison.into_inner());
        if guard.tor_state == next {
            return;
        }
        guard.tor_state = next.clone();
    }
    if let Some(callback) = on_event {
        callback(NetdEvent::TorState(next));
    }
}

fn lock_shared(shared: &RwLock<Shared>) -> std::sync::RwLockWriteGuard<'_, Shared> {
    shared.write().unwrap_or_else(|poison| poison.into_inner())
}

async fn supervise(
    mut rx: mpsc::UnboundedReceiver<Msg>,
    tx: mpsc::UnboundedSender<Msg>,
    shared: Arc<RwLock<Shared>>,
    data_dir: PathBuf,
    factory: EngineFactory,
    on_event: Option<EventCallback>,
) {
    let mut engine: Option<Arc<dyn TorEngine>> = None;
    let mut bootstrap: Option<JoinHandle<()>> = None;
    let mut generation: u64 = 0;

    while let Some(msg) = rx.recv().await {
        match msg {
            Msg::Command(Command::StartTor) => {
                let current = shared
                    .read()
                    .unwrap_or_else(|poison| poison.into_inner())
                    .tor_state
                    .clone();
                if matches!(current, TorState::Starting { .. } | TorState::Ready) {
                    continue;
                }
                generation = generation.wrapping_add(1);
                let eng = factory(&data_dir);
                engine = Some(eng.clone());
                lock_shared(&shared).engine = Some(eng.clone());
                publish(&shared, &on_event, TorState::Starting { percent: 0 });

                let gen = generation;
                let tx_boot = tx.clone();
                let eng_boot = eng;
                let handle = tokio::spawn(async move {
                    let tx_progress = tx_boot.clone();
                    let progress = move |percent: u8| {
                        let _ = tx_progress.send(Msg::BootstrapProgress {
                            generation: gen,
                            percent,
                        });
                    };
                    let result = eng_boot.bootstrap(&progress).await;
                    let _ = tx_boot.send(Msg::BootstrapDone {
                        generation: gen,
                        result,
                    });
                });
                bootstrap = Some(handle);
            }
            Msg::Command(Command::StopTor) => {
                generation = generation.wrapping_add(1);
                if let Some(handle) = bootstrap.take() {
                    handle.abort();
                }
                if let Some(eng) = engine.take() {
                    lock_shared(&shared).engine = None;
                    eng.shutdown();
                }
                publish(&shared, &on_event, TorState::Off);
            }
            Msg::Command(Command::SetRouteClearnetViaTor(enabled)) => {
                lock_shared(&shared).route_clearnet_via_tor = enabled;
            }
            Msg::Command(Command::Shutdown) => {
                if let Some(handle) = bootstrap.take() {
                    handle.abort();
                }
                if let Some(eng) = engine.take() {
                    lock_shared(&shared).engine = None;
                    eng.shutdown();
                }
                publish(&shared, &on_event, TorState::Off);
                break;
            }
            Msg::BootstrapProgress {
                generation: gen,
                percent,
            } => {
                if gen != generation {
                    continue;
                }
                let starting = matches!(
                    shared
                        .read()
                        .unwrap_or_else(|poison| poison.into_inner())
                        .tor_state,
                    TorState::Starting { .. }
                );
                if !starting {
                    continue;
                }
                publish(
                    &shared,
                    &on_event,
                    TorState::Starting {
                        percent: percent.min(99),
                    },
                );
            }
            Msg::BootstrapDone {
                generation: gen,
                result,
            } => {
                if gen != generation {
                    continue;
                }
                bootstrap = None;
                match result {
                    Ok(()) => publish(&shared, &on_event, TorState::Ready),
                    Err(message) => {
                        if let Some(eng) = engine.take() {
                            lock_shared(&shared).engine = None;
                            eng.shutdown();
                        }
                        publish(&shared, &on_event, TorState::Error(message));
                    }
                }
            }
        }
    }
}
