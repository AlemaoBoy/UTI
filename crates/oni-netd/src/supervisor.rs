//! Supervisor do motor Tor e ciclo de vida do `oni-netd`.
//!
//! O supervisor é a única tarefa que altera `tor_state`/`engine` no estado
//! compartilhado. O proxy apenas lê esse estado para decidir a rota. O bootstrap
//! roda em uma tarefa separada, com geração (`generation`) para que progresso ou
//! conclusão atrasados de um bootstrap cancelado sejam descartados.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use oni_adblock::{ListSource, LoadSummary, Stats};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::adblock::{now_ms, AdblockState, ListUpdateOutcome, ListsUpdateReport};
use crate::fetch::{fetch_url, MAX_LIST_FETCH_BYTES};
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
/// Tempo máximo para baixar uma lista de filtros via Tor.
pub const DEFAULT_LIST_FETCH_TIMEOUT: Duration = Duration::from_secs(120);

/// Eventos emitidos pelo daemon para a UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetdEvent {
    /// Mudança de estado do motor Tor (inclui progresso do bootstrap).
    TorState(TorState),
    /// Atualização das listas de adblock iniciada (via Tor).
    AdblockUpdateStarted,
    /// Atualização das listas de adblock concluída (sucesso ou falha).
    AdblockUpdateFinished(ListsUpdateReport),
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
    /// HTTPS-Only: redireciona HTTP puro (porta 80) para HTTPS no proxy.
    pub https_only: bool,
    /// Observador de eventos de estado.
    pub on_event: Option<EventCallback>,
    pub handshake_timeout: Duration,
    pub direct_timeout: Duration,
    pub tor_connect_timeout: Duration,
    pub max_connections: usize,
    /// Sobrescreve o engine (testes e backends alternativos).
    pub engine_factory: Option<EngineFactory>,
    /// Adblock de rede habilitado no boot.
    pub adblock_enabled: bool,
    /// Allowlist inicial do adblock (hosts; subdomínios cobertos).
    pub adblock_allowlist: Vec<String>,
    /// Tempo máximo para baixar uma lista via Tor.
    pub list_fetch_timeout: Duration,
}

impl NetdBuilder {
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            route_clearnet_via_tor: false,
            https_only: false,
            on_event: None,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            direct_timeout: DEFAULT_DIRECT_TIMEOUT,
            tor_connect_timeout: DEFAULT_TOR_CONNECT_TIMEOUT,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            engine_factory: None,
            adblock_enabled: true,
            adblock_allowlist: Vec::new(),
            list_fetch_timeout: DEFAULT_LIST_FETCH_TIMEOUT,
        }
    }

    pub fn route_clearnet_via_tor(mut self, enabled: bool) -> Self {
        self.route_clearnet_via_tor = enabled;
        self
    }

    pub fn https_only(mut self, enabled: bool) -> Self {
        self.https_only = enabled;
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

    pub fn adblock_enabled(mut self, enabled: bool) -> Self {
        self.adblock_enabled = enabled;
        self
    }

    pub fn adblock_allowlist(mut self, allowlist: Vec<String>) -> Self {
        self.adblock_allowlist = allowlist;
        self
    }

    pub fn list_fetch_timeout(mut self, timeout: Duration) -> Self {
        self.list_fetch_timeout = timeout;
        self
    }
}

#[derive(Debug, Clone, Copy)]
enum Command {
    StartTor,
    StopTor,
    SetRouteClearnetViaTor(bool),
    UpdateLists,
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
    ListsUpdateDone(ListsUpdateReport),
}

/// Controle externo do daemon (clonável; envie comandos de qualquer thread).
#[derive(Clone)]
pub struct NetdHandle {
    tx: mpsc::UnboundedSender<Msg>,
    shared: Arc<RwLock<Shared>>,
    adblock: Arc<Mutex<AdblockState>>,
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

    /// HTTPS-Only ativo (redireciona HTTP puro da porta 80 para HTTPS).
    pub fn https_only(&self) -> bool {
        self.shared
            .read()
            .unwrap_or_else(|poison| poison.into_inner())
            .https_only
    }

    /// Liga/desliga o HTTPS-Only em tempo de execução (o proxy lê a cada conexão).
    pub fn set_https_only(&self, enabled: bool) {
        self.shared
            .write()
            .unwrap_or_else(|poison| poison.into_inner())
            .https_only = enabled;
    }

    // ---- adblock ----

    pub fn adblock_enabled(&self) -> bool {
        lock_adblock(&self.adblock).engine.enabled()
    }

    pub fn set_adblock_enabled(&self, enabled: bool) {
        lock_adblock(&self.adblock).set_enabled(enabled);
    }

    pub fn adblock_allowlist(&self) -> Vec<String> {
        lock_adblock(&self.adblock)
            .allowlist
            .iter()
            .cloned()
            .collect()
    }

    /// Adiciona um site à allowlist do adblock. Retorna `true` se entrou.
    pub fn adblock_allow_site(&self, host: &str) -> bool {
        lock_adblock(&self.adblock).allow_site(host).is_some()
    }

    /// Remove um site da allowlist do adblock. Retorna `true` se saiu.
    pub fn adblock_remove_site(&self, host: &str) -> bool {
        lock_adblock(&self.adblock).remove_site(host)
    }

    pub fn adblock_stats(&self) -> Stats {
        lock_adblock(&self.adblock).engine.stats()
    }

    pub fn adblock_reset_stats(&self) {
        lock_adblock(&self.adblock).reset_stats();
    }

    pub fn adblock_sources(&self) -> Vec<ListSource> {
        lock_adblock(&self.adblock).sources()
    }

    pub fn set_adblock_source_enabled(&self, id: &str, enabled: bool) -> Result<(), String> {
        lock_adblock(&self.adblock).set_source_enabled(id, enabled)
    }

    pub fn adblock_reload_lists(&self) -> Result<LoadSummary, String> {
        lock_adblock(&self.adblock).reload()
    }

    /// Pede atualização das listas habilitadas via Tor (single-flight).
    pub fn update_adblock_lists(&self) {
        let _ = self.tx.send(Msg::Command(Command::UpdateLists));
    }

    pub fn adblock_updating(&self) -> bool {
        lock_adblock(&self.adblock).updating
    }

    pub fn adblock_last_update(&self) -> Option<ListsUpdateReport> {
        lock_adblock(&self.adblock).last_update.clone()
    }

    pub fn adblock_last_error(&self) -> Option<String> {
        lock_adblock(&self.adblock).last_error.clone()
    }
}

fn lock_adblock(adblock: &Mutex<AdblockState>) -> std::sync::MutexGuard<'_, AdblockState> {
    adblock.lock().unwrap_or_else(|poison| poison.into_inner())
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
        let adblock = Arc::new(Mutex::new(AdblockState::load(
            &builder.data_dir,
            builder.adblock_enabled,
            &builder.adblock_allowlist,
        )));
        let shared = Arc::new(RwLock::new(Shared::new(
            builder.route_clearnet_via_tor,
            builder.https_only,
        )));
        let proxy_ctx = ProxyContext {
            shared: shared.clone(),
            handshake_timeout: builder.handshake_timeout,
            direct_timeout: builder.direct_timeout,
            tor_timeout: builder.tor_connect_timeout,
            adblock: adblock.clone(),
        };
        let handle = NetdHandle {
            tx: tx.clone(),
            shared: shared.clone(),
            adblock: adblock.clone(),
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
            adblock,
            builder.data_dir,
            factory,
            builder.on_event,
            builder.list_fetch_timeout,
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

fn emit(on_event: &Option<EventCallback>, event: NetdEvent) {
    if let Some(callback) = on_event {
        callback(event);
    }
}

async fn supervise(
    mut rx: mpsc::UnboundedReceiver<Msg>,
    tx: mpsc::UnboundedSender<Msg>,
    shared: Arc<RwLock<Shared>>,
    adblock: Arc<Mutex<AdblockState>>,
    data_dir: PathBuf,
    factory: EngineFactory,
    on_event: Option<EventCallback>,
    list_fetch_timeout: Duration,
) {
    let mut engine: Option<Arc<dyn TorEngine>> = None;
    let mut bootstrap: Option<JoinHandle<()>> = None;
    let mut update_task: Option<JoinHandle<()>> = None;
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
                if let Some(handle) = update_task.take() {
                    handle.abort();
                    lock_adblock(&adblock).updating = false;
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
            Msg::Command(Command::UpdateLists) => {
                let fail = |message: String| {
                    let report = ListsUpdateReport {
                        ok: false,
                        message,
                        outcomes: Vec::new(),
                    };
                    lock_adblock(&adblock).last_update = Some(report.clone());
                    emit(&on_event, NetdEvent::AdblockUpdateFinished(report));
                };
                let state = shared
                    .read()
                    .unwrap_or_else(|poison| poison.into_inner())
                    .tor_state
                    .clone();
                if engine.is_none() || state != TorState::Ready {
                    fail("motor Tor não está pronto".to_string());
                    continue;
                }
                {
                    let mut guard = lock_adblock(&adblock);
                    if guard.updating {
                        continue;
                    }
                    if guard.store.is_none() {
                        drop(guard);
                        fail("store de listas indisponível".to_string());
                        continue;
                    }
                    guard.updating = true;
                }
                emit(&on_event, NetdEvent::AdblockUpdateStarted);

                let eng = engine.clone().expect("engine verificado acima");
                let adblock_task = adblock.clone();
                let tx_done = tx.clone();
                let handle = tokio::spawn(async move {
                    let sources = {
                        let guard = lock_adblock(&adblock_task);
                        match &guard.store {
                            Some(store) => store
                                .sources()
                                .iter()
                                .filter(|s| s.enabled)
                                .map(|s| (s.id.clone(), s.url.clone()))
                                .collect::<Vec<_>>(),
                            None => Vec::new(),
                        }
                    };

                    let mut outcomes: Vec<ListUpdateOutcome> = Vec::new();
                    for (id, url) in &sources {
                        let result =
                            fetch_url(eng.as_ref(), url, list_fetch_timeout, MAX_LIST_FETCH_BYTES)
                                .await;
                        let mut guard = lock_adblock(&adblock_task);
                        match result {
                            Ok(raw) => {
                                let saved = match &mut guard.store {
                                    Some(store) => store.save_list(id, &raw, now_ms()),
                                    None => Err(oni_adblock::StoreError::InvalidPath),
                                };
                                match saved {
                                    Ok(()) => outcomes.push(ListUpdateOutcome {
                                        id: id.clone(),
                                        ok: true,
                                        detail: format!("{} regras recebidas", raw.len()),
                                        rules_loaded: 0,
                                    }),
                                    Err(err) => {
                                        let detail = format!("erro ao salvar: {err}");
                                        if let Some(store) = &mut guard.store {
                                            let _ = store.set_status(id, detail.clone());
                                        }
                                        outcomes.push(ListUpdateOutcome {
                                            id: id.clone(),
                                            ok: false,
                                            detail,
                                            rules_loaded: 0,
                                        });
                                    }
                                }
                            }
                            Err(err) => {
                                let detail = err.chars().take(200).collect::<String>();
                                if let Some(store) = &mut guard.store {
                                    let _ = store.set_status(id, format!("erro: {detail}"));
                                }
                                outcomes.push(ListUpdateOutcome {
                                    id: id.clone(),
                                    ok: false,
                                    detail,
                                    rules_loaded: 0,
                                });
                            }
                        }
                    }

                    // Recarrega as listas do disco uma única vez ao final.
                    let load = {
                        let mut guard = lock_adblock(&adblock_task);
                        guard.reload().ok()
                    };
                    if let Some(summary) = &load {
                        for outcome in &mut outcomes {
                            if let Some((_, stats)) = summary
                                .lists
                                .iter()
                                .find(|(sid, _)| sid == &outcome.id)
                            {
                                outcome.rules_loaded = stats.rules_loaded;
                            }
                        }
                    }

                    let report = if sources.is_empty() {
                        ListsUpdateReport {
                            ok: true,
                            message: "nenhuma lista habilitada".to_string(),
                            outcomes,
                        }
                    } else {
                        let failed = outcomes.iter().filter(|o| !o.ok).count();
                        let ok_count = outcomes.len() - failed;
                        let ok = failed == 0;
                        let message = if ok {
                            format!("{ok_count} lista(s) atualizada(s) via Tor")
                        } else {
                            format!(
                                "{ok_count} atualizada(s), {failed} com falha"
                            )
                        };
                        ListsUpdateReport {
                            ok,
                            message,
                            outcomes,
                        }
                    };
                    let _ = tx_done.send(Msg::ListsUpdateDone(report));
                });
                update_task = Some(handle);
            }
            Msg::Command(Command::Shutdown) => {
                if let Some(handle) = bootstrap.take() {
                    handle.abort();
                }
                if let Some(handle) = update_task.take() {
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
            Msg::ListsUpdateDone(report) => {
                update_task = None;
                {
                    let mut guard = lock_adblock(&adblock);
                    guard.updating = false;
                    guard.last_update = Some(report.clone());
                    if report.ok {
                        guard.last_error = None;
                    }
                }
                emit(&on_event, NetdEvent::AdblockUpdateFinished(report));
            }
        }
    }
}
