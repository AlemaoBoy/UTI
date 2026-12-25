//! Motor Tor do `oni-netd`: estados, trait de engine e implementação Arti.
//!
//! O engine é abstraído por [`TorEngine`] para que o proxy e o supervisor possam
//! ser testados com um engine falso (sem rede) e para permitir, no futuro, trocar
//! o backend (ex.: `tor.exe` oficial) sem mexer no contrato do proxy.

use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite};

/// Estado do motor Tor exposto à UI e usado pelo roteador do proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TorState {
    /// Motor descarregado; nenhum tráfego Tor ou `.onion` é permitido.
    Off,
    /// Bootstrap em andamento (0..=99; 100 só vira [`TorState::Ready`]).
    Starting { percent: u8 },
    /// Motor pronto para tráfego.
    Ready,
    /// Bootstrap falhou; a mensagem é exibida na UI (já sanitizada pelo render).
    Error(String),
}

impl Default for TorState {
    fn default() -> Self {
        TorState::Off
    }
}

impl TorState {
    pub fn is_ready(&self) -> bool {
        matches!(self, TorState::Ready)
    }
}

/// Stream bidirecional devolvido pelo engine (conexão direta ou túnel Tor).
pub trait Upstream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Upstream for T {}

/// Stream de saída do engine, já apagado o tipo concreto (TCP direto ou Arti).
pub type BoxStream = Box<dyn Upstream>;

/// Backend Tor plugável.
///
/// O contrato de segurança: `connect` recebe o hostname **sem resolução local** —
/// hosts `.onion` só podem ser resolvidos pelo próprio Tor (via `connect` do Arti);
/// o proxy nunca chama o resolver do sistema para `.onion`.
#[async_trait]
pub trait TorEngine: Send + Sync {
    /// Executa o bootstrap até o motor ficar pronto para tráfego.
    /// `progress` recebe valores 0..=100 (100 significa pronto).
    async fn bootstrap(&self, progress: &(dyn Fn(u8) + Send + Sync)) -> Result<(), String>;

    /// Abre um stream Tor até `host:port`.
    async fn connect(&self, host: &str, port: u16) -> Result<BoxStream, String>;

    /// Libera recursos em segundo plano (desligar/cancelar).
    fn shutdown(&self);
}

type ArtiClient = arti_client::TorClient<tor_rtcompat::PreferredRuntime>;

/// Engine Arti embutido (0.49): sobe sob demanda com cache/estado no perfil do oni.
pub struct ArtiEngine {
    state_dir: PathBuf,
    cache_dir: PathBuf,
    client: Mutex<Option<std::sync::Arc<ArtiClient>>>,
}

impl ArtiEngine {
    pub fn new(state_dir: PathBuf, cache_dir: PathBuf) -> Self {
        Self {
            state_dir,
            cache_dir,
            client: Mutex::new(None),
        }
    }
}

#[async_trait]
impl TorEngine for ArtiEngine {
    async fn bootstrap(&self, progress: &(dyn Fn(u8) + Send + Sync)) -> Result<(), String> {
        std::fs::create_dir_all(&self.state_dir)
            .map_err(|e| format!("não foi possível criar {}: {e}", self.state_dir.display()))?;
        std::fs::create_dir_all(&self.cache_dir)
            .map_err(|e| format!("não foi possível criar {}: {e}", self.cache_dir.display()))?;

        let config = arti_client::config::TorClientConfigBuilder::from_directories(
            &self.state_dir,
            &self.cache_dir,
        )
        .build()
        .map_err(|e| format!("configuração do Tor inválida: {e}"))?;

        // `Manual`: nada sai para a rede Tor até este bootstrap ser chamado pelo
        // supervisor, ou seja, só depois da confirmação do usuário no prompt.
        let client = arti_client::TorClient::builder()
            .config(config)
            .bootstrap_behavior(arti_client::BootstrapBehavior::Manual)
            .create_unbootstrapped()
            .map_err(|e| format!("falha ao iniciar o Arti: {e}"))?;

        let mut bootstrap = Box::pin(client.bootstrap());
        let mut tick = tokio::time::interval(Duration::from_millis(200));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                result = &mut bootstrap => {
                    result.map_err(|e| format!("bootstrap do Tor falhou: {e}"))?;
                    break;
                }
                _ = tick.tick() => {
                    let status = client.bootstrap_status();
                    let percent = (status.as_frac() * 100.0).round().clamp(0.0, 100.0) as u8;
                    progress(percent.min(99));
                }
            }
        }
        drop(bootstrap);
        progress(100);
        *self.client.lock().unwrap_or_else(|poison| poison.into_inner()) = Some(client);
        Ok(())
    }

    async fn connect(&self, host: &str, port: u16) -> Result<BoxStream, String> {
        let client = {
            let guard = self.client.lock().unwrap_or_else(|poison| poison.into_inner());
            guard
                .clone()
                .ok_or_else(|| "motor Tor não está ativo".to_string())?
        };
        // Sem preferências especiais: o hostname vai para o Tor (onion service ou
        // exit), nunca é resolvido pelo resolver do sistema.
        let prefs = arti_client::StreamPrefs::new();
        let stream = client
            .connect_with_prefs((host, port), &prefs)
            .await
            .map_err(|e| format!("conexão Tor para {host}:{port} falhou: {e}"))?;
        Ok(Box::new(stream) as BoxStream)
    }

    fn shutdown(&self) {
        // Derrubar a última referência ao TorClient encerra as tarefas internas dele.
        let _ = self.client.lock().unwrap_or_else(|poison| poison.into_inner()).take();
    }
}
