//! Estado do adblock de rede dentro do `oni-netd`.
//!
//! O [`AdblockState`] agrupa o engine (`oni-adblock`), o store de listas em
//! `<data_dir>/adblock/` e o espelho da allowlist (o engine não expõe iterador
//! da allowlist interna). O proxy tranca o mutex por curtos períodos para
//! avaliar cada CONNECT e cada requisição HTTP em texto claro.

use std::collections::BTreeSet;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use oni_adblock::{AdblockEngine, Decision, ListSource, ListStore, LoadSummary, StoreError};

/// Relógio do chamador para o engine (Unix epoch em milissegundos).
pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

/// Normaliza host para a allowlist (`trim`, remove pontos das pontas, minúsculas).
pub fn normalize_allowlist_host(host: &str) -> String {
    host.trim().trim_matches('.').to_ascii_lowercase()
}

/// Resultado da atualização de uma fonte de lista.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListUpdateOutcome {
    pub id: String,
    pub ok: bool,
    pub detail: String,
    pub rules_loaded: usize,
}

/// Resultado agregado de um pedido de atualização de listas via Tor.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ListsUpdateReport {
    pub ok: bool,
    pub message: String,
    pub outcomes: Vec<ListUpdateOutcome>,
}

/// Estado compartilhado do adblock (engine + store + allowlist + erros).
pub(crate) struct AdblockState {
    pub engine: AdblockEngine,
    pub store: Option<ListStore>,
    /// Espelho normalizado da allowlist (o engine não tem iterador).
    pub allowlist: BTreeSet<String>,
    pub last_error: Option<String>,
    pub last_update: Option<ListsUpdateReport>,
    pub updating: bool,
}

impl AdblockState {
    /// Abre o store em `<data_dir>/adblock/`. Se o `meta.json` estiver
    /// corrompido (erro de serialização), move o arquivo para
    /// `meta.json.bak` e tenta de novo; outros erros deixam o store fora do
    /// ar (`None`), mas o engine continua rodando só com a lista embutida.
    pub fn load(data_dir: &Path, enabled: bool, allowlist: &[String]) -> Self {
        let mut engine = AdblockEngine::new();
        engine.set_enabled(enabled);

        let mut state = Self {
            engine,
            store: None,
            allowlist: BTreeSet::new(),
            last_error: None,
            last_update: None,
            updating: false,
        };

        for host in allowlist {
            state.allow_site(host);
        }

        match open_store_with_recovery(data_dir) {
            Ok(store) => {
                let summary = store.load_into_engine(&mut state.engine);
                if !summary.failed.is_empty() {
                    let detail = summary
                        .failed
                        .iter()
                        .map(|(id, err)| format!("{id}: {err}"))
                        .collect::<Vec<_>>()
                        .join("; ");
                    state.last_error = Some(format!("falha ao carregar lista(s): {detail}"));
                }
                state.store = Some(store);
            }
            Err(err) => {
                state.engine.seed_builtin();
                state.last_error = Some(format!("store de listas indisponível: {err}"));
            }
        }

        state
    }

    /// Adiciona um host à allowlist (normalizado).
    pub fn allow_site(&mut self, host: &str) -> Option<String> {
        let norm = normalize_allowlist_host(host);
        if norm.is_empty() {
            return None;
        }
        self.engine.allow_site(&norm);
        self.allowlist.insert(norm.clone());
        Some(norm)
    }

    /// Remove um host da allowlist. Retorna `true` se estava presente.
    pub fn remove_site(&mut self, host: &str) -> bool {
        let norm = normalize_allowlist_host(host);
        if norm.is_empty() {
            return false;
        }
        let existed = self.allowlist.remove(&norm);
        let removed_engine = self.engine.remove_site(&norm);
        existed || removed_engine
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.engine.set_enabled(enabled);
    }

    /// Recarrega as listas do disco no engine (seed + fontes habilitadas).
    pub fn reload(&mut self) -> Result<LoadSummary, String> {
        match &self.store {
            Some(store) => {
                let summary = store.load_into_engine(&mut self.engine);
                self.last_error = if summary.failed.is_empty() {
                    None
                } else {
                    Some(format!(
                        "falha ao carregar lista(s): {}",
                        summary
                            .failed
                            .iter()
                            .map(|(id, err)| format!("{id}: {err}"))
                            .collect::<Vec<_>>()
                            .join("; ")
                    ))
                };
                Ok(summary)
            }
            None => {
                self.engine.clear_rules();
                self.engine.seed_builtin();
                Ok(LoadSummary::default())
            }
        }
    }

    pub fn sources(&self) -> Vec<ListSource> {
        self.store
            .as_ref()
            .map(|s| s.sources().to_vec())
            .unwrap_or_default()
    }

    pub fn set_source_enabled(&mut self, id: &str, enabled: bool) -> Result<(), String> {
        let store = self
            .store
            .as_mut()
            .ok_or_else(|| "store de listas indisponível".to_string())?;
        store.set_enabled(id, enabled).map_err(|e| e.to_string())?;
        self.reload().map(|_| ())
    }

    pub fn evaluate_connect(&mut self, host: &str, now: u64) -> Decision {
        self.engine.evaluate_connect(host, None, now)
    }

    pub fn reset_stats(&mut self) {
        self.engine.reset_stats();
    }
}

/// Abre o `ListStore`; em `meta.json` corrompido, guarda o antigo como `.bak`,
/// renomeia o corrompido para `.bak` e tenta abrir de novo.
pub(crate) fn open_store_with_recovery(data_dir: &Path) -> Result<ListStore, StoreError> {
    match ListStore::open(data_dir) {
        Ok(store) => Ok(store),
        Err(StoreError::Serde(_)) => {
            let meta = data_dir.join("adblock").join("meta.json");
            let bak = data_dir.join("adblock").join("meta.json.bak");
            if bak.exists() {
                let _ = std::fs::remove_file(&bak);
            }
            if meta.exists() {
                std::fs::rename(&meta, &bak)?;
            }
            ListStore::open(data_dir)
        }
        Err(err) => Err(err),
    }
}
