//! v2.4 — regras de permissão por site (`data_dir/permissions.json`).
//!
//! Cada regra associa `host` + `kind` a `allowed`. O host é normalizado
//! (minúsculo, sem esquema/porta/caminho, sem ponto final) e `kind` precisa
//! ser uma das chaves estáveis exibidas em `oni://permissoes`.
//! Persistência atômica: grava em `permissions.json.tmp` e renomeia por cima.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Chaves estáveis de permissão (espelhadas em `oni-about`).
pub const KINDS: [&str; 8] = [
    "microfone",
    "camera",
    "localizacao",
    "notificacoes",
    "area_de_transferencia",
    "downloads_automaticos",
    "arquivos",
    "outros",
];

/// Uma regra persistida por site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionRule {
    pub host: String,
    pub kind: String,
    pub allowed: bool,
}

/// Store das regras de permissão por site.
#[derive(Debug)]
pub struct PermissionStore {
    path: PathBuf,
    rules: Vec<PermissionRule>,
}

/// Normaliza um host vindo do formulário ou de uma URL.
/// Aceita `https://example.com/x`, `example.com:8080`, `Example.COM.` e
/// devolve `example.com`. Rejeita vazio, controles, espaços e caracteres
/// fora de `[a-z0-9.-_]`.
pub fn normalize_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return None;
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    // Caracteres fora de URL/host antes de descartar caminho (`<script>` etc.).
    if trimmed
        .chars()
        .any(|c| matches!(c, '<' | '>' | '"' | '\'' | '`' | '{' | '}' | '|' | '^' | '\\'))
    {
        return None;
    }
    let from_url = if trimmed.contains("://") {
        url::Url::parse(trimmed).ok().and_then(|u| u.host_str().map(|h| h.to_string()))
    } else {
        let no_path = trimmed.split(['/', '?', '#']).next().unwrap_or("");
        Some(no_path.split('@').next_back().unwrap_or("").to_string())
    }?;
    let mut host = from_url.trim().trim_end_matches('.').to_ascii_lowercase();
    // Remove porta explícita quando veio sem esquema (`example.com:8080`).
    if let Some((h, port)) = host.rsplit_once(':') {
        if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
            host = h.to_string();
        }
    }
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return None;
    }
    if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
    {
        return None;
    }
    Some(host)
}

/// Valida a chave de permissão contra a lista estável.
pub fn normalize_kind(raw: &str) -> Option<String> {
    let kind = raw.trim().to_ascii_lowercase();
    if KINDS.contains(&kind.as_str()) {
        Some(kind)
    } else {
        None
    }
}

impl PermissionStore {
    /// Store vazio apontando para `path` (sem tocar no disco).
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            rules: Vec::new(),
        }
    }

    /// Abre o arquivo; ausente vira store vazio, corrompido vira erro.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref().to_path_buf();
        match fs::read(&path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self::new(path)),
            Err(err) => Err(format!("permissions.json: {err}")),
            Ok(bytes) => {
                let rules: Vec<PermissionRule> = serde_json::from_slice(&bytes)
                    .map_err(|e| format!("permissions.json inválido: {e}"))?;
                let mut store = Self::new(path);
                for rule in rules {
                    let Some(host) = normalize_host(&rule.host) else {
                        continue;
                    };
                    let Some(kind) = normalize_kind(&rule.kind) else {
                        continue;
                    };
                    store.upsert_in_memory(host, kind, rule.allowed);
                }
                Ok(store)
            }
        }
    }

    /// Regras ordenadas por host e chave.
    pub fn rules(&self) -> Vec<PermissionRule> {
        let mut out = self.rules.clone();
        out.sort_by(|a, b| (a.host.as_str(), a.kind.as_str()).cmp(&(b.host.as_str(), b.kind.as_str())));
        out
    }

    /// Decide para `(host, kind)`: `Some(true)` permite, `Some(false)` nega,
    /// `None` quando não há regra salva.
    pub fn decide(&self, host: &str, kind: &str) -> Option<bool> {
        let host = normalize_host(host)?;
        let kind = normalize_kind(kind)?;
        self.rules
            .iter()
            .find(|r| r.host == host && r.kind == kind)
            .map(|r| r.allowed)
    }

    /// Insere ou atualiza uma regra e persiste.
    pub fn set(&mut self, host: &str, kind: &str, allowed: bool) -> Result<(), String> {
        let host = normalize_host(host).ok_or_else(|| "site inválido".to_string())?;
        let kind = normalize_kind(kind).ok_or_else(|| "permissão inválida".to_string())?;
        let mut candidate = self.rules.clone();
        if let Some(existing) = candidate
            .iter_mut()
            .find(|r| r.host == host && r.kind == kind)
        {
            existing.allowed = allowed;
        } else {
            candidate.push(PermissionRule {
                host,
                kind,
                allowed,
            });
        }
        candidate.sort_by(|a, b| {
            (a.host.as_str(), a.kind.as_str()).cmp(&(b.host.as_str(), b.kind.as_str()))
        });
        self.persist(&candidate)?;
        self.rules = candidate;
        Ok(())
    }

    /// Remove a regra (se existir) e persiste. Devolve `true` se removeu.
    pub fn remove(&mut self, host: &str, kind: &str) -> Result<bool, String> {
        let Some(host) = normalize_host(host) else {
            return Ok(false);
        };
        let Some(kind) = normalize_kind(kind) else {
            return Ok(false);
        };
        let mut candidate = self.rules.clone();
        let before = candidate.len();
        candidate.retain(|r| !(r.host == host && r.kind == kind));
        if candidate.len() == before {
            return Ok(false);
        }
        self.persist(&candidate)?;
        self.rules = candidate;
        Ok(true)
    }

    fn upsert_in_memory(&mut self, host: String, kind: String, allowed: bool) {
        if let Some(existing) = self
            .rules
            .iter_mut()
            .find(|r| r.host == host && r.kind == kind)
        {
            existing.allowed = allowed;
        } else {
            self.rules.push(PermissionRule {
                host,
                kind,
                allowed,
            });
        }
    }

    fn persist(&self, rules: &[PermissionRule]) -> Result<(), String> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("permissions dir: {e}"))?;
        }
        let json = serde_json::to_vec_pretty(rules)
            .map_err(|e| format!("serializar permissões: {e}"))?;
        let mut tmp = self.path.clone();
        let name = self
            .path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "permissions.json".to_string());
        tmp.set_file_name(format!("{name}.tmp"));
        fs::write(&tmp, &json).map_err(|e| format!("gravar permissions.json.tmp: {e}"))?;
        fs::rename(&tmp, &self.path).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("renomear permissions.json: {e}")
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_path(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "oni-perm-test-{}-{}-{}",
            std::process::id(),
            tag,
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir.join("permissions.json")
    }

    #[test]
    fn normalizes_hosts_from_inputs() {
        assert_eq!(normalize_host("Example.COM."), Some("example.com".into()));
        assert_eq!(
            normalize_host("https://Sub.Example.com:8443/path?x=1"),
            Some("sub.example.com".into())
        );
        assert_eq!(
            normalize_host("example.com:8080/x"),
            Some("example.com".into())
        );
        assert_eq!(
            normalize_host("http://abc.onion/"),
            Some("abc.onion".into())
        );
        assert_eq!(
            normalize_host("http://user@example.com/"),
            Some("example.com".into())
        );
        assert_eq!(normalize_host(""), None);
        assert_eq!(normalize_host("   "), None);
        assert_eq!(normalize_host("exa mple.com"), None);
        assert_eq!(normalize_host("exa\u{0000}mple.com"), None);
        assert_eq!(normalize_host("../etc/passwd"), None);
        assert_eq!(normalize_host("example..com"), None);
        assert_eq!(normalize_host("example.com/<script>"), None);
    }

    #[test]
    fn validates_kinds_against_stable_list() {
        for kind in KINDS {
            assert_eq!(normalize_kind(kind), Some(kind.to_string()));
        }
        assert_eq!(normalize_kind(" Camera "), Some("camera".into()));
        assert_eq!(normalize_kind("root"), None);
        assert_eq!(normalize_kind(""), None);
    }

    #[test]
    fn set_decide_upsert_and_remove() {
        let path = temp_path("crud");
        let mut store = PermissionStore::open(&path).unwrap();
        assert_eq!(store.decide("example.com", "microfone"), None);
        store.set("Example.com", "microfone", true).unwrap();
        assert_eq!(store.decide("example.com", "microfone"), Some(true));
        store.set("example.com", "microfone", false).unwrap();
        assert_eq!(store.decide("example.com", "microfone"), Some(false));
        assert_eq!(store.rules().len(), 1);
        store.set("example.com", "camera", true).unwrap();
        assert_eq!(store.rules().len(), 2);
        assert!(store.remove("example.com", "microfone").unwrap());
        assert!(!store.remove("example.com", "microfone").unwrap());
        assert_eq!(store.decide("example.com", "microfone"), None);
        assert_eq!(store.decide("example.com", "camera"), Some(true));
        assert!(store.set("bad host", "camera", true).is_err());
        assert!(store.set("example.com", "desconhecida", true).is_err());
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn persists_and_reloads_rules() {
        let path = temp_path("persist");
        {
            let mut store = PermissionStore::open(&path).unwrap();
            store.set("example.com", "microfone", true).unwrap();
            store.set("abc.onion", "localizacao", false).unwrap();
        }
        assert!(!path.with_file_name("permissions.json.tmp").exists());
        let reopened = PermissionStore::open(&path).unwrap();
        assert_eq!(reopened.rules().len(), 2);
        assert_eq!(reopened.decide("example.com", "microfone"), Some(true));
        assert_eq!(reopened.decide("abc.onion", "localizacao"), Some(false));
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn missing_file_is_empty_and_corrupt_file_errors() {
        let path = temp_path("corrupt");
        let empty = PermissionStore::open(&path).unwrap();
        assert!(empty.rules().is_empty());
        fs::write(&path, b"{not json").unwrap();
        assert!(PermissionStore::open(&path).is_err());
        fs::write(&path, br#"[{"host":"Bad Host","kind":"camera","allowed":true},{"host":"ok.com","kind":"invalida","allowed":true},{"host":"ok.com","kind":"camera","allowed":false}]"#).unwrap();
        let store = PermissionStore::open(&path).unwrap();
        assert_eq!(store.rules().len(), 1);
        assert_eq!(store.decide("ok.com", "camera"), Some(false));
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }
}
