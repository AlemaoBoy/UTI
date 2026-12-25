//! v2.7 — cofre de IA: chaves de API e histórico da conversa cifrados no
//! vault (`data_dir/vault/vault.bin`) e selados ao usuário do SO pelo
//! keystore DPAPI (`data_dir/vault/keystore.bin`).
//!
//! A senha do vault não fica no código nem no `config.json`: é derivada da
//! chave aleatória de 32 bytes que o `oni-vault` sela no keystore do SO
//! (`Keystore::load_or_create`). O arquivo `vault.bin` é cifrado com
//! Argon2id + XChaCha20-Poly1305; sem a chave destravada pelo DPAPI do
//! usuário atual, o conteúdo é ilegível.
//!
//! Tudo é preguiçoso: o vault só abre na primeira operação de IA. Se o
//! keystore ou o vault falharem (ex.: arquivo corrompido, outra conta do
//! Windows), o `AiStore` degrada com um aviso legível e nunca entra em pânico.

use std::path::{Path, PathBuf};

use oni_vault::{KdfParams, Keystore, Vault, VaultError};

/// Teto de caracteres de uma chave de API aceita pelo cofre.
pub const MAX_AI_KEY_CHARS: usize = 512;
/// Máximo de mensagens guardadas no histórico local da conversa.
pub const MAX_STORED_MESSAGES: usize = 100;
/// Nome do item do vault onde o histórico da conversa é guardado.
pub const HISTORY_ITEM_ID: &str = "ai.history";
/// Prefixo da senha do vault derivada da chave selada no keystore.
const VAULT_PASSWORD_PREFIX: &str = "oni-ai-vault-v1:";

/// Mensagem da última falha do cofre; `None` quando o cofre abriu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyStatus {
    /// `true` quando existe uma chave guardada para o provedor.
    pub saved: bool,
    /// Chave mascarada (ex.: `••••abcd`), nunca a chave em claro.
    pub masked: String,
}

/// Uma mensagem do histórico local (papel + texto).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AiMessage {
    /// `user` ou `assistant`.
    pub role: String,
    /// Texto exibido no painel.
    pub content: String,
}

impl AiMessage {
    pub fn user(content: impl Into<String>) -> Self {
        Self {
            role: "user".to_string(),
            content: content.into(),
        }
    }

    pub fn assistant(content: impl Into<String>) -> Self {
        Self {
            role: "assistant".to_string(),
            content: content.into(),
        }
    }
}

/// Nome do segredo no vault para a chave de API de um provedor.
pub fn key_secret_name(provider: &str) -> String {
    format!("ai.key.{provider}")
}

/// Mascara a chave para exibição: nunca revela mais que os 4 últimos
/// caracteres; chaves curtas (≤ 8 caracteres) viram só bolinhas.
pub fn mask_key(key: &str) -> String {
    let chars: Vec<char> = key.chars().collect();
    if chars.len() <= 8 {
        return "••••".to_string();
    }
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("••••{tail}")
}

/// Valida e normaliza uma chave digitada no painel. Devolve a chave aparada
/// ou uma mensagem de erro em português.
pub fn validate_ai_key(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Chave vazia — cole a chave de API do provedor.".to_string());
    }
    if trimmed.chars().count() > MAX_AI_KEY_CHARS {
        return Err(format!(
            "Chave longa demais (máximo {MAX_AI_KEY_CHARS} caracteres)."
        ));
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("Chave inválida: sem espaços ou caracteres de controle.".to_string());
    }
    Ok(trimmed.to_string())
}

/// `Vault::open` devolve `VaultError::Io(NotFound)` quando o arquivo ainda
/// não existe; `VaultError::NotFound` existe na enum mas não é usado aqui.
fn vault_missing(err: &VaultError) -> bool {
    match err {
        VaultError::NotFound(_) => true,
        VaultError::Io(io) => io.kind() == std::io::ErrorKind::NotFound,
        _ => false,
    }
}

/// Senha do vault derivada da chave selada no keystore (hex de 32 bytes).
pub(crate) fn vault_password(key: &[u8; 32]) -> String {
    let mut password = String::with_capacity(VAULT_PASSWORD_PREFIX.len() + 64);
    password.push_str(VAULT_PASSWORD_PREFIX);
    for byte in key {
        password.push_str(&format!("{byte:02x}"));
    }
    password
}

/// Cofre de IA. Abre o vault sob demanda e guarda a instância em memória.
pub struct AiStore {
    vault_dir: PathBuf,
    vault: Option<Vault>,
    warning: Option<String>,
}

impl AiStore {
    /// Cria o cofre apontando para `<data_dir>/vault/`. Não toca no disco
    /// até a primeira operação.
    pub fn new(vault_dir: PathBuf) -> Self {
        Self {
            vault_dir,
            vault: None,
            warning: None,
        }
    }

    /// Caminho do arquivo selado do keystore do SO.
    pub fn keystore_path(&self) -> PathBuf {
        self.vault_dir.join("keystore.bin")
    }

    /// Caminho do vault cifrado.
    pub fn vault_path(&self) -> PathBuf {
        self.vault_dir.join("vault.bin")
    }

    /// Último aviso do cofre (vazio/`None` quando saudável).
    pub fn warning(&self) -> Option<&str> {
        self.warning.as_deref()
    }

    fn open_vault(keystore_path: &Path, vault_path: &Path) -> Result<Vault, VaultError> {
        let key = Keystore::load_or_create(keystore_path)?;
        let password = vault_password(&key);
        match Vault::open(vault_path, &password) {
            Ok(vault) => Ok(vault),
            Err(err) if vault_missing(&err) => {
                match Vault::create(vault_path, &password, KdfParams::default()) {
                    Ok(_) => Vault::open(vault_path, &password),
                    // Dois processos podem correr para criar o cofre na primeira vez.
                    Err(VaultError::AlreadyExists(_)) => Vault::open(vault_path, &password),
                    Err(err) => Err(err),
                }
            }
            Err(err) => Err(err),
        }
    }

    fn ensure(&mut self) -> Result<&mut Vault, String> {
        if self.vault.is_none() {
            if let Err(err) = std::fs::create_dir_all(&self.vault_dir) {
                let message = format!(
                    "Cofre de IA indisponível: não foi possível criar {}: {err}",
                    self.vault_dir.display()
                );
                eprintln!("[oni] {message}");
                self.warning = Some(message.clone());
                return Err(message);
            }
            let keystore_path = self.keystore_path();
            let vault_path = self.vault_path();
            match Self::open_vault(&keystore_path, &vault_path) {
                Ok(vault) => {
                    self.vault = Some(vault);
                    self.warning = None;
                }
                Err(err) => {
                    let message = format!("Cofre de IA indisponível: {err}");
                    eprintln!("[oni] {message}");
                    self.warning = Some(message.clone());
                    return Err(message);
                }
            }
        }
        self.vault
            .as_mut()
            .ok_or_else(|| "Cofre de IA indisponível".to_string())
    }

    /// Guarda a chave do provedor no vault cifrado.
    pub fn set_key(&mut self, provider: &str, key: &str) -> Result<(), String> {
        if !oni_config::is_ai_provider(provider) {
            return Err(format!("Provedor desconhecido: {provider}"));
        }
        let key = validate_ai_key(key)?;
        let name = key_secret_name(provider);
        let vault = self.ensure()?;
        let previous = vault.secret(&name).map(str::to_string);
        vault.set_secret(name.clone(), key);
        if let Err(err) = vault.save() {
            // Mantém memória e disco coerentes se a escrita atômica falhar.
            match previous {
                Some(old) => vault.set_secret(name, old),
                None => {
                    vault.remove_secret(&name);
                }
            }
            return Err(format!("Falha ao salvar o cofre: {err}"));
        }
        Ok(())
    }

    /// Lê a chave do provedor (em claro, só em memória, para a chamada HTTP).
    /// Cofre indisponível degrada para `None` (o `warning` já foi registrado).
    pub fn key(&mut self, provider: &str) -> Result<Option<String>, String> {
        if !oni_config::is_ai_provider(provider) {
            return Err(format!("Provedor desconhecido: {provider}"));
        }
        let Ok(vault) = self.ensure() else {
            return Ok(None);
        };
        Ok(vault.secret(&key_secret_name(provider)).map(str::to_string))
    }

    /// Estado exibível da chave: existe? mascarada?
    pub fn key_status(&mut self, provider: &str) -> KeyStatus {
        match self.key(provider) {
            Ok(Some(key)) => KeyStatus {
                saved: true,
                masked: mask_key(&key),
            },
            _ => KeyStatus {
                saved: false,
                masked: String::new(),
            },
        }
    }

    /// Remove a chave do provedor. Devolve `true` se havia algo para remover.
    pub fn clear_key(&mut self, provider: &str) -> Result<bool, String> {
        if !oni_config::is_ai_provider(provider) {
            return Err(format!("Provedor desconhecido: {provider}"));
        }
        let name = key_secret_name(provider);
        let vault = self.ensure()?;
        let Some(old) = vault.remove_secret(&name) else {
            return Ok(false);
        };
        if let Err(err) = vault.save() {
            vault.set_secret(name, old);
            return Err(format!("Falha ao salvar o cofre: {err}"));
        }
        Ok(true)
    }

    /// Histórico local da conversa (vazio se ausente ou se o cofre falhar).
    pub fn load_history(&mut self) -> Vec<AiMessage> {
        let Ok(vault) = self.ensure() else {
            return Vec::new();
        };
        vault
            .item(HISTORY_ITEM_ID)
            .and_then(|value| serde_json::from_value::<Vec<AiMessage>>(value.clone()).ok())
            .unwrap_or_default()
    }

    /// Guarda o histórico cifrado no vault (limitado a [`MAX_STORED_MESSAGES`]).
    pub fn save_history(&mut self, messages: &[AiMessage]) -> Result<(), String> {
        let trimmed = if messages.len() > MAX_STORED_MESSAGES {
            &messages[messages.len() - MAX_STORED_MESSAGES..]
        } else {
            messages
        };
        let vault = self.ensure()?;
        if trimmed.is_empty() {
            vault.remove_item(HISTORY_ITEM_ID);
        } else {
            let value = serde_json::to_value(trimmed)
                .map_err(|err| format!("Falha ao serializar histórico: {err}"))?;
            vault.put_item(HISTORY_ITEM_ID, value);
        }
        vault
            .save()
            .map_err(|err| format!("Falha ao salvar histórico: {err}"))
    }

    /// Apaga o histórico local do vault.
    pub fn clear_history(&mut self) -> Result<(), String> {
        let vault = self.ensure()?;
        if vault.remove_item(HISTORY_ITEM_ID).is_some() {
            vault
                .save()
                .map_err(|err| format!("Falha ao salvar o cofre: {err}"))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    static NEXT_ID: AtomicU32 = AtomicU32::new(1);

    fn temp_vault_dir(label: &str) -> PathBuf {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "oni-ai-store-{}-{}-{}",
            std::process::id(),
            label,
            id
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn mask_and_validation_never_echo_the_full_key() {
        assert_eq!(mask_key("sk-1234567890abcd"), "••••abcd");
        assert_eq!(mask_key("short"), "••••");
        assert_eq!(validate_ai_key("  sk-abc123  ").as_deref(), Ok("sk-abc123"));
        assert!(validate_ai_key("   ").is_err());
        assert!(validate_ai_key("sk-abc def").is_err());
        assert!(validate_ai_key("sk-abc\n").as_deref() == Ok("sk-abc"));
        assert!(validate_ai_key(&"x".repeat(MAX_AI_KEY_CHARS + 1)).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn keys_are_stored_encrypted_and_masked_in_status() {
        let dir = temp_vault_dir("keys");
        let mut store = AiStore::new(dir.join("vault"));
        let secret = "sk-test-super-secret-987654";
        store.set_key("deepseek", secret).expect("set key");
        assert!(store.warning().is_none());
        assert!(store.keystore_path().exists());
        assert!(store.vault_path().exists());

        let raw_vault = std::fs::read_to_string(store.vault_path()).expect("vault bytes");
        assert!(!raw_vault.contains(secret), "chave em claro no vault");
        assert!(!raw_vault.contains("sk-test"), "prefixo da chave em claro no vault");
        let raw_keystore = std::fs::read(store.keystore_path()).expect("keystore bytes");
        assert!(!raw_keystore.windows(secret.len()).any(|w| w == secret.as_bytes()));

        assert_eq!(
            store.key("deepseek").expect("load"),
            Some(secret.to_string())
        );
        let status = store.key_status("deepseek");
        assert!(status.saved);
        assert_eq!(status.masked, "••••7654");
        assert!(!status.masked.contains("secret"));

        // Outro provedor não enxerga a chave do primeiro.
        assert_eq!(store.key("openai").expect("load"), None);

        // Uma nova instância reabre o mesmo cofre pela chave selada.
        drop(store);
        let mut reopened = AiStore::new(dir.join("vault"));
        assert_eq!(reopened.key("deepseek").expect("reopen"), Some(secret.to_string()));

        assert!(reopened.clear_key("deepseek").expect("clear"));
        assert!(!reopened.clear_key("deepseek").expect("clear twice"));
        assert_eq!(reopened.key("deepseek").expect("load"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn history_roundtrips_encrypted_and_respects_cap() {
        let dir = temp_vault_dir("history");
        let mut store = AiStore::new(dir.join("vault"));
        assert!(store.load_history().is_empty());

        let mut messages = Vec::new();
        for i in 0..(MAX_STORED_MESSAGES + 5) {
            messages.push(AiMessage::user(format!("pergunta-{i}")));
        }
        messages.push(AiMessage::assistant("resposta confidencial do modelo"));
        store.save_history(&messages).expect("save history");

        let raw_vault = std::fs::read_to_string(store.vault_path()).expect("vault bytes");
        assert!(!raw_vault.contains("resposta confidencial"));
        assert!(!raw_vault.contains("pergunta-0"));

        let loaded = store.load_history();
        assert_eq!(loaded.len(), MAX_STORED_MESSAGES);
        assert_eq!(
            loaded.last().map(|m| m.content.as_str()),
            Some("resposta confidencial do modelo")
        );
        assert_eq!(loaded.first().map(|m| m.content.as_str()), Some("pergunta-6"));

        store.clear_history().expect("clear history");
        assert!(store.load_history().is_empty());

        drop(store);
        let mut reopened = AiStore::new(dir.join("vault"));
        assert!(reopened.load_history().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn corrupted_keystore_degrades_without_panicking() {
        let dir = temp_vault_dir("corrupt");
        let vault_dir = dir.join("vault");
        std::fs::create_dir_all(&vault_dir).expect("vault dir");
        std::fs::write(vault_dir.join("keystore.bin"), b"nao-e-um-blob-dpapi").expect("write");

        let mut store = AiStore::new(vault_dir);
        assert!(store.set_key("openai", "sk-abc-12345678").is_err());
        assert!(store.warning().is_some());
        assert_eq!(store.key("openai").expect("load"), None);
        assert!(!store.key_status("openai").saved);
        assert!(store.load_history().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
