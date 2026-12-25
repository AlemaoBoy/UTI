//! oni-config — store de configurações versionado do oni v2.
//!
//! Mantém um único arquivo JSON com versão de schema, valida antes de gravar,
//! escreve de forma atômica (`<path>.tmp` + rename) e preserva arquivos
//! corrompidos ou de versões futuras em `<path>.bak`.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Versão de schema gravada e entendida por este build.
pub const SCHEMA_VERSION: u32 = 1;

/// Configurações raiz do oni.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Versão de schema deste documento; deve ser igual a [`SCHEMA_VERSION`].
    pub schema_version: u32,
    /// Preferências do motor Tor.
    pub tor: TorSettings,
    /// Preferências de privacidade do navegador.
    pub privacy: PrivacySettings,
    /// Preferências do adblock de rede.
    pub adblock: AdblockSettings,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            tor: TorSettings::default(),
            privacy: PrivacySettings::default(),
            adblock: AdblockSettings::default(),
        }
    }
}

impl Settings {
    /// Valida as regras de integridade das configurações.
    /// Exige `schema_version == SCHEMA_VERSION`.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(ConfigError::Invalid(format!(
                "schema_version must be {SCHEMA_VERSION}, got {}",
                self.schema_version
            )));
        }
        Ok(())
    }
}

/// Preferências do motor Tor.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct TorSettings {
    /// Encaminha também sites clearnet pelo Tor quando o motor está ligado.
    /// Com o motor desligado/iniciando, o proxy recusa clearnet (fail-closed).
    pub route_clearnet_via_tor: bool,
}

/// Preferências de privacidade do navegador.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct PrivacySettings {
    /// Desabilita QUIC/HTTP3.
    pub disable_quic: bool,
    /// Desabilita WebRTC.
    pub disable_webrtc: bool,
    /// Nega permissões de dispositivo (câmera, microfone, etc.).
    pub deny_device_permissions: bool,
    /// HTTPS-Only: o proxy redireciona HTTP puro (porta 80) para HTTPS.
    pub https_only: bool,
    /// Bloqueia cookies de terceiros no WebView2.
    pub block_third_party_cookies: bool,
    /// Corta o Referer para a origem nas requisições do WebView2.
    pub trim_referrer: bool,
}

impl Default for PrivacySettings {
    fn default() -> Self {
        Self {
            disable_quic: true,
            disable_webrtc: true,
            deny_device_permissions: true,
            https_only: true,
            block_third_party_cookies: true,
            trim_referrer: true,
        }
    }
}

/// Preferências do adblock de rede.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct AdblockSettings {
    /// Liga/desliga o bloqueio no proxy (o contador e as listas são mantidos).
    pub enabled: bool,
    /// Sites liberados (hosts normalizados, minúsculos, sem ponto final).
    pub allowlist: Vec<String>,
}

impl Default for AdblockSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            allowlist: Vec::new(),
        }
    }
}

/// Erros do store de configurações.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("unsupported settings schema version {0} (this build supports up to {SCHEMA_VERSION})")]
    UnsupportedVersion(u32),
    #[error("invalid settings: {0}")]
    Invalid(String),
}

/// Store de configurações em arquivo JSON versionado.
pub struct ConfigStore {
    path: PathBuf,
    settings: Settings,
}

impl ConfigStore {
    /// Carrega `path`. Ausente -> defaults gravados no disco. JSON inválido ou
    /// `schema_version > SCHEMA_VERSION` -> move o arquivo para `<path>.bak`
    /// (sobrescrevendo o `.bak` anterior) e grava defaults. `schema_version` 0
    /// (legado) -> migra preenchendo defaults e grava como versão atual.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, ConfigError> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let settings = Settings::default();
                write_atomic(&path, &settings)?;
                return Ok(Self { path, settings });
            }
            Err(err) => return Err(ConfigError::Io(err)),
        };

        // Distingue "schema_version ausente" de uma versão atual explícita:
        // `#[serde(default)]` preencheria o campo com SCHEMA_VERSION.
        let raw: serde_json::Value = match serde_json::from_slice(&bytes) {
            Ok(raw) => raw,
            Err(_) => return recover_with_defaults(path),
        };
        let missing_version = raw
            .as_object()
            .is_some_and(|obj| !obj.contains_key("schema_version"));
        let mut settings: Settings = match serde_json::from_value(raw) {
            Ok(settings) => settings,
            Err(_) => return recover_with_defaults(path),
        };

        if settings.schema_version == SCHEMA_VERSION {
            if missing_version {
                // Arquivo legado anterior ao campo schema_version: regrava na versão atual.
                write_atomic(&path, &settings)?;
            }
            Ok(Self { path, settings })
        } else if settings.schema_version == 0 {
            settings.schema_version = SCHEMA_VERSION;
            settings.validate()?;
            write_atomic(&path, &settings)?;
            Ok(Self { path, settings })
        } else {
            // Versão futura ou não suportada: preserva o original e usa defaults.
            recover_with_defaults(path)
        }
    }

    /// Caminho do arquivo de configurações.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Configurações atualmente carregadas em memória.
    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// Valida e grava atômico (tmp no mesmo diretório + rename).
    /// Em erro, a memória permanece intacta.
    pub fn set(&mut self, next: Settings) -> Result<(), ConfigError> {
        next.validate()?;
        write_atomic(&self.path, &next)?;
        self.settings = next;
        Ok(())
    }

    /// Clona, muta o clone, valida e grava; a memória só muda se gravar com sucesso.
    pub fn update(&mut self, f: impl FnOnce(&mut Settings)) -> Result<(), ConfigError> {
        let mut next = self.settings.clone();
        f(&mut next);
        self.set(next)
    }

    /// Regrava o estado atual em disco.
    pub fn save(&self) -> Result<(), ConfigError> {
        self.settings.validate()?;
        write_atomic(&self.path, &self.settings)
    }
}

/// Preserva o original em `<path>.bak`, grava defaults e devolve o store.
fn recover_with_defaults(path: PathBuf) -> Result<ConfigStore, ConfigError> {
    backup_original(&path)?;
    let settings = Settings::default();
    write_atomic(&path, &settings)?;
    Ok(ConfigStore { path, settings })
}

/// Move `path` para `<path>.bak`, removendo o backup anterior antes
/// (no Windows `rename` não sobrescreve um destino existente).
fn backup_original(path: &Path) -> Result<(), ConfigError> {
    let bak = sibling_path(path, ".bak");
    match fs::remove_file(&bak) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(ConfigError::Io(err)),
    }
    fs::rename(path, &bak)?;
    Ok(())
}

/// Monta `<path><suffix>` anexando ao `OsString` para preservar o nome original.
fn sibling_path(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

/// Serializa `settings` em `<path>.tmp`, sincroniza e renomeia sobre `path`.
/// Em qualquer falha remove o temporário e deixa `path` inalterado.
fn write_atomic(path: &Path, settings: &Settings) -> Result<(), ConfigError> {
    let mut data = serde_json::to_vec_pretty(settings)?;
    data.push(b'\n');
    let tmp = sibling_path(path, ".tmp");
    let result = (|| -> Result<(), ConfigError> {
        let mut file = File::create(&tmp)?;
        file.write_all(&data)?;
        file.sync_all()?;
        // Fecha o handle antes do rename: no Windows um arquivo aberto sem
        // FILE_SHARE_DELETE bloqueia a substituição.
        drop(file);
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests;
