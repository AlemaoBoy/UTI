//! v2.9 — gestão de dados locais (RF-11).
//!
//! Reúne as operações de dados do perfil:
//! - retenção configurável por tipo (histórico, capturas, relatórios `Normal`);
//!   achados `CRITICO` nunca são apagados por retenção;
//! - exportação de relatórios em JSON e HTML preservando rótulo e severidade;
//! - backup criptografado portátil (senha do usuário via [`oni_vault::create_backup`]),
//!   restaurável em outra instalação com a senha correta;
//! - wipe manual confirmado do perfil e do vault.
//!
//! Layout de dados assumido (o mesmo do app):
//! `<data_dir>/config.json`, `history.jsonl`, `permissions.json`,
//! `vault/{vault.bin,keystore.bin,findings/...}`, `profile/`, `captures/`,
//! `exports/`, `backups/oni-backup.oni`.

use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::path::{Component, Path, PathBuf};
use std::time::UNIX_EPOCH;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use oni_config::{DataSettings, Settings};
use oni_store::{HistoryEntry, HistoryStore, StoreError};
use oni_vault::{
    create_backup, open_backup, sanitize_component, wipe_file, FindingMeta, FindingSource,
    FindingsStore, KdfParams, Keystore, Level, Vault, VaultData, VaultError,
};
use serde::{Deserialize, Serialize};

/// Formato do payload interno do backup de perfil.
pub const PROFILE_BACKUP_FORMAT: &str = "oni-profile-backup";
/// Versão do payload interno do backup de perfil.
pub const PROFILE_BACKUP_VERSION: u32 = 1;
/// Formato do JSON exportado de um relatório.
pub const REPORT_EXPORT_FORMAT: &str = "oni-report-export";
/// Versão do JSON exportado de um relatório.
pub const REPORT_EXPORT_VERSION: u32 = 1;
/// Pasta de capturas do perfil.
pub const CAPTURES_DIR_NAME: &str = "captures";
/// Pasta de backups criptografados.
pub const BACKUPS_DIR_NAME: &str = "backups";
/// Nome do arquivo de backup padrão.
pub const BACKUP_FILE_NAME: &str = "oni-backup.oni";
/// Pasta de relatórios exportados.
pub const EXPORTS_DIR_NAME: &str = "exports";
/// Tamanho mínimo da senha de backup (em caracteres).
pub const MIN_BACKUP_PASSWORD_CHARS: usize = 8;
/// Tamanho máximo da senha de backup (em caracteres).
pub const MAX_BACKUP_PASSWORD_CHARS: usize = 128;
/// Tamanho máximo de caminho de backup aceito no IPC.
pub const MAX_BACKUP_PATH_CHARS: usize = 512;
/// Teto de arquivos de evidência incluídos num backup.
pub const MAX_EVIDENCE_FILES: usize = 256;
/// Teto de bytes por arquivo de evidência.
pub const MAX_EVIDENCE_FILE_BYTES: usize = 8 * 1024 * 1024;
/// Teto total de bytes de evidência num backup.
pub const MAX_BACKUP_TOTAL_EVIDENCE_BYTES: usize = 32 * 1024 * 1024;

const MS_PER_DAY: u64 = 86_400_000;

#[derive(Debug, thiserror::Error)]
pub enum DataError {
    #[error("erro de E/S: {0}")]
    Io(#[from] std::io::Error),
    #[error("erro do vault: {0}")]
    Vault(#[from] VaultError),
    #[error("erro de histórico: {0}")]
    Store(#[from] StoreError),
    #[error("JSON inválido: {0}")]
    Json(#[from] serde_json::Error),
    #[error("confirmação obrigatória: {0}")]
    ConfirmationRequired(String),
    #[error("entrada inválida: {0}")]
    InvalidInput(String),
    #[error("não encontrado: {0}")]
    NotFound(String),
}

/// Caminho do `config.json` do perfil.
pub fn settings_path(data_dir: &Path) -> PathBuf {
    data_dir.join("config.json")
}

/// Caminho do `history.jsonl` do perfil.
pub fn history_path(data_dir: &Path) -> PathBuf {
    data_dir.join("history.jsonl")
}

/// Caminho do `permissions.json` do perfil.
pub fn permissions_path(data_dir: &Path) -> PathBuf {
    data_dir.join("permissions.json")
}

/// Pasta do vault cifrado e do keystore do SO.
pub fn vault_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("vault")
}

/// Pasta do perfil do WebView2.
pub fn profile_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("profile")
}

/// Pasta de capturas.
pub fn captures_dir(data_dir: &Path) -> PathBuf {
    data_dir.join(CAPTURES_DIR_NAME)
}

/// Pasta de backups criptografados.
pub fn backups_dir(data_dir: &Path) -> PathBuf {
    data_dir.join(BACKUPS_DIR_NAME)
}

/// Caminho padrão do arquivo de backup criptografado.
pub fn default_backup_path(data_dir: &Path) -> PathBuf {
    backups_dir(data_dir).join(BACKUP_FILE_NAME)
}

/// Pasta de relatórios exportados.
pub fn exports_dir(data_dir: &Path) -> PathBuf {
    data_dir.join(EXPORTS_DIR_NAME)
}

/// Store de achados sobre `<data_dir>/vault/findings/`.
pub fn findings_store(data_dir: &Path) -> FindingsStore {
    FindingsStore::new(vault_dir(data_dir))
}

/// Valida a senha de backup: 8..=128 caracteres, sem caracteres de controle.
pub fn validate_backup_password(password: &str) -> Result<(), DataError> {
    let len = password.chars().count();
    if len < MIN_BACKUP_PASSWORD_CHARS {
        return Err(DataError::InvalidInput(format!(
            "senha de backup curta demais (mínimo {MIN_BACKUP_PASSWORD_CHARS} caracteres)"
        )));
    }
    if len > MAX_BACKUP_PASSWORD_CHARS {
        return Err(DataError::InvalidInput(format!(
            "senha de backup longa demais (máximo {MAX_BACKUP_PASSWORD_CHARS} caracteres)"
        )));
    }
    if password.chars().any(|c| c.is_control()) {
        return Err(DataError::InvalidInput(
            "senha de backup contém caracteres de controle".into(),
        ));
    }
    Ok(())
}

fn days_ms(days: u32) -> u64 {
    u64::from(days).saturating_mul(MS_PER_DAY)
}

/// Resumo do que a retenção removeu numa execução.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RetentionReport {
    pub history_removed: usize,
    pub captures_removed: usize,
    pub reports_removed: usize,
}

/// Aplica a retenção configurada por tipo.
///
/// `0` dias desliga a retenção daquele tipo. Relatórios/achados só removem
/// `Normal`; `CRITICO` nunca é tocado por retenção.
pub fn apply_retention(
    data_dir: &Path,
    settings: &DataSettings,
    now_ms: u64,
) -> Result<RetentionReport, DataError> {
    settings
        .validate()
        .map_err(|err| DataError::InvalidInput(err.to_string()))?;
    let mut report = RetentionReport::default();

    if settings.history_days > 0 {
        let path = history_path(data_dir);
        if path.exists() {
            let mut store = HistoryStore::open(&path)?;
            let cutoff = now_ms.saturating_sub(days_ms(settings.history_days));
            report.history_removed = store.prune_older_than(cutoff)?;
        }
    }

    if settings.captures_days > 0 {
        let cutoff = now_ms.saturating_sub(days_ms(settings.captures_days));
        report.captures_removed = prune_captures(&captures_dir(data_dir), cutoff)?;
    }

    if settings.reports_days > 0 {
        let store = findings_store(data_dir);
        let removed = store.apply_retention(u64::from(settings.reports_days), now_ms)?;
        report.reports_removed = removed.len();
    }

    Ok(report)
}

fn prune_captures(dir: &Path, cutoff_ms: u64) -> Result<usize, DataError> {
    if !dir.is_dir() {
        return Ok(0);
    }
    let mut removed = 0;
    prune_captures_inner(dir, cutoff_ms, &mut removed)?;
    Ok(removed)
}

fn prune_captures_inner(dir: &Path, cutoff_ms: u64, removed: &mut usize) -> Result<(), DataError> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err.into()),
    };
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            prune_captures_inner(&path, cutoff_ms, removed)?;
            if fs::read_dir(&path)?.next().is_none() {
                let _ = fs::remove_dir(&path);
            }
        } else if file_type.is_file() {
            let modified_ms = fs::metadata(&path)?
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            if modified_ms < cutoff_ms {
                match fs::remove_file(&path) {
                    Ok(()) => *removed += 1,
                    Err(err) if err.kind() == ErrorKind::NotFound => {}
                    Err(err) => return Err(err.into()),
                }
            }
        }
    }
    Ok(())
}

// ------------------------------------------------------------ exportação

/// Relatório pronto para gravar em disco (`<rótulo>.<ext>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportedReport {
    pub filename: String,
    pub content: String,
}

/// Nome de arquivo seguro mantendo o rótulo (`Site <host> CRITICO.html`).
pub fn report_filename(label: &str, extension: &str) -> String {
    let safe = sanitize_component(label);
    format!("{safe}.{extension}")
}

/// `NORMAL` ou `CRITICO` — o mesmo valor gravado no índice e no JSON.
pub fn level_name(level: Level) -> &'static str {
    match level {
        Level::Normal => "NORMAL",
        Level::Critico => "CRITICO",
    }
}

fn source_name(source: FindingSource) -> &'static str {
    match source {
        FindingSource::AutoOnion => "auto_onion",
        FindingSource::ManualClearnet => "manual_clearnet",
    }
}

fn finding_folder(store: &FindingsStore, meta: &FindingMeta) -> PathBuf {
    store
        .root()
        .join("findings")
        .join(meta.level.dir_name())
        .join(&meta.label)
}

fn read_report_json(store: &FindingsStore, meta: &FindingMeta) -> serde_json::Value {
    let path = finding_folder(store, meta).join("report.json");
    fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or(serde_json::Value::Null)
}

fn get_meta(store: &FindingsStore, id: &str) -> Result<FindingMeta, DataError> {
    store
        .get(id)?
        .ok_or_else(|| DataError::NotFound(format!("achado '{id}'")))
}

/// Exporta um relatório em JSON preservando `label` e `level` (`NORMAL`/`CRITICO`).
pub fn export_report_json(store: &FindingsStore, id: &str) -> Result<ExportedReport, DataError> {
    let meta = get_meta(store, id)?;
    let report = read_report_json(store, &meta);
    let value = serde_json::json!({
        "format": REPORT_EXPORT_FORMAT,
        "version": REPORT_EXPORT_VERSION,
        "label": meta.label,
        "level": level_name(meta.level),
        "critical": meta.level == Level::Critico,
        "finding": &meta,
        "report": report,
    });
    let mut content = serde_json::to_string_pretty(&value)?;
    content.push('\n');
    Ok(ExportedReport {
        filename: report_filename(&meta.label, "json"),
        content,
    })
}

/// Exporta um relatório em HTML autocontido; `CRITICO` recebe banner e caixa
/// vermelhos, `Normal` fica com badge neutro.
pub fn export_report_html(store: &FindingsStore, id: &str) -> Result<ExportedReport, DataError> {
    let meta = get_meta(store, id)?;
    let report = read_report_json(store, &meta);
    Ok(ExportedReport {
        filename: report_filename(&meta.label, "html"),
        content: render_report_html(&meta, &report),
    })
}

/// Exporta todos os achados em JSON e HTML para `out_dir`, na ordem do store
/// (`CRITICO` primeiro). Devolve os caminhos gravados nessa ordem.
pub fn export_all_reports(store: &FindingsStore, out_dir: &Path) -> Result<Vec<PathBuf>, DataError> {
    fs::create_dir_all(out_dir)?;
    let mut written = Vec::new();
    for meta in store.list()? {
        let json = export_report_json(store, &meta.id)?;
        let html = export_report_html(store, &meta.id)?;
        let json_path = out_dir.join(&json.filename);
        let html_path = out_dir.join(&html.filename);
        fs::write(&json_path, json.content.as_bytes())?;
        fs::write(&html_path, html.content.as_bytes())?;
        written.push(json_path);
        written.push(html_path);
    }
    Ok(written)
}

fn esc(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn render_report_html(meta: &FindingMeta, report: &serde_json::Value) -> String {
    let critical = meta.level == Level::Critico;
    let severity_class = if critical { "critico" } else { "normal" };
    let level_text = level_name(meta.level);
    let label = esc(&meta.label);
    let banner = if critical {
        "<div class=\"banner critico\">CRITICO — achado de severidade crítica</div>\n"
    } else {
        ""
    };
    let box_class = if critical { "box critico" } else { "box" };
    let report_text = serde_json::to_string_pretty(report)
        .unwrap_or_else(|_| "null".to_string());
    let rows = [
        ("Rótulo", meta.label.clone()),
        ("Nível", level_text.to_string()),
        ("Host", meta.host.clone()),
        ("URL", meta.url.clone()),
        ("Título", meta.title.clone()),
        ("Origem", source_name(meta.source).to_string()),
        ("Categoria", meta.category.clone()),
        ("Regra", meta.rule_id.clone()),
        ("Capturado em (ms)", meta.captured_at_ms.to_string()),
        ("Hash da evidência", meta.evidence_hash.clone()),
        ("Status", meta.status.clone()),
        ("ID", meta.id.clone()),
    ];
    let mut rows_html = String::new();
    for (key, value) in rows {
        rows_html.push_str(&format!(
            "<tr><th>{}</th><td>{}</td></tr>\n",
            esc(key),
            esc(&value)
        ));
    }
    format!(
        "<!doctype html>\n<html lang=\"pt-BR\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\n<title>{label}</title>\n<style>\nbody{{font-family:system-ui,-apple-system,'Segoe UI',sans-serif;margin:0;padding:0;background:#f8fafc;color:#111827;}}\n.banner{{padding:14px 24px;font-weight:700;letter-spacing:.02em;}}\n.banner.critico{{background:#b91c1c;color:#ffffff;border-bottom:4px solid #7f1d1d;}}\nmain{{max-width:880px;margin:24px auto;padding:0 16px;}}\nh1{{font-size:1.5rem;margin:0 0 12px;}}\n.badge{{display:inline-block;padding:2px 10px;border-radius:999px;font-size:.85rem;font-weight:700;}}\n.badge.critico{{background:#b91c1c;color:#ffffff;}}\n.badge.normal{{background:#e5e7eb;color:#111827;}}\n.box{{background:#ffffff;border:1px solid #d1d5db;border-radius:10px;padding:16px 20px;margin:16px 0;}}\n.box.critico{{border:2px solid #b91c1c;background:#fef2f2;}}\ntable{{border-collapse:collapse;width:100%;}}\nth,td{{text-align:left;padding:6px 8px;border-bottom:1px solid #e5e7eb;vertical-align:top;word-break:break-word;}}\nth{{width:180px;color:#374151;}}\npre{{white-space:pre-wrap;word-break:break-word;background:#0f172a;color:#e2e8f0;padding:16px;border-radius:10px;overflow:auto;}}\n</style>\n</head>\n<body>\n{banner}<main>\n<div class=\"{box_class}\">\n<h1>{label} {badge}</h1>\n<span class=\"badge {severity_class}\">{level_text}</span>\n</div>\n<div class=\"{box_class}\">\n<table>\n{rows_html}</table>\n</div>\n<div class=\"{box_class}\">\n<h2>Relatório</h2>\n<pre>{report}</pre>\n</div>\n</main>\n</body>\n</html>\n",
        label = label,
        badge = format!("<span class=\"badge {severity_class}\">{level_text}</span>"),
        report = esc(&report_text),
    )
}

// --------------------------------------------------------------- backup

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EvidenceFile {
    path: String,
    data_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FindingBackup {
    meta: FindingMeta,
    report_b64: String,
    #[serde(default)]
    evidence: Vec<EvidenceFile>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
struct ProfileBackup {
    format: String,
    version: u32,
    created_at_ms: u64,
    config: Option<Settings>,
    history: Vec<HistoryEntry>,
    vault: VaultData,
    findings: Vec<FindingBackup>,
}

impl Default for ProfileBackup {
    fn default() -> Self {
        Self {
            format: PROFILE_BACKUP_FORMAT.to_string(),
            version: PROFILE_BACKUP_VERSION,
            created_at_ms: 0,
            config: None,
            history: Vec::new(),
            vault: VaultData::default(),
            findings: Vec::new(),
        }
    }
}

/// Resultado da criação de um backup criptografado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupInfo {
    pub path: PathBuf,
    pub size_bytes: u64,
    pub created_at_ms: u64,
    pub history_entries: usize,
    pub findings: usize,
    pub secrets: usize,
    pub items: usize,
}

/// Resumo do que um restore aplicou no perfil.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RestoreReport {
    pub config_restored: bool,
    pub history_restored: usize,
    pub findings_restored: usize,
    pub vault_restored: bool,
    pub secrets_restored: usize,
    pub items_restored: usize,
}

/// Resumo do estado de dados exibido na página de configurações.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileSummary {
    pub findings_total: usize,
    pub findings_critico: usize,
    pub backup_exists: bool,
    pub backup_size_bytes: u64,
}

/// Conta achados do vault e verifica se há backup criptografado padrão.
pub fn profile_summary(data_dir: &Path) -> ProfileSummary {
    let mut summary = ProfileSummary::default();
    if let Ok(list) = findings_store(data_dir).list() {
        summary.findings_total = list.len();
        summary.findings_critico = list
            .iter()
            .filter(|meta| meta.level == Level::Critico)
            .count();
    }
    if let Ok(meta) = fs::metadata(default_backup_path(data_dir)) {
        if meta.is_file() {
            summary.backup_exists = true;
            summary.backup_size_bytes = meta.len();
        }
    }
    summary
}

/// Lê a configuração atual do disco, se existir.
fn read_config(data_dir: &Path) -> Result<Option<Settings>, DataError> {
    let path = settings_path(data_dir);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    let settings: Settings = serde_json::from_slice(&bytes)?;
    settings
        .validate()
        .map_err(|err| DataError::InvalidInput(format!("configuração inválida no backup: {err}")))?;
    Ok(Some(settings))
}

fn read_history(data_dir: &Path) -> Result<Vec<HistoryEntry>, DataError> {
    let path = history_path(data_dir);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let store = HistoryStore::open(&path)?;
    Ok(store.entries()?)
}

fn read_vault(data_dir: &Path) -> Result<VaultData, DataError> {
    let dir = vault_dir(data_dir);
    let vault_path = dir.join("vault.bin");
    if !vault_path.exists() {
        return Ok(VaultData::default());
    }
    let keystore_path = dir.join("keystore.bin");
    if !keystore_path.exists() {
        return Err(DataError::InvalidInput(
            "vault presente sem keystore do SO".into(),
        ));
    }
    let key = Keystore::load_or_create(&keystore_path)?;
    let vault = Vault::open(&vault_path, &crate::ai::vault_password(&key))?;
    Ok(vault.data().clone())
}

fn collect_evidence(
    base: &Path,
    dir: &Path,
    out: &mut Vec<EvidenceFile>,
    total_bytes: &mut usize,
) -> Result<(), DataError> {
    if !dir.is_dir() {
        return Ok(());
    }
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            collect_evidence(base, &path, out, total_bytes)?;
        } else if file_type.is_file() {
            if out.len() >= MAX_EVIDENCE_FILES {
                return Err(DataError::InvalidInput(format!(
                    "backup excede o teto de {MAX_EVIDENCE_FILES} arquivos de evidência"
                )));
            }
            let len = entry.metadata()?.len() as usize;
            if len > MAX_EVIDENCE_FILE_BYTES {
                return Err(DataError::InvalidInput(format!(
                    "arquivo de evidência maior que {MAX_EVIDENCE_FILE_BYTES} bytes"
                )));
            }
            *total_bytes = total_bytes.saturating_add(len);
            if *total_bytes > MAX_BACKUP_TOTAL_EVIDENCE_BYTES {
                return Err(DataError::InvalidInput(
                    "evidências excedem o teto total do backup".into(),
                ));
            }
            let relative = path
                .strip_prefix(base)
                .map_err(|_| DataError::InvalidInput("caminho de evidência inválido".into()))?;
            let mut parts = Vec::new();
            for component in relative.components() {
                match component {
                    Component::Normal(part) => {
                        parts.push(part.to_string_lossy().replace('\\', "/"))
                    }
                    _ => {
                        return Err(DataError::InvalidInput(
                            "caminho de evidência inválido".into(),
                        ))
                    }
                }
            }
            let data = fs::read(&path)?;
            out.push(EvidenceFile {
                path: parts.join("/"),
                data_b64: B64.encode(data),
            });
        }
    }
    Ok(())
}

fn collect_findings(data_dir: &Path) -> Result<Vec<FindingBackup>, DataError> {
    let store = findings_store(data_dir);
    let mut out = Vec::new();
    for meta in store.list()? {
        let folder = finding_folder(&store, &meta);
        let report_path = folder.join("report.json");
        let report = match fs::read(&report_path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == ErrorKind::NotFound => Vec::new(),
            Err(err) => return Err(err.into()),
        };
        let mut evidence = Vec::new();
        let mut total_bytes = 0usize;
        collect_evidence(&folder.join("evidence"), &folder.join("evidence"), &mut evidence, &mut total_bytes)?;
        out.push(FindingBackup {
            meta,
            report_b64: B64.encode(report),
            evidence,
        });
    }
    Ok(out)
}

/// Coleta o payload lógico do perfil (config, histórico, vault e achados).
fn collect_backup(data_dir: &Path, now_ms: u64) -> Result<ProfileBackup, DataError> {
    Ok(ProfileBackup {
        format: PROFILE_BACKUP_FORMAT.to_string(),
        version: PROFILE_BACKUP_VERSION,
        created_at_ms: now_ms,
        config: read_config(data_dir)?,
        history: read_history(data_dir)?,
        vault: read_vault(data_dir)?,
        findings: collect_findings(data_dir)?,
    })
}

fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> Result<(), DataError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let result = (|| -> Result<(), DataError> {
        let mut file = File::create(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Cria um backup criptografado do perfil em `<data_dir>/backups/oni-backup.oni`.
///
/// O envelope usa a senha fornecida (Argon2id + XChaCha20-Poly1305) e não
/// depende do keystore do SO, então restaura em outra instalação.
pub fn create_backup_file(
    data_dir: &Path,
    password: &str,
    kdf: KdfParams,
    now_ms: u64,
) -> Result<BackupInfo, DataError> {
    validate_backup_password(password)?;
    let payload = collect_backup(data_dir, now_ms)?;
    let plaintext = serde_json::to_vec(&payload)?;
    let envelope = create_backup(password, kdf, &plaintext)?;
    let path = default_backup_path(data_dir);
    write_bytes_atomic(&path, &envelope)?;
    Ok(BackupInfo {
        path,
        size_bytes: envelope.len() as u64,
        created_at_ms: now_ms,
        history_entries: payload.history.len(),
        findings: payload.findings.len(),
        secrets: payload.vault.secrets.len(),
        items: payload.vault.items.len(),
    })
}

fn validate_evidence_path(raw: &str) -> Result<PathBuf, DataError> {
    if raw.is_empty() || raw.len() > MAX_BACKUP_PATH_CHARS {
        return Err(DataError::InvalidInput(
            "caminho de evidência inválido no backup".into(),
        ));
    }
    let mut path = PathBuf::new();
    for segment in raw.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(DataError::InvalidInput(
                "caminho de evidência inválido no backup".into(),
            ));
        }
        if sanitize_component(segment) != segment {
            return Err(DataError::InvalidInput(
                "caminho de evidência inválido no backup".into(),
            ));
        }
        path.push(segment);
    }
    Ok(path)
}

/// Restaura um backup criptografado para `data_dir` (tipicamente instalação nova).
///
/// Senha errada ou envelope adulterado retorna [`DataError::Vault`] com
/// [`VaultError::WrongPassword`] antes de qualquer escrita.
pub fn restore_backup_bytes(
    data_dir: &Path,
    password: &str,
    bytes: &[u8],
    _now_ms: u64,
) -> Result<RestoreReport, DataError> {
    validate_backup_password(password)?;
    let plaintext = open_backup(password, bytes)?;
    let payload: ProfileBackup = serde_json::from_slice(&plaintext)?;
    if payload.format != PROFILE_BACKUP_FORMAT {
        return Err(DataError::InvalidInput(format!(
            "formato de backup inesperado: {:?}",
            payload.format
        )));
    }
    if payload.version != PROFILE_BACKUP_VERSION {
        return Err(DataError::InvalidInput(format!(
            "versão de backup não suportada: {}",
            payload.version
        )));
    }

    // Validação completa antes de qualquer escrita no destino.
    if let Some(settings) = &payload.config {
        settings
            .validate()
            .map_err(|err| DataError::InvalidInput(format!("configuração inválida: {err}")))?;
    }
    let mut decoded_findings = Vec::with_capacity(payload.findings.len());
    for finding in &payload.findings {
        if finding.meta.id.trim().is_empty() {
            return Err(DataError::InvalidInput(
                "achado sem id no backup".into(),
            ));
        }
        let report = B64
            .decode(&finding.report_b64)
            .map_err(|_| DataError::InvalidInput("relatório em base64 inválido".into()))?;
        let mut evidence = Vec::with_capacity(finding.evidence.len());
        for file in &finding.evidence {
            let relative = validate_evidence_path(&file.path)?;
            let data = B64
                .decode(&file.data_b64)
                .map_err(|_| DataError::InvalidInput("evidência em base64 inválida".into()))?;
            evidence.push((relative, data));
        }
        decoded_findings.push((finding.meta.clone(), report, evidence));
    }
    let store = findings_store(data_dir);
    let existing_ids: std::collections::BTreeSet<String> = store
        .list()?
        .into_iter()
        .map(|meta| meta.id)
        .collect();
    for (meta, _, _) in &decoded_findings {
        if existing_ids.contains(&meta.id) {
            return Err(DataError::Vault(VaultError::AlreadyExists(format!(
                "finding '{}'",
                meta.id
            ))));
        }
    }

    let mut report = RestoreReport::default();

    if let Some(settings) = &payload.config {
        let mut data = serde_json::to_vec_pretty(settings)?;
        data.push(b'\n');
        write_bytes_atomic(&settings_path(data_dir), &data)?;
        report.config_restored = true;
    }

    {
        let mut history_data = Vec::new();
        for entry in &payload.history {
            let line = serde_json::to_string(entry)?;
            history_data.extend_from_slice(line.as_bytes());
            history_data.push(b'\n');
        }
        write_bytes_atomic(&history_path(data_dir), &history_data)?;
        report.history_restored = payload.history.len();
    }

    for (meta, report_bytes, evidence) in &decoded_findings {
        let saved = store.save(meta, report_bytes)?;
        for (relative, data) in evidence {
            let target = saved.evidence_dir.join(relative);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&target, data)?;
        }
        report.findings_restored += 1;
    }

    if !payload.vault.secrets.is_empty() || !payload.vault.items.is_empty() {
        let dir = vault_dir(data_dir);
        fs::create_dir_all(&dir)?;
        let key = Keystore::load_or_create(dir.join("keystore.bin"))?;
        let vault_password = crate::ai::vault_password(&key);
        let vault_path = dir.join("vault.bin");
        let mut vault = if vault_path.exists() {
            Vault::open(&vault_path, &vault_password)?
        } else {
            match Vault::create(&vault_path, &vault_password, KdfParams::default()) {
                Ok(vault) => vault,
                Err(VaultError::AlreadyExists(_)) => Vault::open(&vault_path, &vault_password)?,
                Err(err) => return Err(err.into()),
            }
        };
        *vault.data_mut() = payload.vault.clone();
        vault.save()?;
        report.vault_restored = true;
        report.secrets_restored = payload.vault.secrets.len();
        report.items_restored = payload.vault.items.len();
    }

    Ok(report)
}

/// Lê e restaura o arquivo de backup em `backup_path`.
pub fn restore_backup_file(
    data_dir: &Path,
    password: &str,
    backup_path: &Path,
    now_ms: u64,
) -> Result<RestoreReport, DataError> {
    let bytes = fs::read(backup_path)?;
    restore_backup_bytes(data_dir, password, &bytes, now_ms)
}

// ----------------------------------------------------------------- wipe

/// Resultado de um wipe manual confirmado.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WipeReport {
    pub files_wiped: usize,
    pub dirs_removed: usize,
    pub locked: usize,
}

/// Apaga os dados locais do perfil e do vault (RF-11).
///
/// Exige `confirm == true`; sem confirmação retorna
/// [`DataError::ConfirmationRequired`] sem tocar em nada. O backup
/// criptografado em `backups/` é preservado (protegido pela senha do usuário).
pub fn wipe_profile(data_dir: &Path, confirm: bool) -> Result<WipeReport, DataError> {
    if !confirm {
        return Err(DataError::ConfirmationRequired(
            "wipe exige confirmação manual explícita".into(),
        ));
    }
    let mut report = WipeReport::default();

    for path in [
        settings_path(data_dir),
        history_path(data_dir),
        permissions_path(data_dir),
    ] {
        if path.exists() {
            wipe_file(&path)?;
            report.files_wiped += 1;
        }
    }

    for dir in [
        vault_dir(data_dir),
        profile_dir(data_dir),
        captures_dir(data_dir),
        exports_dir(data_dir),
    ] {
        wipe_tree(&dir, &mut report);
    }

    Ok(report)
}

fn wipe_tree(dir: &Path, report: &mut WipeReport) {
    if !dir.exists() {
        return;
    }
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => {
            report.locked += 1;
            return;
        }
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else {
            report.locked += 1;
            continue;
        };
        if file_type.is_dir() {
            wipe_tree(&path, report);
            match fs::remove_dir(&path) {
                Ok(()) => report.dirs_removed += 1,
                Err(_) => report.locked += 1,
            }
        } else if file_type.is_file() {
            match wipe_file(&path) {
                Ok(()) => report.files_wiped += 1,
                Err(_) => report.locked += 1,
            }
        }
    }
    match fs::remove_dir(dir) {
        Ok(()) => report.dirs_removed += 1,
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(_) => report.locked += 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oni_store::HistoryStore;
    use oni_vault::FindingSource;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::{Duration, SystemTime};

    static NEXT_ID: AtomicU32 = AtomicU32::new(1);

    fn temp_dir(label: &str) -> PathBuf {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "oni-data-test-{}-{}-{}",
            std::process::id(),
            label,
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn meta(id: &str, host: &str, level: Level, captured_at_ms: u64) -> FindingMeta {
        FindingMeta {
            id: id.to_string(),
            label: String::new(),
            level,
            host: host.to_string(),
            url: format!("https://{host}/"),
            title: format!("Achado {id}"),
            source: FindingSource::ManualClearnet,
            category: "teste".to_string(),
            rule_id: "test-rule".to_string(),
            captured_at_ms,
            evidence_hash: "hash".to_string(),
            status: "novo".to_string(),
        }
    }

    #[test]
    fn retention_prunes_history_captures_and_normal_only() {
        let dir = temp_dir("retention");
        let now = 1_800_000_000_000u64;
        let old = now - 10 * MS_PER_DAY;
        let recent = now - MS_PER_DAY;

        let mut history = HistoryStore::open(history_path(&dir)).unwrap();
        history
            .append("https://old.example/", "Velho", old)
            .unwrap();
        history
            .append("https://new.example/", "Novo", recent)
            .unwrap();

        let caps = captures_dir(&dir);
        fs::create_dir_all(caps.join("sub")).unwrap();
        let old_cap = caps.join("velha.png");
        let new_cap = caps.join("nova.png");
        let old_cap_sub = caps.join("sub").join("antiga.png");
        fs::write(&old_cap, b"old").unwrap();
        fs::write(&new_cap, b"new").unwrap();
        fs::write(&old_cap_sub, b"old-sub").unwrap();
        let old_time = SystemTime::UNIX_EPOCH + Duration::from_millis(old);
        let new_time = SystemTime::UNIX_EPOCH + Duration::from_millis(recent);
        File::options()
            .write(true)
            .open(&old_cap)
            .unwrap()
            .set_modified(old_time)
            .unwrap();
        File::options()
            .write(true)
            .open(&old_cap_sub)
            .unwrap()
            .set_modified(old_time)
            .unwrap();
        File::options()
            .write(true)
            .open(&new_cap)
            .unwrap()
            .set_modified(new_time)
            .unwrap();

        let store = findings_store(&dir);
        store
            .save(&meta("old-normal", "old.example", Level::Normal, old), b"{\"a\":1}")
            .unwrap();
        store
            .save(&meta("new-normal", "new.example", Level::Normal, recent), b"{\"b\":2}")
            .unwrap();
        store
            .save(&meta("old-critico", "crit.example", Level::Critico, old), b"{\"c\":3}")
            .unwrap();

        let settings = DataSettings {
            history_days: 5,
            captures_days: 5,
            reports_days: 5,
        };
        let report = apply_retention(&dir, &settings, now).unwrap();
        assert_eq!(report.history_removed, 1);
        assert_eq!(report.captures_removed, 2);
        assert_eq!(report.reports_removed, 1);

        let entries = HistoryStore::open(history_path(&dir))
            .unwrap()
            .entries()
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].url, "https://new.example/");
        assert!(!old_cap.exists());
        assert!(!old_cap_sub.exists());
        assert!(new_cap.exists());

        let remaining: Vec<String> = store
            .list()
            .unwrap()
            .into_iter()
            .map(|m| m.id)
            .collect();
        assert!(remaining.contains(&"new-normal".to_string()));
        assert!(remaining.contains(&"old-critico".to_string()));
        assert!(!remaining.contains(&"old-normal".to_string()));
        // CRITICO sempre primeiro.
        assert_eq!(store.list().unwrap()[0].id, "old-critico");

        // 0 dias desliga a retenção do tipo.
        let off = DataSettings {
            history_days: 0,
            captures_days: 0,
            reports_days: 0,
        };
        store
            .save(&meta("old-normal-2", "old2.example", Level::Normal, old), b"{}")
            .unwrap();
        let noop = apply_retention(&dir, &off, now).unwrap();
        assert_eq!(noop, RetentionReport::default());
        assert!(store.list().unwrap().iter().any(|m| m.id == "old-normal-2"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn export_json_and_html_keep_label_and_severity() {
        let dir = temp_dir("export");
        let store = findings_store(&dir);
        store
            .save(
                &meta("crit-1", "abc.onion", Level::Critico, 1000),
                br#"{"summary":"token exposto","count":1}"#,
            )
            .unwrap();
        store
            .save(
                &meta("norm-1", "def.example", Level::Normal, 2000),
                br#"{"summary":"header faltando"}"#,
            )
            .unwrap();

        let crit_json = export_report_json(&store, "crit-1").unwrap();
        assert_eq!(crit_json.filename, "Site abc.onion CRITICO.json");
        let parsed: serde_json::Value = serde_json::from_str(&crit_json.content).unwrap();
        assert_eq!(parsed["label"], "Site abc.onion CRITICO");
        assert_eq!(parsed["level"], "CRITICO");
        assert_eq!(parsed["critical"], true);
        assert_eq!(parsed["report"]["summary"], "token exposto");

        let crit_html = export_report_html(&store, "crit-1").unwrap();
        assert_eq!(crit_html.filename, "Site abc.onion CRITICO.html");
        assert!(crit_html.content.contains("Site abc.onion CRITICO"));
        assert!(crit_html.content.contains("banner critico"));
        assert!(crit_html.content.contains("box critico"));
        assert!(crit_html.content.contains("CRITICO"));
        assert!(crit_html.content.contains("#b91c1c"));

        let norm_json = export_report_json(&store, "norm-1").unwrap();
        assert_eq!(norm_json.filename, "Site def.example Normal.json");
        let parsed: serde_json::Value = serde_json::from_str(&norm_json.content).unwrap();
        assert_eq!(parsed["label"], "Site def.example Normal");
        assert_eq!(parsed["level"], "NORMAL");
        assert_eq!(parsed["critical"], false);

        let norm_html = export_report_html(&store, "norm-1").unwrap();
        assert_eq!(norm_html.filename, "Site def.example Normal.html");
        assert!(norm_html.content.contains("Site def.example Normal"));
        assert!(!norm_html.content.contains("banner critico"));
        assert!(norm_html.content.contains("badge normal"));

        let out = dir.join("exports");
        let written = export_all_reports(&store, &out).unwrap();
        assert_eq!(written.len(), 4);
        assert!(written[0].ends_with("Site abc.onion CRITICO.json"));
        assert!(written[1].ends_with("Site abc.onion CRITICO.html"));
        assert!(written[2].ends_with("Site def.example Normal.json"));
        assert!(written[3].ends_with("Site def.example Normal.html"));
        assert!(out.join("Site abc.onion CRITICO.html").exists());

        // escapa HTML do relatório
        let escaped = esc("<script>");
        assert_eq!(escaped, "&lt;script&gt;");

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn backup_restores_into_fresh_install_and_rejects_wrong_password() {
        use oni_config::ConfigStore;

        let src = temp_dir("backup-src");
        let now = 1_800_000_000_000u64;
        let old = now - 10 * MS_PER_DAY;

        let mut config = ConfigStore::open(settings_path(&src)).unwrap();
        config
            .update(|settings| {
                settings.data.history_days = 11;
                settings.data.captures_days = 22;
                settings.data.reports_days = 33;
                settings.privacy.trim_referrer = false;
            })
            .unwrap();

        let mut history = HistoryStore::open(history_path(&src)).unwrap();
        history
            .append("https://a.example/", "A", now - 2000)
            .unwrap();
        history
            .append("https://b.example/", "B", now - 1000)
            .unwrap();

        let vault_root = vault_dir(&src);
        fs::create_dir_all(&vault_root).unwrap();
        let key = Keystore::load_or_create(vault_root.join("keystore.bin")).unwrap();
        let mut vault = Vault::create(
            vault_root.join("vault.bin"),
            &crate::ai::vault_password(&key),
            KdfParams::default(),
        )
        .unwrap();
        let secret = "sk-test-backup-secret-987654";
        vault.set_secret("ai.key.deepseek", secret);
        vault.put_item("ai.history", serde_json::json!([{"role":"user","content":"oi"}]));
        vault.save().unwrap();
        drop(vault);

        let store = findings_store(&src);
        let saved = store
            .save(
                &meta("crit-bkp", "xyz.onion", Level::Critico, now - 500),
                r#"{"summary":"crítico"}"#.as_bytes(),
            )
            .unwrap();
        fs::write(saved.evidence_dir.join("evidence.txt"), b"prova").unwrap();
        store
            .save(
                &meta("norm-old", "old.example", Level::Normal, old),
                br#"{"summary":"normal velho"}"#,
            )
            .unwrap();

        let pass = "senha-backup-123";
        let info = create_backup_file(&src, pass, KdfParams::default(), now).unwrap();
        assert_eq!(info.path, default_backup_path(&src));
        assert_eq!(info.history_entries, 2);
        assert_eq!(info.findings, 2);
        assert_eq!(info.secrets, 1);
        assert_eq!(info.items, 1);
        let raw_backup = fs::read_to_string(&info.path).unwrap();
        assert!(!raw_backup.contains(secret));
        assert!(!raw_backup.contains(pass));
        assert!(!raw_backup.contains("token"));

        let fresh = temp_dir("backup-fresh");
        let report =
            restore_backup_file(&fresh, pass, &info.path, now + 1).unwrap();
        assert!(report.config_restored);
        assert_eq!(report.history_restored, 2);
        assert_eq!(report.findings_restored, 2);
        assert!(report.vault_restored);
        assert_eq!(report.secrets_restored, 1);
        assert_eq!(report.items_restored, 1);

        let restored_config = ConfigStore::open(settings_path(&fresh)).unwrap();
        assert_eq!(restored_config.settings().data.history_days, 11);
        assert_eq!(restored_config.settings().data.captures_days, 22);
        assert_eq!(restored_config.settings().data.reports_days, 33);
        assert!(!restored_config.settings().privacy.trim_referrer);

        let restored_history = HistoryStore::open(history_path(&fresh))
            .unwrap()
            .entries()
            .unwrap();
        assert_eq!(restored_history.len(), 2);
        assert_eq!(restored_history[0].url, "https://a.example/");
        assert_eq!(restored_history[1].url, "https://b.example/");

        let restored_store = findings_store(&fresh);
        let list = restored_store.list().unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].id, "crit-bkp");
        assert_eq!(list[0].level, Level::Critico);
        assert_eq!(list[0].label, "Site xyz.onion CRITICO");
        let crit_folder = restored_store.root().join("findings").join("critico").join("Site xyz.onion CRITICO");
        assert_eq!(
            fs::read(crit_folder.join("report.json")).unwrap(),
            r#"{"summary":"crítico"}"#.as_bytes()
        );
        assert_eq!(
            fs::read(crit_folder.join("evidence").join("evidence.txt")).unwrap(),
            b"prova"
        );

        let fresh_key =
            Keystore::load_or_create(vault_dir(&fresh).join("keystore.bin")).unwrap();
        let restored_vault = Vault::open(
            vault_dir(&fresh).join("vault.bin"),
            &crate::ai::vault_password(&fresh_key),
        )
        .unwrap();
        assert_eq!(restored_vault.secret("ai.key.deepseek"), Some(secret));
        assert!(restored_vault.item("ai.history").is_some());

        // Senha errada não escreve nada na instalação nova.
        let wrong = temp_dir("backup-wrong");
        let err = restore_backup_file(&wrong, "senha-errada-999", &info.path, now).unwrap_err();
        assert!(matches!(
            err,
            DataError::Vault(VaultError::WrongPassword)
        ));
        assert!(!settings_path(&wrong).exists());
        assert!(!vault_dir(&wrong).join("vault.bin").exists());

        // Senha curta é recusada na criação.
        assert!(matches!(
            create_backup_file(&src, "curta", KdfParams::default(), now),
            Err(DataError::InvalidInput(_))
        ));

        let _ = fs::remove_dir_all(&src);
        let _ = fs::remove_dir_all(&fresh);
        let _ = fs::remove_dir_all(&wrong);
    }

    #[test]
    fn wipe_requires_confirmation_and_removes_profile_and_vault() {
        use oni_config::ConfigStore;

        let dir = temp_dir("wipe");
        let mut config = ConfigStore::open(settings_path(&dir)).unwrap();
        config.update(|s| s.data.history_days = 7).unwrap();
        let mut history = HistoryStore::open(history_path(&dir)).unwrap();
        history
            .append("https://x.example/", "X", 1_800_000_000_000)
            .unwrap();
        fs::write(permissions_path(&dir), b"{}").unwrap();

        let store = findings_store(&dir);
        store
            .save(
                &meta("crit-w", "w.onion", Level::Critico, 1_800_000_000_000),
                b"{}",
            )
            .unwrap();
        fs::write(vault_dir(&dir).join("vault.bin"), b"vault").unwrap();
        fs::write(vault_dir(&dir).join("keystore.bin"), b"key").unwrap();
        fs::create_dir_all(profile_dir(&dir).join("Cache")).unwrap();
        fs::write(profile_dir(&dir).join("Cache").join("f"), b"x").unwrap();
        fs::create_dir_all(captures_dir(&dir)).unwrap();
        fs::write(captures_dir(&dir).join("cap.png"), b"x").unwrap();
        fs::create_dir_all(exports_dir(&dir)).unwrap();
        fs::write(exports_dir(&dir).join("r.html"), b"x").unwrap();
        fs::create_dir_all(backups_dir(&dir)).unwrap();
        fs::write(default_backup_path(&dir), b"backup-cifrado").unwrap();

        let err = wipe_profile(&dir, false).unwrap_err();
        assert!(matches!(err, DataError::ConfirmationRequired(_)));
        assert!(settings_path(&dir).exists());
        assert!(vault_dir(&dir).join("vault.bin").exists());

        let report = wipe_profile(&dir, true).unwrap();
        assert!(report.files_wiped >= 5);
        assert!(!settings_path(&dir).exists());
        assert!(!history_path(&dir).exists());
        assert!(!permissions_path(&dir).exists());
        assert!(!vault_dir(&dir).exists());
        assert!(!profile_dir(&dir).exists());
        assert!(!captures_dir(&dir).exists());
        assert!(!exports_dir(&dir).exists());
        // Backup criptografado é preservado para restauração.
        assert!(default_backup_path(&dir).exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
