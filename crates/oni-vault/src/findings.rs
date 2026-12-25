//! Findings store (RF-12 layout).
//!
//! ```text
//! <root>/
//!   findings/
//!     index.json              atomic index of all findings (+ index.json.bak)
//!     audit-trail.jsonl       append-only reclassification audit
//!     normal/
//!       Site <host> Normal/
//!         report.json
//!         evidence/
//!     critico/
//!       Site <host> CRITICO/
//!         report.json
//!         evidence/
//! ```
//!
//! Critical findings always sort first, are only deleted with explicit manual
//! confirmation and are never removed by age-based retention.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::atomic::{sibling_path, write_atomic, write_with_backup};
use crate::VaultError;

/// Maximum length (in characters) of a folder/label component.
pub const MAX_COMPONENT_LEN: usize = 120;

const FALLBACK_COMPONENT: &str = "finding";
const INDEX_VERSION: u32 = 1;
const INDEX_FILE: &str = "index.json";
const AUDIT_FILE: &str = "audit-trail.jsonl";
const MS_PER_DAY: u64 = 86_400_000;

/// Classification level of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Level {
    /// Common finding — stored under `findings/normal/`.
    Normal,
    /// Critical finding — stored under `findings/critico/`, always listed first.
    Critico,
}

impl Level {
    /// Label suffix appended to `Site <host>`: `"Normal"` or `"CRITICO"`.
    pub fn label_suffix(self) -> &'static str {
        match self {
            Level::Normal => "Normal",
            Level::Critico => "CRITICO",
        }
    }

    /// Folder name under `findings/`: `"normal"` or `"critico"`.
    pub fn dir_name(self) -> &'static str {
        match self {
            Level::Normal => "normal",
            Level::Critico => "critico",
        }
    }

    /// Parses a level name case-insensitively (`normal`, `CRITICO`, ...).
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_lowercase().as_str() {
            "normal" => Some(Level::Normal),
            "critico" | "crítico" => Some(Level::Critico),
            _ => None,
        }
    }

    /// Serialized as `"NORMAL"` or `"CRITICO"` in the index and audit trail.
    fn index_name(self) -> &'static str {
        match self {
            Level::Normal => "NORMAL",
            Level::Critico => "CRITICO",
        }
    }
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label_suffix())
    }
}

impl Serialize for Level {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.index_name())
    }
}

impl<'de> Deserialize<'de> for Level {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Level::parse(&raw).ok_or_else(|| {
            serde::de::Error::custom(format!("unknown finding level: {raw:?}"))
        })
    }
}

/// Where the finding came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingSource {
    /// Automatic audit on an `.onion` site.
    AutoOnion,
    /// Manual scan on a clearnet site.
    ManualClearnet,
}

/// Metadata for one saved finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingMeta {
    /// Unique finding id.
    pub id: String,
    /// Display label and folder name, e.g. `Site abc.onion CRITICO`.
    pub label: String,
    /// Classification level.
    pub level: Level,
    /// Site host.
    pub host: String,
    /// Page URL.
    pub url: String,
    /// Finding title.
    pub title: String,
    /// Origin of the finding.
    pub source: FindingSource,
    /// Finding category.
    pub category: String,
    /// Rule that produced the finding.
    pub rule_id: String,
    /// Capture time, Unix epoch milliseconds.
    pub captured_at_ms: u64,
    /// Hash of the evidence (caller-computed).
    pub evidence_hash: String,
    /// Caller-defined status.
    pub status: String,
}

impl FindingMeta {
    /// Serializes the metadata to pretty JSON (`level` as `NORMAL`/`CRITICO`).
    pub fn to_json(&self) -> Result<String, VaultError> {
        Ok(serde_json::to_string_pretty(self)?)
    }
}

/// Result of saving a finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedFinding {
    /// Finding metadata as stored (label final, including any collision suffix).
    pub meta: FindingMeta,
    /// Folder created for this finding.
    pub dir: PathBuf,
    /// Path of the written `report.json` (bytes as supplied by the caller).
    pub report_path: PathBuf,
    /// Path of the `evidence/` directory.
    pub evidence_dir: PathBuf,
}

/// One reclassification event in `audit-trail.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// Event time, Unix epoch milliseconds.
    pub timestamp_ms: u64,
    /// Finding id that was reclassified.
    pub id: String,
    /// Previous level.
    pub from: Level,
    /// New level.
    pub to: Level,
    /// Operator-supplied reason.
    pub reason: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct IndexFile {
    version: u32,
    findings: Vec<FindingMeta>,
}

/// Finds a sanitized folder/label component from arbitrary text.
///
/// Removes `<>:"/\|?*` and control characters, trims whitespace and trailing
/// dots, caps at [`MAX_COMPONENT_LEN`] characters and falls back to `finding`
/// when nothing usable remains.
pub fn sanitize_component(input: &str) -> String {
    let cleaned: String = input
        .chars()
        .filter(|c| !is_forbidden_component_char(*c))
        .collect();
    cap_component(&cleaned, MAX_COMPONENT_LEN)
}

/// Builds the canonical label `Site <host> <Suffix>`.
pub fn make_label(host: &str, level: Level) -> String {
    let host_part = sanitize_component(host);
    let prefix = "Site ";
    let suffix = format!(" {}", level.label_suffix());
    let budget = MAX_COMPONENT_LEN.saturating_sub(prefix.len() + suffix.len());
    let capped = cap_component(&host_part, budget);
    format!("{prefix}{capped}{suffix}")
}

fn is_forbidden_component_char(c: char) -> bool {
    c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
}

fn cap_component(input: &str, max_chars: usize) -> String {
    let cleaned = input.trim().trim_end_matches(['.', ' ']);
    let capped = match cleaned.char_indices().nth(max_chars) {
        Some((idx, _)) => &cleaned[..idx],
        None => cleaned,
    };
    let capped = capped.trim().trim_end_matches(['.', ' ']);
    if capped.is_empty() {
        FALLBACK_COMPONENT.to_string()
    } else {
        capped.to_string()
    }
}

/// Short (8 hex chars) FNV-1a-based suffix for collision disambiguation.
fn short_hash(input: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in input.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{:08x}", (hash ^ (hash >> 32)) as u32)
}

fn collision_label(base: &str, id: &str, attempt: u32) -> String {
    let hash = short_hash(id);
    let suffix = if attempt == 0 {
        format!(" [{hash}]")
    } else {
        format!(" [{hash}-{attempt}]")
    };
    let budget = MAX_COMPONENT_LEN.saturating_sub(suffix.chars().count());
    let capped = cap_component(base, budget);
    format!("{capped}{suffix}")
}

fn validate_label(label: &str) -> Result<(), VaultError> {
    let unsafe_label = label.is_empty()
        || label == "."
        || label == ".."
        || label.chars().any(is_forbidden_component_char);
    if unsafe_label {
        return Err(VaultError::Format(format!(
            "unsafe finding label in index: {label:?}"
        )));
    }
    Ok(())
}

/// Findings store rooted at `<root>/findings/`.
pub struct FindingsStore {
    root: PathBuf,
}

impl FindingsStore {
    /// Creates a store handle; directories are created lazily on write.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Root directory of the store.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn findings_dir(&self) -> PathBuf {
        self.root.join("findings")
    }

    fn level_dir(&self, level: Level) -> PathBuf {
        self.findings_dir().join(level.dir_name())
    }

    fn index_path(&self) -> PathBuf {
        self.findings_dir().join(INDEX_FILE)
    }

    fn audit_path(&self) -> PathBuf {
        self.findings_dir().join(AUDIT_FILE)
    }

    /// Saves `meta` and `report` (bytes stored verbatim, e.g. sealed by the
    /// vault) under `findings/<level>/<label>/report.json` with an `evidence/`
    /// directory, then updates `index.json` atomically.
    ///
    /// The label is recomputed from `meta.host` and `meta.level`. When the
    /// target folder already exists a short hash suffix is appended so an
    /// existing folder is never overwritten. Duplicate finding ids are refused.
    pub fn save(&self, meta: &FindingMeta, report: &[u8]) -> Result<SavedFinding, VaultError> {
        if meta.id.trim().is_empty() {
            return Err(VaultError::InvalidInput(
                "finding id must not be empty".into(),
            ));
        }
        let mut index = self.load_index()?;
        if index.findings.iter().any(|f| f.id == meta.id) {
            return Err(VaultError::AlreadyExists(format!(
                "finding '{}'",
                meta.id
            )));
        }

        let level_dir = self.level_dir(meta.level);
        fs::create_dir_all(&level_dir)?;
        let base = make_label(&meta.host, meta.level);
        let (label, folder) = self.free_folder(meta.level, &base, &meta.id)?;
        fs::create_dir(&folder)?;

        let result = (|| -> Result<SavedFinding, VaultError> {
            let evidence_dir = folder.join("evidence");
            fs::create_dir_all(&evidence_dir)?;
            let report_path = folder.join("report.json");
            write_atomic(&report_path, report)?;
            let mut saved_meta = meta.clone();
            saved_meta.label = label;
            index.findings.push(saved_meta.clone());
            self.write_index(&index)?;
            Ok(SavedFinding {
                meta: saved_meta,
                dir: folder.clone(),
                report_path,
                evidence_dir,
            })
        })();
        if result.is_err() {
            let _ = fs::remove_dir_all(&folder);
        }
        result
    }

    /// Lists all findings: CRITICO first, then newest `captured_at_ms` first.
    pub fn list(&self) -> Result<Vec<FindingMeta>, VaultError> {
        let mut findings = self.load_index()?.findings;
        findings.sort_by(|a, b| {
            let rank = |m: &FindingMeta| match m.level {
                Level::Critico => 0u8,
                Level::Normal => 1u8,
            };
            rank(a)
                .cmp(&rank(b))
                .then_with(|| b.captured_at_ms.cmp(&a.captured_at_ms))
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(findings)
    }

    /// Returns the finding with `id`, if present.
    pub fn get(&self, id: &str) -> Result<Option<FindingMeta>, VaultError> {
        Ok(self
            .load_index()?
            .findings
            .into_iter()
            .find(|f| f.id == id))
    }

    /// Deletes a finding and its folder. A CRITICO finding is refused unless
    /// `manual_confirm` is `true`.
    pub fn delete(&self, id: &str, manual_confirm: bool) -> Result<(), VaultError> {
        let mut index = self.load_index()?;
        let pos = index
            .findings
            .iter()
            .position(|f| f.id == id)
            .ok_or_else(|| VaultError::NotFound(format!("finding '{id}'")))?;
        let meta = index.findings[pos].clone();
        if meta.level == Level::Critico && !manual_confirm {
            return Err(VaultError::ConfirmationRequired(format!(
                "deleting CRITICO finding '{}' requires manual confirmation",
                meta.id
            )));
        }
        let folder = self.folder_for(&meta)?;
        match fs::remove_dir_all(&folder) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(VaultError::Io(err)),
        }
        index.findings.remove(pos);
        self.write_index(&index)?;
        Ok(())
    }

    /// Moves a finding to `to`, updating its label/level in the index and
    /// appending an audit event (`from` → `to`, `reason`, `timestamp_ms`).
    /// `reason` must be non-empty.
    pub fn reclassify(
        &self,
        id: &str,
        to: Level,
        reason: &str,
        now_ms: u64,
    ) -> Result<FindingMeta, VaultError> {
        let reason = reason.trim();
        if reason.is_empty() {
            return Err(VaultError::InvalidInput(
                "reclassification requires a non-empty reason".into(),
            ));
        }
        let mut index = self.load_index()?;
        let pos = index
            .findings
            .iter()
            .position(|f| f.id == id)
            .ok_or_else(|| VaultError::NotFound(format!("finding '{id}'")))?;
        let current = index.findings[pos].clone();
        if current.level == to {
            return Err(VaultError::InvalidInput(format!(
                "finding '{}' is already {}",
                current.id,
                to.label_suffix()
            )));
        }
        let old_dir = self.folder_for(&current)?;
        if !old_dir.is_dir() {
            return Err(VaultError::NotFound(format!(
                "finding folder missing: {}",
                old_dir.display()
            )));
        }
        fs::create_dir_all(self.level_dir(to))?;
        let base = make_label(&current.host, to);
        let (new_label, new_dir) = self.free_folder(to, &base, &current.id)?;
        fs::rename(&old_dir, &new_dir)?;

        let mut updated = current.clone();
        updated.level = to;
        updated.label = new_label;
        index.findings[pos] = updated.clone();
        if let Err(err) = self.write_index(&index) {
            let _ = fs::rename(&new_dir, &old_dir);
            return Err(err);
        }

        let event = AuditEvent {
            timestamp_ms: now_ms,
            id: current.id.clone(),
            from: current.level,
            to,
            reason: reason.to_string(),
        };
        if let Err(err) = self.append_audit(&event) {
            let _ = fs::rename(&new_dir, &old_dir);
            index.findings[pos] = current;
            let _ = self.write_index(&index);
            return Err(err);
        }
        Ok(updated)
    }

    /// Deletes Normal findings older than `max_age_days_normal` days relative
    /// to `now_ms`. CRITICO findings are never deleted by retention.
    /// Returns the removed findings.
    pub fn apply_retention(
        &self,
        max_age_days_normal: u64,
        now_ms: u64,
    ) -> Result<Vec<FindingMeta>, VaultError> {
        let mut index = self.load_index()?;
        let max_age_ms = max_age_days_normal.saturating_mul(MS_PER_DAY);
        let mut kept = Vec::with_capacity(index.findings.len());
        let mut removed = Vec::new();
        for meta in index.findings {
            let expired = meta.level == Level::Normal
                && now_ms.saturating_sub(meta.captured_at_ms) > max_age_ms;
            if expired {
                removed.push(meta);
            } else {
                kept.push(meta);
            }
        }
        if removed.is_empty() {
            return Ok(removed);
        }
        index.findings = kept;
        self.write_index(&index)?;
        for meta in &removed {
            let folder = self.folder_for(meta)?;
            match fs::remove_dir_all(&folder) {
                Ok(()) => {}
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => return Err(VaultError::Io(err)),
            }
        }
        Ok(removed)
    }

    /// Returns every reclassification event in append order.
    pub fn audit_trail(&self) -> Result<Vec<AuditEvent>, VaultError> {
        let text = match fs::read_to_string(self.audit_path()) {
            Ok(text) => text,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(VaultError::Io(err)),
        };
        let mut events = Vec::new();
        for (idx, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let event: AuditEvent = serde_json::from_str(line).map_err(|e| {
                VaultError::Format(format!("invalid audit trail line {}: {e}", idx + 1))
            })?;
            events.push(event);
        }
        Ok(events)
    }

    /// First free `(label, folder)` in `level`'s directory for `base`; appends
    /// a short hash suffix when `base` is already taken.
    fn free_folder(
        &self,
        level: Level,
        base: &str,
        id: &str,
    ) -> Result<(String, PathBuf), VaultError> {
        let dir = self.level_dir(level);
        let first = dir.join(base);
        if !first.exists() {
            return Ok((base.to_string(), first));
        }
        for attempt in 0..10_000u32 {
            let label = collision_label(base, id, attempt);
            let candidate = dir.join(&label);
            if !candidate.exists() {
                return Ok((label, candidate));
            }
        }
        Err(VaultError::AlreadyExists(format!(
            "no free folder name for '{base}'"
        )))
    }

    fn folder_for(&self, meta: &FindingMeta) -> Result<PathBuf, VaultError> {
        validate_label(&meta.label)?;
        Ok(self.level_dir(meta.level).join(&meta.label))
    }

    fn load_index(&self) -> Result<IndexFile, VaultError> {
        let path = self.index_path();
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Ok(IndexFile {
                    version: INDEX_VERSION,
                    findings: Vec::new(),
                })
            }
            Err(err) => return Err(VaultError::Io(err)),
        };
        match parse_index(&bytes) {
            Ok(index) => Ok(index),
            Err(primary) => {
                let backup = sibling_path(&path, ".bak");
                let recovered = fs::read(&backup)
                    .ok()
                    .and_then(|bytes| parse_index(&bytes).ok());
                match recovered {
                    Some(index) => Ok(index),
                    None => Err(primary),
                }
            }
        }
    }

    fn write_index(&self, index: &IndexFile) -> Result<(), VaultError> {
        fs::create_dir_all(self.findings_dir())?;
        let mut bytes = serde_json::to_vec_pretty(index)?;
        bytes.push(b'\n');
        write_with_backup(&self.index_path(), &bytes)
    }

    fn append_audit(&self, event: &AuditEvent) -> Result<(), VaultError> {
        fs::create_dir_all(self.findings_dir())?;
        let mut line = serde_json::to_string(event)?;
        line.push('\n');
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.audit_path())?;
        file.write_all(line.as_bytes())?;
        file.flush()?;
        Ok(())
    }
}

fn parse_index(bytes: &[u8]) -> Result<IndexFile, VaultError> {
    let index: IndexFile = serde_json::from_slice(bytes)
        .map_err(|e| VaultError::Format(format!("invalid findings index: {e}")))?;
    if index.version != INDEX_VERSION {
        return Err(VaultError::UnsupportedVersion(index.version));
    }
    Ok(index)
}
