//! Persistent list store under `<data_dir>/adblock/`.
//!
//! Layout:
//! - `meta.json`: versioned source metadata (`ListSource` array).
//! - `<id>.txt`: raw downloaded list bytes for source `id`.
//!
//! All writes are atomic (write sibling temp file, then rename). There is no
//! network code here: the application fetches list URLs (via Tor) and calls
//! [`ListStore::save_list`]; the engine loads whatever exists on disk.

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::engine::{AdblockEngine, ListStats};

/// Maximum accepted list size (8 MiB). Larger payloads are rejected with
/// [`StoreError::ListTooLarge`] and never written.
pub const MAX_LIST_BYTES: usize = 8 * 1024 * 1024;

const META_FILE: &str = "meta.json";
const META_VERSION: u32 = 1;

/// Syntax used to parse a stored list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceKind {
    Adblock,
    Hosts,
}

/// One configured filter-list source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListSource {
    pub id: String,
    pub name: String,
    pub url: String,
    pub enabled: bool,
    pub kind: SourceKind,
    pub last_updated_ms: Option<u64>,
    pub last_status: Option<String>,
}

/// Built-in source catalog. uBlock filters, EasyPrivacy and EasyList are
/// enabled by default; badware and Peter Lowe's hosts list start disabled.
/// The embedded seed list is loaded separately by the engine and is not a
/// source here.
pub fn default_sources() -> Vec<ListSource> {
    let src = |id: &str, name: &str, url: &str, enabled: bool, kind: SourceKind| ListSource {
        id: id.to_string(),
        name: name.to_string(),
        url: url.to_string(),
        enabled,
        kind,
        last_updated_ms: None,
        last_status: None,
    };
    vec![
        src(
            "ublock-filters",
            "uBlock Origin filters",
            "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters.txt",
            true,
            SourceKind::Adblock,
        ),
        src(
            "easyprivacy",
            "EasyPrivacy",
            "https://easylist.to/easylist/easyprivacy.txt",
            true,
            SourceKind::Adblock,
        ),
        src(
            "easylist",
            "EasyList",
            "https://easylist.to/easylist/easylist.txt",
            true,
            SourceKind::Adblock,
        ),
        src(
            "ubo-badware",
            "uBlock Origin badware risks",
            "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/badware.txt",
            false,
            SourceKind::Adblock,
        ),
        src(
            "peter-lowe",
            "Peter Lowe's ad/tracking servers",
            "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext",
            false,
            SourceKind::Hosts,
        ),
    ]
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("unknown list source: {0}")]
    UnknownSource(String),
    #[error("invalid list source id: {0}")]
    InvalidId(String),
    #[error("list too large: {0} bytes exceeds cap of {1} bytes")]
    ListTooLarge(usize, usize),
    #[error("invalid store path")]
    InvalidPath,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MetaFile {
    version: u32,
    sources: Vec<ListSource>,
}

/// Summary of [`ListStore::load_into_engine`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoadSummary {
    /// Stats from the embedded seed list.
    pub seed: ListStats,
    /// `(source id, stats)` for each enabled list present on disk and loaded.
    pub lists: Vec<(String, ListStats)>,
    /// Enabled sources whose raw file is not on disk yet.
    pub missing: Vec<String>,
    /// Enabled sources that could not be read (io error, oversized file).
    pub failed: Vec<(String, String)>,
    /// Number of configured sources skipped because they are disabled.
    pub skipped_disabled: usize,
    /// Engine totals after loading (seed + lists).
    pub rules_total: usize,
    pub cosmetic_skipped: u64,
    pub invalid_skipped: u64,
}

/// On-disk store for filter list metadata and raw list files.
pub struct ListStore {
    dir: PathBuf,
    sources: Vec<ListSource>,
}

impl ListStore {
    /// Open (or create) `<data_dir>/adblock/`. Missing `meta.json` is created
    /// from [`default_sources`]; default sources not yet present in an older
    /// `meta.json` are appended so catalog additions roll out on upgrade.
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, StoreError> {
        let base = data_dir.as_ref();
        if base.as_os_str().is_empty() {
            return Err(StoreError::InvalidPath);
        }
        let dir = base.join("adblock");
        fs::create_dir_all(&dir)?;
        let meta_path = dir.join(META_FILE);
        let existed = meta_path.exists();
        let mut changed = !existed;

        let mut sources = if existed {
            let bytes = fs::read(&meta_path)?;
            let meta: MetaFile = serde_json::from_slice(&bytes)?;
            meta.sources
        } else {
            default_sources()
        };

        let mut seen = BTreeSet::new();
        sources.retain(|s| valid_source_id(&s.id) && seen.insert(s.id.clone()));
        for default in default_sources() {
            if !sources.iter().any(|s| s.id == default.id) {
                sources.push(default);
                changed = true;
            }
        }

        let store = Self { dir, sources };
        if changed {
            store.save_meta()?;
        }
        Ok(store)
    }

    /// Directory holding `meta.json` and raw lists.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// All configured sources in display order.
    pub fn sources(&self) -> &[ListSource] {
        &self.sources
    }

    /// Look up one source by id.
    pub fn source(&self, id: &str) -> Option<&ListSource> {
        self.sources.iter().find(|s| s.id == id)
    }

    /// Enable or disable a source and persist metadata.
    pub fn set_enabled(&mut self, id: &str, enabled: bool) -> Result<(), StoreError> {
        let src = self
            .sources
            .iter_mut()
            .find(|s| s.id == id)
            .ok_or_else(|| StoreError::UnknownSource(id.to_string()))?;
        if src.enabled != enabled {
            src.enabled = enabled;
            self.save_meta()?;
        }
        Ok(())
    }

    /// Record a fetch status string (e.g. an error) without touching the raw
    /// list file or `last_updated_ms`.
    pub fn set_status(&mut self, id: &str, status: impl Into<String>) -> Result<(), StoreError> {
        let src = self
            .sources
            .iter_mut()
            .find(|s| s.id == id)
            .ok_or_else(|| StoreError::UnknownSource(id.to_string()))?;
        src.last_status = Some(status.into());
        self.save_meta()
    }

    /// Persist raw list bytes for `id` atomically, then stamp
    /// `last_updated_ms = now_ms` and `last_status = "ok"` in `meta.json`.
    /// Rejects unknown ids, unsafe ids, and payloads over [`MAX_LIST_BYTES`].
    pub fn save_list(&mut self, id: &str, raw: &str, now_ms: u64) -> Result<(), StoreError> {
        if !valid_source_id(id) {
            return Err(StoreError::InvalidId(id.to_string()));
        }
        let idx = self
            .sources
            .iter()
            .position(|s| s.id == id)
            .ok_or_else(|| StoreError::UnknownSource(id.to_string()))?;
        if raw.len() > MAX_LIST_BYTES {
            return Err(StoreError::ListTooLarge(raw.len(), MAX_LIST_BYTES));
        }
        atomic_write(&self.list_path(id), raw.as_bytes())?;
        let src = &mut self.sources[idx];
        src.last_updated_ms = Some(now_ms);
        src.last_status = Some("ok".to_string());
        self.save_meta()
    }

    /// Path of the raw list file for `id` (`<dir>/<id>.txt`). Callers should
    /// use ids returned by [`ListStore::sources`].
    pub fn list_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.txt"))
    }

    /// Whether a raw list file exists on disk for `id`.
    pub fn has_list(&self, id: &str) -> bool {
        valid_source_id(id) && self.list_path(id).is_file()
    }

    /// Read a raw list from disk. `Ok(None)` when the file does not exist.
    /// Oversized files return [`StoreError::ListTooLarge`]; invalid UTF-8 is
    /// replaced lossily rather than failing the whole list.
    pub fn read_list(&self, id: &str) -> Result<Option<String>, StoreError> {
        if !valid_source_id(id) {
            return Err(StoreError::InvalidId(id.to_string()));
        }
        let path = self.list_path(id);
        let Ok(meta) = fs::metadata(&path) else {
            return Ok(None);
        };
        if !meta.is_file() {
            return Ok(None);
        }
        let len = usize::try_from(meta.len()).unwrap_or(usize::MAX);
        if len > MAX_LIST_BYTES {
            return Err(StoreError::ListTooLarge(len, MAX_LIST_BYTES));
        }
        let bytes = fs::read(&path)?;
        if bytes.len() > MAX_LIST_BYTES {
            return Err(StoreError::ListTooLarge(bytes.len(), MAX_LIST_BYTES));
        }
        Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
    }

    /// Enabled sources whose list is missing or older than `max_age_hours`
    /// relative to `now_ms`. `max_age_hours == 0` makes every enabled source
    /// due. Timestamps in the future are treated as not due.
    pub fn is_due(&self, now_ms: u64, max_age_hours: u64) -> Vec<ListSource> {
        let max_age_ms = max_age_hours.saturating_mul(3_600_000);
        self.sources
            .iter()
            .filter(|s| s.enabled)
            .filter(|s| match s.last_updated_ms {
                None => true,
                Some(last) => now_ms.saturating_sub(last) >= max_age_ms,
            })
            .cloned()
            .collect()
    }

    /// Replace the engine's rule set with the embedded seed plus every enabled
    /// list file present on disk. Allowlist, enabled flag and runtime counters
    /// on `engine` are preserved.
    pub fn load_into_engine(&self, engine: &mut AdblockEngine) -> LoadSummary {
        engine.clear_rules();
        let mut summary = LoadSummary::default();
        summary.seed = engine.seed_builtin();

        for src in &self.sources {
            if !src.enabled {
                summary.skipped_disabled += 1;
                continue;
            }
            match self.read_list(&src.id) {
                Ok(Some(raw)) => {
                    let stats = match src.kind {
                        SourceKind::Adblock => engine.add_list(&src.id, &raw),
                        SourceKind::Hosts => engine.add_hosts_file(&src.id, &raw),
                    };
                    summary.lists.push((src.id.clone(), stats));
                }
                Ok(None) => summary.missing.push(src.id.clone()),
                Err(err) => summary.failed.push((src.id.clone(), err.to_string())),
            }
        }

        let stats = engine.stats();
        summary.rules_total = stats.rules_total;
        summary.cosmetic_skipped = stats.cosmetic_skipped;
        summary.invalid_skipped = stats.invalid_skipped;
        summary
    }

    fn save_meta(&self) -> Result<(), StoreError> {
        let meta = MetaFile {
            version: META_VERSION,
            sources: self.sources.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&meta)?;
        atomic_write(&self.dir.join(META_FILE), &bytes)
    }
}

fn valid_source_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id != "."
        && id != ".."
        && !id.contains("..")
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let parent = path.parent().ok_or(StoreError::InvalidPath)?;
    fs::create_dir_all(parent)?;
    let file_name = path
        .file_name()
        .ok_or(StoreError::InvalidPath)?
        .to_os_string();
    let mut tmp_name = file_name;
    tmp_name.push(format!(".tmp.{}", std::process::id()));
    let tmp = parent.join(tmp_name);

    let write_result = (|| -> std::io::Result<()> {
        let mut file = fs::File::create(&tmp)?;
        file.write_all(bytes)?;
        file.flush()?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    Ok(())
}
