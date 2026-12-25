//! oni-store — append-only JSONL history persistence for the oni browser.
//!
//! One [`HistoryEntry`] per line, UTF-8, appended and flushed on every visit.
//! Reload bursts of the same URL within five seconds collapse into one entry.
//! Corrupt or partial lines are skipped on read and never fail a query.

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Consecutive visits to the same URL closer than this are treated as reloads.
const DEDUP_WINDOW_MS: u64 = 5_000;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HistoryEntry {
    pub url: String,
    pub title: String,
    /// Unix epoch milliseconds when the page was recorded.
    pub visited_at_ms: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("invalid store path")]
    InvalidPath,
}

pub struct HistoryStore {
    path: PathBuf,
    /// Last valid entry known to be in the file; drives reload dedup.
    last: Option<HistoryEntry>,
}

impl HistoryStore {
    /// Open (or create) history store at `path`. Creates parent directories if needed.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref();
        if path.as_os_str().is_empty() || path.file_name().is_none() {
            return Err(StoreError::InvalidPath);
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        // Create-if-missing now so `path()` is valid on disk from the moment open succeeds.
        OpenOptions::new().create(true).append(true).open(path)?;

        let mut store = Self {
            path: path.to_path_buf(),
            last: None,
        };
        // Seed dedup state from the tail of the file, ignoring any corrupt trailing lines.
        store.last = store.read_entries()?.pop();
        Ok(store)
    }

    /// Append one visit as a JSON line.
    ///
    /// Returns `Ok(false)` without writing when the URL is not `http://`/`https://`
    /// (case-insensitive, `://` required) or when it repeats the immediately preceding
    /// valid entry with a timestamp delta under five seconds. Otherwise appends,
    /// flushes to disk, and returns `Ok(true)`.
    pub fn append(&mut self, url: &str, title: &str, visited_at_ms: u64) -> Result<bool, StoreError> {
        if !is_http_url(url) {
            return Ok(false);
        }
        if let Some(prev) = &self.last {
            if prev.url == url
                && visited_at_ms.saturating_sub(prev.visited_at_ms) < DEDUP_WINDOW_MS
            {
                return Ok(false);
            }
        }

        let entry = HistoryEntry {
            url: url.to_owned(),
            title: if title.trim().is_empty() {
                String::new()
            } else {
                title.to_owned()
            },
            visited_at_ms,
        };

        let mut line = serde_json::to_string(&entry)?;
        line.push('\n');

        let mut file = OpenOptions::new()
            .read(true)
            .create(true)
            .append(true)
            .open(&self.path)?;
        // A truncated tail without a terminator must not swallow the new line.
        if !tail_is_terminated(&mut file)? {
            file.write_all(b"\n")?;
        }
        file.write_all(line.as_bytes())?;
        file.flush()?;
        file.sync_data()?;

        self.last = Some(entry);
        Ok(true)
    }

    /// Read all valid entries in file order (oldest -> newest). Corrupt/partial lines are skipped, never an error.
    /// Missing file returns empty vec.
    pub fn entries(&self) -> Result<Vec<HistoryEntry>, StoreError> {
        self.read_entries()
    }

    /// Case-insensitive substring match on url OR title, newest first, limited to `limit` results
    /// (limit 0 -> empty). Input query is trimmed; empty query returns the newest `limit` entries.
    pub fn search(&self, query: &str, limit: usize) -> Result<Vec<HistoryEntry>, StoreError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let needle = query.trim().to_lowercase();
        let matches = self
            .read_entries()?
            .into_iter()
            .rev()
            .filter(|entry| {
                needle.is_empty()
                    || entry.url.to_lowercase().contains(&needle)
                    || entry.title.to_lowercase().contains(&needle)
            })
            .take(limit)
            .collect();
        Ok(matches)
    }

    /// Removes entries visited before `cutoff_ms` (strictly older).
    ///
    /// Kept entries stay in file order (oldest -> newest). The rewrite is
    /// atomic (`<path>.tmp` + rename) and only happens when something is
    /// removed; the dedup state is reset from the rewritten file. Returns the
    /// number of removed entries.
    pub fn prune_older_than(&mut self, cutoff_ms: u64) -> Result<usize, StoreError> {
        let entries = self.read_entries()?;
        let total = entries.len();
        let kept: Vec<HistoryEntry> = entries
            .into_iter()
            .filter(|entry| entry.visited_at_ms >= cutoff_ms)
            .collect();
        let removed = total - kept.len();
        if removed == 0 {
            return Ok(0);
        }

        let mut data = Vec::new();
        for entry in &kept {
            let line = serde_json::to_string(entry)?;
            data.extend_from_slice(line.as_bytes());
            data.push(b'\n');
        }

        let mut tmp = self.path.as_os_str().to_os_string();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        let result = (|| -> Result<(), StoreError> {
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp)?;
            file.write_all(&data)?;
            file.flush()?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp, &self.path)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
            return result.map(|()| 0);
        }

        self.last = kept.last().cloned();
        Ok(removed)
    }

    /// Truncate the history file to empty (keep the file existing if it existed).
    pub fn clear(&mut self) -> Result<(), StoreError> {
        match OpenOptions::new().write(true).truncate(true).open(&self.path) {
            Ok(file) => file.sync_data()?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(StoreError::Io(err)),
        }
        self.last = None;
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn read_entries(&self) -> Result<Vec<HistoryEntry>, StoreError> {
        let file = match File::open(&self.path) {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(StoreError::Io(err)),
        };

        let mut reader = BufReader::new(file);
        let mut buf = Vec::new();
        let mut entries = Vec::new();
        loop {
            buf.clear();
            if reader.read_until(b'\n', &mut buf)? == 0 {
                break;
            }
            // A line that is not valid UTF-8 is corrupt data, not an I/O failure.
            let Ok(line) = std::str::from_utf8(&buf) else {
                continue;
            };
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if let Ok(entry) = serde_json::from_str::<HistoryEntry>(line) {
                entries.push(entry);
            }
        }
        Ok(entries)
    }
}

/// An empty file or one ending in `\n` can take an append directly.
fn tail_is_terminated(file: &mut File) -> Result<bool, std::io::Error> {
    if file.metadata()?.len() == 0 {
        return Ok(true);
    }
    file.seek(SeekFrom::End(-1))?;
    let mut last = [0u8; 1];
    file.read_exact(&mut last)?;
    Ok(last[0] == b'\n')
}

fn is_http_url(url: &str) -> bool {
    let bytes = url.as_bytes();
    bytes.len() >= 7
        && (bytes[..7].eq_ignore_ascii_case(b"http://")
            || (bytes.len() >= 8 && bytes[..8].eq_ignore_ascii_case(b"https://")))
}
