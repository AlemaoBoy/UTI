//! Atomic file writes with a `.bak` of the previous good content.
//!
//! Matches the oni-config convention: data goes to `<path>.tmp`, is synced and
//! renamed over `<path>`. Before the rename the current `<path>` (when present)
//! is copied atomically to `<path>.bak` so a corrupted primary can be recovered.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::VaultError;

/// `<path><suffix>` appended to the `OsString` so the original name is kept.
pub(crate) fn sibling_path(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

/// Writes `data` to `<path>.tmp`, syncs it and renames it over `path`.
/// On any failure the temporary file is removed and `path` is left untouched.
pub(crate) fn write_atomic(path: &Path, data: &[u8]) -> Result<(), VaultError> {
    let tmp = sibling_path(path, ".tmp");
    let result = write_tmp_synced(&tmp, data).and_then(|()| {
        fs::rename(&tmp, path)?;
        Ok(())
    });
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Like [`write_atomic`], but first moves the current `path` (if any) to
/// `<path>.bak` atomically so the previous good version survives a bad write.
pub(crate) fn write_with_backup(path: &Path, data: &[u8]) -> Result<(), VaultError> {
    let tmp = sibling_path(path, ".tmp");
    let bak = sibling_path(path, ".bak");
    let bak_tmp = sibling_path(path, ".bak.tmp");

    let result = (|| -> Result<(), VaultError> {
        write_tmp_synced(&tmp, data)?;
        match fs::read(path) {
            Ok(previous) => {
                write_tmp_synced(&bak_tmp, &previous)?;
                // No Windows `rename` não sobrescreve um destino existente.
                match fs::remove_file(&bak) {
                    Ok(()) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => return Err(VaultError::Io(err)),
                }
                fs::rename(&bak_tmp, &bak)?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(VaultError::Io(err)),
        }
        fs::rename(&tmp, path)?;
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(&bak_tmp);
    }
    result
}

fn write_tmp_synced(tmp: &Path, data: &[u8]) -> Result<(), VaultError> {
    let mut file = File::create(tmp)?;
    file.write_all(data)?;
    file.sync_all()?;
    // Fecha o handle antes do rename: no Windows um arquivo aberto sem
    // FILE_SHARE_DELETE bloqueia a substituição.
    drop(file);
    Ok(())
}
