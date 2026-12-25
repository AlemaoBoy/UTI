//! oni-vault — encrypted-at-rest vault, OS keystore sealing and findings store
//! for the oni v2 browser.
//!
//! Three pieces, one crate:
//!
//! - **Vault** ([`Vault`]): a JSON envelope on disk holding an XChaCha20-Poly1305
//!   ciphertext of [`VaultData`] (API keys and generic items) under a random
//!   32-byte data key, wrapped by an Argon2id password-derived KEK. Changing the
//!   password only re-wraps the data key. Writes are atomic (`<path>.tmp` +
//!   rename) and the previous good file is kept as `<path>.bak` for recovery.
//!   [`Vault::seal_blob`] / [`Vault::open_blob`] encrypt arbitrary report bytes
//!   with the same data key.
//! - **Keystore** ([`seal_key`], [`unseal_key`], [`Keystore`]): Windows DPAPI
//!   sealing of a 32-byte vault key to the current user account. Non-Windows
//!   builds return [`VaultError::Unsupported`].
//! - **Findings store** ([`FindingsStore`]): the RF-12 layout
//!   `findings/{normal,critico}/<Site host Suffix>/{report.json,evidence/}`
//!   with an atomic index, a JSONL audit trail, CRITICO-first ordering,
//!   confirmed-only deletion of CRITICO findings and Normal-only retention.

#![deny(unsafe_code)]

mod atomic;
mod backup;
mod crypto;
mod findings;
mod keystore;

#[cfg(test)]
mod tests;

pub use backup::{create_backup, open_backup, BACKUP_FORMAT, BACKUP_VERSION};
pub use crypto::{wipe_file, KdfParams, Vault, VaultData, FORMAT, VERSION};
pub use findings::{
    make_label, sanitize_component, AuditEvent, FindingMeta, FindingSource, FindingsStore, Level,
    SavedFinding, MAX_COMPONENT_LEN,
};
pub use keystore::{seal_key, unseal_key, Keystore};

/// Errors produced by the vault, the keystore and the findings store.
///
/// Messages name the failing operation, never a secret value or password.
#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid vault format: {0}")]
    Format(String),
    #[error("unsupported vault version {0}")]
    UnsupportedVersion(u32),
    #[error("unsupported kdf algorithm: {0}")]
    UnsupportedKdf(String),
    #[error("invalid kdf parameters: {0}")]
    InvalidKdf(String),
    #[error("wrong password or corrupted vault key")]
    WrongPassword,
    #[error("authentication failed (wrong key or tampered data)")]
    Authentication,
    #[error("already exists: {0}")]
    AlreadyExists(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("confirmation required: {0}")]
    ConfirmationRequired(String),
    #[error("keystore error: {0}")]
    Keystore(String),
    #[error("operation not supported on this platform")]
    Unsupported,
}

pub(crate) fn path_label(path: &std::path::Path) -> String {
    path.display().to_string()
}
