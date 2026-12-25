//! Encrypted vault: Argon2id + XChaCha20-Poly1305, two-layer key design.
//!
//! A random 32-byte data key encrypts [`VaultData`]. A password-derived KEK
//! (Argon2id over a 32-byte random salt) wraps the data key. The wrapped key's
//! AEAD associated data binds the envelope format/version and the KDF
//! parameters + salt, so header tampering fails authentication.
//!
//! On disk (JSON):
//! ```json
//! {
//!   "format": "oni-vault",
//!   "version": 1,
//!   "kdf": { "alg": "argon2id", "m_cost_kib": 19456, "t_cost": 2, "p_cost": 1, "salt": "<b64>" },
//!   "wrapped_key": { "nonce": "<b64>", "ciphertext": "<b64>" },
//!   "data": { "nonce": "<b64>", "ciphertext": "<b64>" }
//! }
//! ```

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::atomic::{sibling_path, write_atomic, write_with_backup};
use crate::VaultError;

/// Envelope format identifier.
pub const FORMAT: &str = "oni-vault";
/// Envelope format version understood by this build.
pub const VERSION: u32 = 1;
/// Format identifier for [`Vault::seal_blob`] envelopes.
const BLOB_FORMAT: &str = "oni-vault-blob";
/// Version for blob envelopes.
const BLOB_VERSION: u32 = 1;

pub(crate) const KEY_LEN: usize = 32;
pub(crate) const NONCE_LEN: usize = 24;
pub(crate) const SALT_LEN: usize = 32;
pub(crate) const KDF_ALG: &str = "argon2id";

/// Associated data for the data ciphertext. Independent of the password so
/// `change_password` never has to re-encrypt content.
const DATA_AAD: &[u8] = b"oni-vault|v1|data";

/// Argon2id cost parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    /// Memory cost in KiB.
    pub m_cost_kib: u32,
    /// Iterations (time cost).
    pub t_cost: u32,
    /// Parallelism (lanes).
    pub p_cost: u32,
}

impl Default for KdfParams {
    /// Production defaults: Argon2id, 19 MiB, 2 iterations, 1 lane.
    fn default() -> Self {
        Self {
            m_cost_kib: 19_456,
            t_cost: 2,
            p_cost: 1,
        }
    }
}

impl KdfParams {
    /// Lowest accepted memory cost (KiB).
    pub const MIN_M_COST_KIB: u32 = 8;
    /// Highest accepted memory cost (KiB) — 1 GiB; refuses hostile headers
    /// that would otherwise demand unbounded memory.
    pub const MAX_M_COST_KIB: u32 = 1_048_576;
    /// Highest accepted iteration count.
    pub const MAX_T_COST: u32 = 64;
    /// Highest accepted lane count.
    pub const MAX_P_COST: u32 = 16;

    /// Cheap parameters for tests only. Never use for real vaults.
    pub fn fast_for_tests() -> Self {
        Self {
            m_cost_kib: 64,
            t_cost: 1,
            p_cost: 1,
        }
    }

    /// Rejects parameters outside the accepted bounds.
    pub fn validate(&self) -> Result<(), VaultError> {
        if self.m_cost_kib < Self::MIN_M_COST_KIB || self.m_cost_kib > Self::MAX_M_COST_KIB {
            return Err(VaultError::InvalidKdf(format!(
                "m_cost_kib must be in {}..={}, got {}",
                Self::MIN_M_COST_KIB,
                Self::MAX_M_COST_KIB,
                self.m_cost_kib
            )));
        }
        if self.t_cost == 0 || self.t_cost > Self::MAX_T_COST {
            return Err(VaultError::InvalidKdf(format!(
                "t_cost must be in 1..={}, got {}",
                Self::MAX_T_COST,
                self.t_cost
            )));
        }
        if self.p_cost == 0 || self.p_cost > Self::MAX_P_COST {
            return Err(VaultError::InvalidKdf(format!(
                "p_cost must be in 1..={}, got {}",
                Self::MAX_P_COST,
                self.p_cost
            )));
        }
        // Argon2 requires at least 8 KiB per lane.
        if self.m_cost_kib < 8 * self.p_cost {
            return Err(VaultError::InvalidKdf(format!(
                "m_cost_kib {} is below 8 KiB per lane (p_cost {})",
                self.m_cost_kib, self.p_cost
            )));
        }
        Ok(())
    }
}

/// Vault contents, encrypted as one JSON document.
///
/// `secrets` holds API keys and other named credentials; `items` holds
/// conversations, reports or any other JSON value keyed by id.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct VaultData {
    /// Named secrets (API keys).
    pub secrets: BTreeMap<String, String>,
    /// Generic items (conversations, reports, ...).
    pub items: BTreeMap<String, serde_json::Value>,
}

impl VaultData {
    /// Inserts or replaces secret `key`.
    pub fn set_secret(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.secrets.insert(key.into(), value.into());
    }

    /// Returns the secret stored under `key`.
    pub fn secret(&self, key: &str) -> Option<&str> {
        self.secrets.get(key).map(String::as_str)
    }

    /// Removes and returns secret `key`.
    pub fn remove_secret(&mut self, key: &str) -> Option<String> {
        self.secrets.remove(key)
    }

    /// Names of all stored secrets, sorted.
    pub fn secret_names(&self) -> Vec<&str> {
        self.secrets.keys().map(String::as_str).collect()
    }

    /// Inserts or replaces item `id`.
    pub fn put_item(&mut self, id: impl Into<String>, value: serde_json::Value) {
        self.items.insert(id.into(), value);
    }

    /// Returns item `id`.
    pub fn item(&self, id: &str) -> Option<&serde_json::Value> {
        self.items.get(id)
    }

    /// Removes and returns item `id`.
    pub fn remove_item(&mut self, id: &str) -> Option<serde_json::Value> {
        self.items.remove(id)
    }

    /// Ids of all stored items, sorted.
    pub fn item_ids(&self) -> Vec<&str> {
        self.items.keys().map(String::as_str).collect()
    }
}

impl fmt::Debug for VaultData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultData")
            .field(
                "secrets",
                &format_args!("<{} redacted>", self.secrets.len()),
            )
            .field("items", &format_args!("<{} redacted>", self.items.len()))
            .finish()
    }
}

impl VaultData {
    fn wipe_secrets(&mut self) {
        for value in self.secrets.values_mut() {
            value.zeroize();
        }
    }
}

/// KDF header as stored on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct KdfBlock {
    pub(crate) alg: String,
    pub(crate) m_cost_kib: u32,
    pub(crate) t_cost: u32,
    pub(crate) p_cost: u32,
    pub(crate) salt: String,
}

impl KdfBlock {
    pub(crate) fn params(&self) -> KdfParams {
        KdfParams {
            m_cost_kib: self.m_cost_kib,
            t_cost: self.t_cost,
            p_cost: self.p_cost,
        }
    }

    /// Canonical associated data for the wrapped key: everything in the header
    /// except the wrapped key itself is authenticated.
    fn wrapped_key_aad(&self) -> Vec<u8> {
        format!(
            "{FORMAT}|v{VERSION}|{}|m={}|t={}|p={}|salt={}",
            self.alg, self.m_cost_kib, self.t_cost, self.p_cost, self.salt
        )
        .into_bytes()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Blob {
    pub(crate) nonce: String,
    pub(crate) ciphertext: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Envelope {
    format: String,
    version: u32,
    kdf: KdfBlock,
    wrapped_key: Blob,
    data: Blob,
}

#[derive(Debug, Serialize, Deserialize)]
struct BlobEnvelope {
    format: String,
    version: u32,
    nonce: String,
    ciphertext: String,
}

/// Encrypted-at-rest vault open in memory.
///
/// The decrypted [`VaultData`] is available through [`data`](Vault::data) /
/// [`data_mut`](Vault::data_mut) and the convenience accessors. Call
/// [`save`](Vault::save) to persist changes.
pub struct Vault {
    path: PathBuf,
    data_key: [u8; KEY_LEN],
    kdf: KdfBlock,
    wrapped_key: Blob,
    data_blob: Blob,
    data: VaultData,
    dirty: bool,
}

impl fmt::Debug for Vault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vault")
            .field("path", &self.path)
            .field("format", &FORMAT)
            .field("version", &VERSION)
            .field("kdf_alg", &self.kdf.alg)
            .field("m_cost_kib", &self.kdf.m_cost_kib)
            .field("t_cost", &self.kdf.t_cost)
            .field("p_cost", &self.kdf.p_cost)
            .field("data_key", &"<redacted>")
            .field("data", &self.data)
            .finish()
    }
}

impl Drop for Vault {
    fn drop(&mut self) {
        self.data_key.zeroize();
        self.data.wipe_secrets();
    }
}

impl Vault {
    /// Creates a new vault at `path`. Fails with [`VaultError::AlreadyExists`]
    /// when a file is already there — an existing vault is never overwritten.
    pub fn create(
        path: impl AsRef<Path>,
        password: &str,
        kdf: KdfParams,
    ) -> Result<Vault, VaultError> {
        let path = path.as_ref().to_path_buf();
        if path.exists() {
            return Err(VaultError::AlreadyExists(crate::path_label(&path)));
        }
        kdf.validate()?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let mut data_key = [0u8; KEY_LEN];
        OsRng.fill_bytes(&mut data_key);
        let mut salt = [0u8; SALT_LEN];
        OsRng.fill_bytes(&mut salt);

        let kdf_block = KdfBlock {
            alg: KDF_ALG.to_string(),
            m_cost_kib: kdf.m_cost_kib,
            t_cost: kdf.t_cost,
            p_cost: kdf.p_cost,
            salt: B64.encode(salt),
        };
        salt.zeroize();
        let kek = derive_kek(password, &decode_salt(&kdf_block.salt)?, &kdf)?;
        let (nonce, ciphertext) = aead_encrypt(&kek, &kdf_block.wrapped_key_aad(), &data_key)?;
        let wrapped_key = Blob {
            nonce: B64.encode(nonce),
            ciphertext: B64.encode(ciphertext),
        };

        let data = VaultData::default();
        let plaintext = Zeroizing::new(serde_json::to_vec(&data)?);
        let (nonce, ciphertext) = aead_encrypt(&data_key, DATA_AAD, &plaintext)?;
        let data_blob = Blob {
            nonce: B64.encode(nonce),
            ciphertext: B64.encode(ciphertext),
        };

        let vault = Vault {
            path,
            data_key,
            kdf: kdf_block,
            wrapped_key,
            data_blob,
            data,
            dirty: false,
        };
        let bytes = encode_envelope(&vault.envelope())?;
        write_atomic(&vault.path, &bytes)?;
        Ok(vault)
    }

    /// Opens an existing vault with `password`.
    ///
    /// A wrong password or a wrapped-key authentication failure returns
    /// [`VaultError::WrongPassword`] and never falls back to a backup. When the
    /// primary file is structurally corrupt (bad JSON, wrong format, unknown
    /// version/KDF) and `<path>.bak` opens cleanly, the primary is restored
    /// from the backup and the recovered vault returned.
    pub fn open(path: impl AsRef<Path>, password: &str) -> Result<Vault, VaultError> {
        let path = path.as_ref().to_path_buf();
        let bytes = fs::read(&path)?;
        match open_bytes(&bytes, password, &path) {
            Ok(vault) => Ok(vault),
            Err(primary) if is_structural(&primary) => {
                recover_from_backup(&path, primary, |bak| open_bytes(bak, password, &path))
            }
            Err(primary) => Err(primary),
        }
    }

    /// Opens an existing vault with a raw 32-byte data key (from the OS
    /// keystore), skipping Argon2. A wrong key returns
    /// [`VaultError::WrongPassword`].
    pub fn open_with_key(
        path: impl AsRef<Path>,
        data_key: [u8; KEY_LEN],
    ) -> Result<Vault, VaultError> {
        let path = path.as_ref().to_path_buf();
        let bytes = fs::read(&path)?;
        match open_bytes_with_key(&bytes, data_key, &path) {
            Ok(vault) => Ok(vault),
            Err(primary) if is_structural(&primary) => recover_from_backup(&path, primary, |bak| {
                open_bytes_with_key(bak, data_key, &path)
            }),
            Err(primary) => Err(primary),
        }
    }

    /// Path of the vault file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Cost parameters currently used to derive the KEK.
    pub fn kdf_params(&self) -> KdfParams {
        self.kdf.params()
    }

    /// The random 32-byte data key that encrypts vault content.
    pub fn data_key(&self) -> [u8; KEY_LEN] {
        self.data_key
    }

    /// Decrypted contents, read-only.
    pub fn data(&self) -> &VaultData {
        &self.data
    }

    /// Decrypted contents, mutable. Marks the vault dirty so the next
    /// [`change_password`](Vault::change_password) flushes before re-wrapping.
    pub fn data_mut(&mut self) -> &mut VaultData {
        self.dirty = true;
        &mut self.data
    }

    /// Inserts or replaces secret `key`.
    pub fn set_secret(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.dirty = true;
        self.data.set_secret(key, value);
    }

    /// Returns the secret stored under `key`.
    pub fn secret(&self, key: &str) -> Option<&str> {
        self.data.secret(key)
    }

    /// Removes and returns secret `key`.
    pub fn remove_secret(&mut self, key: &str) -> Option<String> {
        self.dirty = true;
        self.data.remove_secret(key)
    }

    /// Names of all stored secrets, sorted.
    pub fn secret_names(&self) -> Vec<&str> {
        self.data.secret_names()
    }

    /// Inserts or replaces item `id`.
    pub fn put_item(&mut self, id: impl Into<String>, value: serde_json::Value) {
        self.dirty = true;
        self.data.put_item(id, value);
    }

    /// Returns item `id`.
    pub fn item(&self, id: &str) -> Option<&serde_json::Value> {
        self.data.item(id)
    }

    /// Removes and returns item `id`.
    pub fn remove_item(&mut self, id: &str) -> Option<serde_json::Value> {
        self.dirty = true;
        self.data.remove_item(id)
    }

    /// Ids of all stored items, sorted.
    pub fn item_ids(&self) -> Vec<&str> {
        self.data.item_ids()
    }

    /// Encrypts the current contents with a fresh nonce and writes the
    /// envelope atomically, keeping the previous file as `<path>.bak`.
    pub fn save(&mut self) -> Result<(), VaultError> {
        let plaintext = Zeroizing::new(serde_json::to_vec(&self.data)?);
        let (nonce, ciphertext) = aead_encrypt(&self.data_key, DATA_AAD, &plaintext)?;
        let data_blob = Blob {
            nonce: B64.encode(nonce),
            ciphertext: B64.encode(ciphertext),
        };
        let envelope = Envelope {
            format: FORMAT.to_string(),
            version: VERSION,
            kdf: self.kdf.clone(),
            wrapped_key: self.wrapped_key.clone(),
            data: data_blob.clone(),
        };
        let bytes = encode_envelope(&envelope)?;
        write_with_backup(&self.path, &bytes)?;
        self.data_blob = data_blob;
        self.dirty = false;
        Ok(())
    }

    /// Re-wraps the data key under a KEK derived from `new_password` with a
    /// fresh salt. Content ciphertext is left untouched (unless there are
    /// unsaved in-memory edits, which are flushed first with the same data key).
    pub fn change_password(&mut self, new_password: &str) -> Result<(), VaultError> {
        if self.dirty {
            self.save()?;
        }
        let params = self.kdf.params();
        let mut salt = [0u8; SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        let new_kdf = KdfBlock {
            alg: KDF_ALG.to_string(),
            m_cost_kib: params.m_cost_kib,
            t_cost: params.t_cost,
            p_cost: params.p_cost,
            salt: B64.encode(salt),
        };
        salt.zeroize();
        let salt_bytes = decode_salt(&new_kdf.salt)?;
        let kek = derive_kek(new_password, &salt_bytes, &params)?;
        let (nonce, ciphertext) =
            aead_encrypt(&kek, &new_kdf.wrapped_key_aad(), &self.data_key)?;
        let new_wrapped = Blob {
            nonce: B64.encode(nonce),
            ciphertext: B64.encode(ciphertext),
        };
        let envelope = Envelope {
            format: FORMAT.to_string(),
            version: VERSION,
            kdf: new_kdf.clone(),
            wrapped_key: new_wrapped.clone(),
            data: self.data_blob.clone(),
        };
        let bytes = encode_envelope(&envelope)?;
        write_with_backup(&self.path, &bytes)?;
        self.kdf = new_kdf;
        self.wrapped_key = new_wrapped;
        Ok(())
    }

    /// Encrypts arbitrary bytes (e.g. a report file) under the data key and
    /// `aad`. Returns a self-contained JSON envelope with a random 24-byte
    /// nonce. Only a vault holding the same data key can open it.
    pub fn seal_blob(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, VaultError> {
        let (nonce, ciphertext) = aead_encrypt(&self.data_key, aad, plaintext)?;
        let envelope = BlobEnvelope {
            format: BLOB_FORMAT.to_string(),
            version: BLOB_VERSION,
            nonce: B64.encode(nonce),
            ciphertext: B64.encode(ciphertext),
        };
        Ok(serde_json::to_vec(&envelope)?)
    }

    /// Decrypts a blob produced by [`seal_blob`](Vault::seal_blob) with the
    /// same `aad`. AAD mismatch, tampering or a different key returns
    /// [`VaultError::Authentication`].
    pub fn open_blob(&self, aad: &[u8], blob: &[u8]) -> Result<Vec<u8>, VaultError> {
        let envelope: BlobEnvelope = serde_json::from_slice(blob)
            .map_err(|e| VaultError::Format(format!("not a valid blob envelope: {e}")))?;
        if envelope.format != BLOB_FORMAT {
            return Err(VaultError::Format(format!(
                "unexpected blob format {:?}",
                envelope.format
            )));
        }
        if envelope.version != BLOB_VERSION {
            return Err(VaultError::UnsupportedVersion(envelope.version));
        }
        let nonce = decode_nonce("nonce", &envelope.nonce)?;
        let ciphertext = decode_b64("ciphertext", &envelope.ciphertext)?;
        aead_decrypt(&self.data_key, &nonce, aad, &ciphertext)
    }

    fn envelope(&self) -> Envelope {
        Envelope {
            format: FORMAT.to_string(),
            version: VERSION,
            kdf: self.kdf.clone(),
            wrapped_key: self.wrapped_key.clone(),
            data: self.data_blob.clone(),
        }
    }
}

fn encode_envelope(envelope: &Envelope) -> Result<Vec<u8>, VaultError> {
    let mut bytes = serde_json::to_vec_pretty(envelope)?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn parse_envelope(bytes: &[u8]) -> Result<Envelope, VaultError> {
    let envelope: Envelope = serde_json::from_slice(bytes)
        .map_err(|e| VaultError::Format(format!("not a valid vault envelope: {e}")))?;
    if envelope.format != FORMAT {
        return Err(VaultError::Format(format!(
            "unexpected format {:?}",
            envelope.format
        )));
    }
    if envelope.version != VERSION {
        return Err(VaultError::UnsupportedVersion(envelope.version));
    }
    if envelope.kdf.alg != KDF_ALG {
        return Err(VaultError::UnsupportedKdf(envelope.kdf.alg));
    }
    envelope.kdf.params().validate()?;
    Ok(envelope)
}

pub(crate) fn decode_b64(field: &str, value: &str) -> Result<Vec<u8>, VaultError> {
    B64.decode(value)
        .map_err(|e| VaultError::Format(format!("invalid base64 in {field}: {e}")))
}

pub(crate) fn decode_nonce(field: &str, value: &str) -> Result<[u8; NONCE_LEN], VaultError> {
    let raw = decode_b64(field, value)?;
    raw.try_into()
        .map_err(|_| VaultError::Format(format!("{field} must be {NONCE_LEN} bytes")))
}

pub(crate) fn decode_salt(value: &str) -> Result<[u8; SALT_LEN], VaultError> {
    let raw = decode_b64("kdf.salt", value)?;
    raw.try_into()
        .map_err(|_| VaultError::Format(format!("kdf.salt must be {SALT_LEN} bytes")))
}

/// Derives the 32-byte KEK with Argon2id. The derived key is zeroized on drop.
pub(crate) fn derive_kek(
    password: &str,
    salt: &[u8],
    kdf: &KdfParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultError> {
    kdf.validate()?;
    if salt.len() < 8 {
        return Err(VaultError::InvalidKdf("salt must be at least 8 bytes".into()));
    }
    let params = Params::new(kdf.m_cost_kib, kdf.t_cost, kdf.p_cost, Some(KEY_LEN))
        .map_err(|e| VaultError::InvalidKdf(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut key[..])
        .map_err(|e| VaultError::InvalidKdf(e.to_string()))?;
    Ok(key)
}

pub(crate) fn aead_encrypt(
    key: &[u8; KEY_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<([u8; NONCE_LEN], Vec<u8>), VaultError> {
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| VaultError::Authentication)?;
    Ok((nonce, ciphertext))
}

pub(crate) fn aead_decrypt(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, VaultError> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| VaultError::Authentication)
}

/// Unwraps the data key with `password`. Any AEAD failure is reported as
/// [`VaultError::WrongPassword`].
fn unwrap_data_key(
    envelope: &Envelope,
    password: &str,
) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultError> {
    let salt = decode_salt(&envelope.kdf.salt)?;
    let kdf = envelope.kdf.params();
    let kek = derive_kek(password, &salt, &kdf)?;
    let nonce = decode_nonce("wrapped_key.nonce", &envelope.wrapped_key.nonce)?;
    let ciphertext = decode_b64("wrapped_key.ciphertext", &envelope.wrapped_key.ciphertext)?;
    let plaintext = Zeroizing::new(
        aead_decrypt(&kek, &nonce, &envelope.kdf.wrapped_key_aad(), &ciphertext)
            .map_err(|_| VaultError::WrongPassword)?,
    );
    if plaintext.len() != KEY_LEN {
        return Err(VaultError::Format("wrapped key has wrong length".into()));
    }
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(&plaintext);
    Ok(key)
}

/// Decrypts and parses the vault payload. AEAD failure maps to
/// [`VaultError::Authentication`]; callers turn that into `WrongPassword`.
fn decrypt_data(envelope: &Envelope, data_key: &[u8; KEY_LEN]) -> Result<VaultData, VaultError> {
    let nonce = decode_nonce("data.nonce", &envelope.data.nonce)?;
    let ciphertext = decode_b64("data.ciphertext", &envelope.data.ciphertext)?;
    let plaintext = Zeroizing::new(aead_decrypt(data_key, &nonce, DATA_AAD, &ciphertext)?);
    serde_json::from_slice(&plaintext)
        .map_err(|e| VaultError::Format(format!("invalid vault payload: {e}")))
}

fn open_bytes(bytes: &[u8], password: &str, path: &Path) -> Result<Vault, VaultError> {
    let envelope = parse_envelope(bytes)?;
    let data_key = unwrap_data_key(&envelope, password)?;
    let mut key = [0u8; KEY_LEN];
    key.copy_from_slice(&data_key[..]);
    let data = match decrypt_data(&envelope, &key) {
        Ok(data) => data,
        Err(VaultError::Authentication) => return Err(VaultError::WrongPassword),
        Err(other) => return Err(other),
    };
    Ok(Vault {
        path: path.to_path_buf(),
        data_key: key,
        kdf: envelope.kdf,
        wrapped_key: envelope.wrapped_key,
        data_blob: envelope.data,
        data,
        dirty: false,
    })
}

fn open_bytes_with_key(
    bytes: &[u8],
    data_key: [u8; KEY_LEN],
    path: &Path,
) -> Result<Vault, VaultError> {
    let envelope = parse_envelope(bytes)?;
    let data = match decrypt_data(&envelope, &data_key) {
        Ok(data) => data,
        Err(VaultError::Authentication) => return Err(VaultError::WrongPassword),
        Err(other) => return Err(other),
    };
    Ok(Vault {
        path: path.to_path_buf(),
        data_key,
        kdf: envelope.kdf,
        wrapped_key: envelope.wrapped_key,
        data_blob: envelope.data,
        data,
        dirty: false,
    })
}

/// Structural problems that a valid `.bak` may recover from. Authentication
/// failures (wrong password, tampered ciphertext) never trigger a fallback:
/// an old backup must not resurrect an old password or mask tampering.
fn is_structural(err: &VaultError) -> bool {
    matches!(
        err,
        VaultError::Format(_)
            | VaultError::UnsupportedVersion(_)
            | VaultError::UnsupportedKdf(_)
            | VaultError::InvalidKdf(_)
    )
}

/// On a structural primary failure, tries `<path>.bak`. If the backup opens
/// cleanly the primary is restored from it and the vault returned; otherwise
/// the primary error is preserved.
fn recover_from_backup(
    path: &Path,
    primary: VaultError,
    attempt: impl FnOnce(&[u8]) -> Result<Vault, VaultError>,
) -> Result<Vault, VaultError> {
    let backup_path = sibling_path(path, ".bak");
    let backup_bytes = match fs::read(&backup_path) {
        Ok(bytes) => bytes,
        Err(_) => return Err(primary),
    };
    match attempt(&backup_bytes) {
        Ok(vault) => {
            write_atomic(path, &backup_bytes)?;
            Ok(vault)
        }
        Err(_) => Err(primary),
    }
}

/// Overwrites a vault file, its `.bak` and its `.tmp` with zeros then random
/// bytes, syncs and deletes them. Missing files are a no-op.
pub fn wipe_file(path: impl AsRef<Path>) -> Result<(), VaultError> {
    let path = path.as_ref();
    wipe_single(path)?;
    wipe_single(&sibling_path(path, ".bak"))?;
    wipe_single(&sibling_path(path, ".tmp"))?;
    Ok(())
}

fn wipe_single(path: &Path) -> Result<(), VaultError> {
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(VaultError::Io(err)),
    };
    if !metadata.is_file() {
        return Err(VaultError::InvalidInput(format!(
            "wipe target is not a file: {}",
            path.display()
        )));
    }
    let len = metadata.len();
    let mut file = OpenOptions::new().write(true).open(path)?;
    overwrite(&mut file, len, false)?;
    overwrite(&mut file, len, true)?;
    file.sync_all()?;
    // Close the handle before deleting: Windows refuses to remove open files.
    drop(file);
    fs::remove_file(path)?;
    Ok(())
}

fn overwrite(file: &mut File, len: u64, random: bool) -> Result<(), VaultError> {
    file.seek(SeekFrom::Start(0))?;
    let mut chunk = [0u8; 64 * 1024];
    let mut remaining = len;
    while remaining > 0 {
        let n = remaining.min(chunk.len() as u64) as usize;
        if random {
            OsRng.fill_bytes(&mut chunk[..n]);
        } else {
            chunk[..n].fill(0);
        }
        file.write_all(&chunk[..n])?;
        remaining -= n as u64;
    }
    Ok(())
}
