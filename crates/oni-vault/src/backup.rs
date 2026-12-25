//! Portable encrypted backup envelope (RF-11).
//!
//! A backup is a self-contained JSON document encrypted with a key derived
//! directly from a user-supplied password (Argon2id) and XChaCha20-Poly1305.
//! Unlike the vault file it is not sealed to the OS keystore or to the vault
//! data key, so it restores on another installation with the same password.
//!
//! On disk (JSON):
//! ```json
//! {
//!   "format": "oni-vault-backup",
//!   "version": 1,
//!   "kdf": { "alg": "argon2id", "m_cost_kib": 19456, "t_cost": 2, "p_cost": 1, "salt": "<b64>" },
//!   "nonce": "<b64>",
//!   "ciphertext": "<b64>"
//! }
//! ```

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{
    aead_decrypt, aead_encrypt, decode_b64, decode_nonce, decode_salt, derive_kek, KdfBlock,
    KDF_ALG, SALT_LEN,
};
use crate::{KdfParams, VaultError};

/// Format identifier for portable backups.
pub const BACKUP_FORMAT: &str = "oni-vault-backup";
/// Backup format version understood by this build.
pub const BACKUP_VERSION: u32 = 1;

/// Associated data prefix binding the encrypted payload to the header.
const BACKUP_AAD_PREFIX: &str = "oni-vault-backup|v1|payload";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupEnvelope {
    format: String,
    version: u32,
    kdf: KdfBlock,
    nonce: String,
    ciphertext: String,
}

fn backup_aad(kdf: &KdfBlock) -> Vec<u8> {
    format!(
        "{BACKUP_AAD_PREFIX}|{}|m={}|t={}|p={}|salt={}",
        kdf.alg, kdf.m_cost_kib, kdf.t_cost, kdf.p_cost, kdf.salt
    )
    .into_bytes()
}

/// Encrypts `payload` into a portable backup envelope protected by `password`.
///
/// The random salt and nonce are fresh on every call. `kdf` controls the
/// Argon2id cost; [`KdfParams::default`] is the production choice.
pub fn create_backup(
    password: &str,
    kdf: KdfParams,
    payload: &[u8],
) -> Result<Vec<u8>, VaultError> {
    kdf.validate()?;
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    let kdf_block = KdfBlock {
        alg: KDF_ALG.to_string(),
        m_cost_kib: kdf.m_cost_kib,
        t_cost: kdf.t_cost,
        p_cost: kdf.p_cost,
        salt: B64.encode(salt),
    };
    let key = derive_kek(password, &salt, &kdf)?;
    salt.zeroize();
    let (nonce, ciphertext) = aead_encrypt(&key, &backup_aad(&kdf_block), payload)?;
    let envelope = BackupEnvelope {
        format: BACKUP_FORMAT.to_string(),
        version: BACKUP_VERSION,
        kdf: kdf_block,
        nonce: B64.encode(nonce),
        ciphertext: B64.encode(ciphertext),
    };
    let mut bytes = serde_json::to_vec_pretty(&envelope)?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// Decrypts a backup envelope produced by [`create_backup`].
///
/// A wrong password or tampered header/ciphertext fails AEAD authentication
/// and returns [`VaultError::WrongPassword`]. Malformed envelopes, unknown
/// formats/versions and invalid KDF parameters return their own errors.
pub fn open_backup(password: &str, bytes: &[u8]) -> Result<Vec<u8>, VaultError> {
    let envelope: BackupEnvelope = serde_json::from_slice(bytes)
        .map_err(|e| VaultError::Format(format!("not a valid backup envelope: {e}")))?;
    if envelope.format != BACKUP_FORMAT {
        return Err(VaultError::Format(format!(
            "unexpected backup format {:?}",
            envelope.format
        )));
    }
    if envelope.version != BACKUP_VERSION {
        return Err(VaultError::UnsupportedVersion(envelope.version));
    }
    if envelope.kdf.alg != KDF_ALG {
        return Err(VaultError::UnsupportedKdf(envelope.kdf.alg));
    }
    envelope.kdf.params().validate()?;
    let salt = decode_salt(&envelope.kdf.salt)?;
    let key = derive_kek(password, &salt, &envelope.kdf.params())?;
    let nonce = decode_nonce("nonce", &envelope.nonce)?;
    let ciphertext = decode_b64("ciphertext", &envelope.ciphertext)?;
    let plaintext = Zeroizing::new(
        aead_decrypt(&key, &nonce, &backup_aad(&envelope.kdf), &ciphertext)
            .map_err(|_| VaultError::WrongPassword)?,
    );
    Ok(plaintext.to_vec())
}
