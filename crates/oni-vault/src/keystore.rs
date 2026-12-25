//! OS keystore sealing.
//!
//! On Windows, a 32-byte key is sealed to the current user account with DPAPI
//! (`CryptProtectData` / `CryptUnprotectData`, `CRYPTPROTECT_UI_FORBIDDEN`).
//! The ciphertext is opaque to other users and to the disk; opening it on
//! another machine or account fails. On non-Windows targets these functions
//! return [`VaultError::Unsupported`].

use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::Zeroizing;

use crate::atomic::write_atomic;
use crate::VaultError;

const KEY_LEN: usize = 32;

/// Seals arbitrary bytes with the OS keystore (DPAPI on Windows).
/// Empty input is rejected.
pub fn seal_key(plaintext: &[u8]) -> Result<Vec<u8>, VaultError> {
    #[cfg(windows)]
    {
        platform::protect(plaintext)
    }
    #[cfg(not(windows))]
    {
        let _ = plaintext;
        Err(VaultError::Unsupported)
    }
}

/// Unseals bytes produced by [`seal_key`]. Tampered, truncated or empty input
/// fails with [`VaultError::Keystore`].
pub fn unseal_key(blob: &[u8]) -> Result<Vec<u8>, VaultError> {
    #[cfg(windows)]
    {
        platform::unprotect(blob)
    }
    #[cfg(not(windows))]
    {
        let _ = blob;
        Err(VaultError::Unsupported)
    }
}

/// Sealed 32-byte key file helper.
pub struct Keystore;

impl Keystore {
    /// Loads the sealed 32-byte key from `path`, unsealing it with the OS
    /// keystore. When the file does not exist, generates a random key, seals
    /// it to `path` atomically and returns it.
    pub fn load_or_create(path: impl AsRef<Path>) -> Result<[u8; KEY_LEN], VaultError> {
        let path = path.as_ref();
        match fs::read(path) {
            Ok(blob) => {
                let plaintext = Zeroizing::new(unseal_key(&blob)?);
                if plaintext.len() != KEY_LEN {
                    return Err(VaultError::Keystore(format!(
                        "sealed key must be {KEY_LEN} bytes, got {}",
                        plaintext.len()
                    )));
                }
                let mut key = [0u8; KEY_LEN];
                key.copy_from_slice(&plaintext);
                Ok(key)
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let mut key = [0u8; KEY_LEN];
                OsRng.fill_bytes(&mut key);
                let sealed = seal_key(&key)?;
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent)?;
                    }
                }
                write_atomic(path, &sealed)?;
                Ok(key)
            }
            Err(err) => Err(VaultError::Io(err)),
        }
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod platform {
    use std::io;
    use std::ptr;

    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    use crate::VaultError;

    fn blob_in(data: &[u8]) -> Result<CRYPT_INTEGER_BLOB, VaultError> {
        let len = u32::try_from(data.len())
            .map_err(|_| VaultError::InvalidInput("data too large for DPAPI".into()))?;
        Ok(CRYPT_INTEGER_BLOB {
            cbData: len,
            pbData: data.as_ptr() as *mut u8,
        })
    }

    pub(super) fn protect(plaintext: &[u8]) -> Result<Vec<u8>, VaultError> {
        if plaintext.is_empty() {
            return Err(VaultError::InvalidInput(
                "cannot seal empty plaintext".into(),
            ));
        }
        let input = blob_in(plaintext)?;
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        // SAFETY: `input` points to `plaintext` for the duration of the call;
        // optional entropy/reserved/prompt pointers are null as documented;
        // `output` receives an allocated buffer freed with `LocalFree` below.
        let ok = unsafe {
            CryptProtectData(
                &input,
                ptr::null(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 {
            return Err(VaultError::Keystore(format!(
                "CryptProtectData failed: {}",
                io::Error::last_os_error()
            )));
        }
        if output.pbData.is_null() {
            return Err(VaultError::Keystore(
                "CryptProtectData returned no buffer".into(),
            ));
        }
        // SAFETY: DPAPI guarantees `pbData` points to `cbData` valid bytes.
        let sealed = unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }
            .to_vec();
        // SAFETY: `output.pbData` was allocated by CryptProtectData.
        unsafe {
            LocalFree(output.pbData as _);
        }
        Ok(sealed)
    }

    pub(super) fn unprotect(blob: &[u8]) -> Result<Vec<u8>, VaultError> {
        if blob.is_empty() {
            return Err(VaultError::Keystore(
                "cannot unseal empty keystore blob".into(),
            ));
        }
        let input = blob_in(blob)?;
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        // SAFETY: `input` points to `blob` for the duration of the call;
        // description pointer is null (not requested); other pointers null.
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 {
            return Err(VaultError::Keystore(format!(
                "CryptUnprotectData failed: {}",
                io::Error::last_os_error()
            )));
        }
        if output.pbData.is_null() {
            return Err(VaultError::Keystore(
                "CryptUnprotectData returned no buffer".into(),
            ));
        }
        let len = output.cbData as usize;
        // SAFETY: DPAPI guarantees `pbData` points to `cbData` valid bytes.
        let plaintext = unsafe { std::slice::from_raw_parts(output.pbData, len) }.to_vec();
        // Wipe the DPAPI-owned plaintext buffer before freeing it.
        // SAFETY: `pbData` is writable for `len` bytes and freed just after.
        unsafe {
            for byte in std::slice::from_raw_parts_mut(output.pbData, len) {
                ptr::write_volatile(byte, 0);
            }
            LocalFree(output.pbData as _);
        }
        Ok(plaintext)
    }
}
