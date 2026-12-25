use super::*;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

const PASSWORD: &str = "correct horse battery staple";
const NEW_PASSWORD: &str = "a different passphrase entirely";

/// Diretório temporário exclusivo deste teste; removido no `Drop`.
struct TempRoot {
    path: PathBuf,
}

impl TempRoot {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "oni-vault-test-{}-{}",
            std::process::id(),
            name
        ));
        let _ = fs::remove_dir_all(&path);
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn file(&self) -> PathBuf {
        self.path.join("vault.json")
    }

    fn join(&self, rel: &str) -> PathBuf {
        self.path.join(rel)
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn b64_len(value: &Value) -> usize {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;
    let raw = B64.decode(value.as_str().unwrap()).unwrap();
    raw.len()
}

// ---------------------------------------------------------------------------
// Vault crypto
// ---------------------------------------------------------------------------

#[test]
fn kdf_defaults_and_validation() {
    let params = KdfParams::default();
    assert_eq!(params.m_cost_kib, 19_456);
    assert_eq!(params.t_cost, 2);
    assert_eq!(params.p_cost, 1);
    params.validate().unwrap();

    let fast = KdfParams::fast_for_tests();
    fast.validate().unwrap();
    assert!(fast.m_cost_kib < params.m_cost_kib);

    for bad in [
        KdfParams {
            m_cost_kib: 0,
            ..fast
        },
        KdfParams {
            m_cost_kib: KdfParams::MAX_M_COST_KIB + 1,
            ..fast
        },
        KdfParams {
            t_cost: 0,
            ..fast
        },
        KdfParams {
            t_cost: KdfParams::MAX_T_COST + 1,
            ..fast
        },
        KdfParams {
            p_cost: 0,
            ..fast
        },
        KdfParams {
            p_cost: KdfParams::MAX_P_COST + 1,
            ..fast
        },
        KdfParams {
            m_cost_kib: 16,
            t_cost: 1,
            p_cost: 4,
        },
    ] {
        assert!(
            matches!(bad.validate(), Err(VaultError::InvalidKdf(_))),
            "expected InvalidKdf for {bad:?}"
        );
    }
}

#[test]
fn envelope_shape_and_no_plaintext_leak() {
    let root = TempRoot::new("shape");
    let path = root.file();
    let mut vault = Vault::create(&path, PASSWORD, KdfParams::fast_for_tests()).unwrap();
    vault.set_secret("deepseek_api_key", "sk-secret-value-12345");
    vault.put_item("conv-1", json!({"messages": ["private conversation text"]}));
    vault.save().unwrap();

    let raw = read_json(&path);
    assert_eq!(raw["format"], json!("oni-vault"));
    assert_eq!(raw["version"], json!(1));
    assert_eq!(raw["kdf"]["alg"], json!("argon2id"));
    assert_eq!(raw["kdf"]["m_cost_kib"], json!(64));
    assert_eq!(raw["kdf"]["t_cost"], json!(1));
    assert_eq!(raw["kdf"]["p_cost"], json!(1));
    assert_eq!(b64_len(&raw["kdf"]["salt"]), 32);
    assert_eq!(b64_len(&raw["wrapped_key"]["nonce"]), 24);
    assert_eq!(b64_len(&raw["data"]["nonce"]), 24);
    assert!(raw["wrapped_key"]["ciphertext"].as_str().unwrap().len() > 32);
    assert!(raw["data"]["ciphertext"].as_str().unwrap().len() > 32);

    let object = raw.as_object().unwrap();
    let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["data", "format", "kdf", "version", "wrapped_key"]);

    let on_disk = fs::read_to_string(&path).unwrap();
    assert!(!on_disk.contains("sk-secret-value-12345"));
    assert!(!on_disk.contains("private conversation text"));
    assert!(!on_disk.contains("deepseek_api_key"));
    assert!(!on_disk.contains("conv-1"));
    assert!(!on_disk.contains(PASSWORD));
    assert!(!root.join("vault.json.tmp").exists());
    // `save()` keeps the create-time file as .bak.
    assert!(root.join("vault.json.bak").is_file());
}

#[test]
fn create_open_roundtrip_and_wrong_password() {
    let root = TempRoot::new("roundtrip");
    let path = root.file();
    let mut vault = Vault::create(&path, PASSWORD, KdfParams::fast_for_tests()).unwrap();
    assert_eq!(vault.path(), path.as_path());
    assert!(vault.secret_names().is_empty());
    assert!(vault.item_ids().is_empty());

    vault.set_secret("openai", "sk-openai-xyz");
    vault.set_secret("anthropic", "sk-ant-abc");
    vault.put_item("report-1", json!({"title": "Achado", "items": [1, 2, 3]}));
    vault.save().unwrap();

    let reopened = Vault::open(&path, PASSWORD).unwrap();
    assert_eq!(reopened.secret("openai"), Some("sk-openai-xyz"));
    assert_eq!(reopened.secret("anthropic"), Some("sk-ant-abc"));
    assert_eq!(reopened.secret("missing"), None);
    assert_eq!(
        reopened.secret_names(),
        vec!["anthropic", "openai"]
    );
    assert_eq!(
        reopened.item("report-1"),
        Some(&json!({"title": "Achado", "items": [1, 2, 3]}))
    );
    assert_eq!(reopened.item_ids(), vec!["report-1"]);
    assert_eq!(reopened.item("nope"), None);

    let attempted = "not-the-vault-password-xyz";
    let err = Vault::open(&path, attempted).unwrap_err();
    assert!(matches!(err, VaultError::WrongPassword), "got {err:?}");
    assert!(!err.to_string().contains(PASSWORD));
    assert!(!err.to_string().contains(attempted));
}

#[test]
fn create_refuses_existing_file_and_invalid_kdf() {
    let root = TempRoot::new("exists");
    let path = root.file();
    Vault::create(&path, PASSWORD, KdfParams::fast_for_tests()).unwrap();
    let before = fs::read(&path).unwrap();

    let err = Vault::create(&path, "other", KdfParams::fast_for_tests()).unwrap_err();
    assert!(matches!(err, VaultError::AlreadyExists(_)), "got {err:?}");
    assert_eq!(fs::read(&path).unwrap(), before);

    let other = root.join("other.json");
    let bad = KdfParams {
        m_cost_kib: 1,
        t_cost: 1,
        p_cost: 1,
    };
    let err = Vault::create(&other, PASSWORD, bad).unwrap_err();
    assert!(matches!(err, VaultError::InvalidKdf(_)), "got {err:?}");
    assert!(!other.exists());
}

#[test]
fn open_missing_file_is_io_not_found() {
    let root = TempRoot::new("missing");
    let err = Vault::open(root.file(), PASSWORD).unwrap_err();
    match err {
        VaultError::Io(io) => assert_eq!(io.kind(), std::io::ErrorKind::NotFound),
        other => panic!("unexpected error {other:?}"),
    }
}

#[test]
fn open_with_key_roundtrip_and_wrong_key() {
    let root = TempRoot::new("open-with-key");
    let path = root.file();
    let mut vault = Vault::create(&path, PASSWORD, KdfParams::fast_for_tests()).unwrap();
    vault.set_secret("k", "v");
    vault.save().unwrap();
    let key = vault.data_key();
    drop(vault);

    let mut keyed = Vault::open_with_key(&path, key).unwrap();
    assert_eq!(keyed.secret("k"), Some("v"));
    assert_eq!(keyed.data_key(), key);

    // Saving through a key-opened vault keeps the password wrapper valid.
    keyed.set_secret("k2", "v2");
    keyed.save().unwrap();
    let reopened = Vault::open(&path, PASSWORD).unwrap();
    assert_eq!(reopened.secret("k"), Some("v"));
    assert_eq!(reopened.secret("k2"), Some("v2"));
    assert_eq!(reopened.data_key(), key);

    let mut wrong = [0u8; 32];
    wrong[0] = 1;
    let err = Vault::open_with_key(&path, wrong).unwrap_err();
    assert!(matches!(err, VaultError::WrongPassword), "got {err:?}");
}

#[test]
fn save_uses_fresh_nonce_and_keeps_previous_as_bak() {
    let root = TempRoot::new("fresh-nonce");
    let path = root.file();
    let mut vault = Vault::create(&path, PASSWORD, KdfParams::fast_for_tests()).unwrap();
    vault.set_secret("k", "first");
    vault.save().unwrap();
    let first_raw = read_json(&path);
    let first_nonce = first_raw["data"]["nonce"].as_str().unwrap().to_string();
    let first_bytes = fs::read(&path).unwrap();

    vault.set_secret("k", "second");
    vault.save().unwrap();
    let second_raw = read_json(&path);
    let second_nonce = second_raw["data"]["nonce"].as_str().unwrap();
    assert_ne!(first_nonce, second_nonce);
    assert_ne!(first_raw["data"]["ciphertext"], second_raw["data"]["ciphertext"]);
    assert!(!root.join("vault.json.tmp").exists());

    // .bak holds the previous good version.
    let bak = root.join("vault.json.bak");
    assert_eq!(fs::read(&bak).unwrap(), first_bytes);
    let from_bak = Vault::open(&bak, PASSWORD).unwrap();
    assert_eq!(from_bak.secret("k"), Some("first"));
    assert_eq!(Vault::open(&path, PASSWORD).unwrap().secret("k"), Some("second"));
}

#[test]
fn change_password_rewraps_only() {
    let root = TempRoot::new("change-password");
    let path = root.file();
    let mut vault = Vault::create(&path, PASSWORD, KdfParams::fast_for_tests()).unwrap();
    vault.set_secret("api", "sk-value");
    vault.put_item("i1", json!({"n": 1}));
    vault.save().unwrap();

    let before = read_json(&path);
    let key_before = vault.data_key();
    vault.change_password(NEW_PASSWORD).unwrap();
    let after = read_json(&path);

    // Content ciphertext untouched: only the key wrap and salt changed.
    assert_eq!(before["data"], after["data"]);
    assert_ne!(before["kdf"]["salt"], after["kdf"]["salt"]);
    assert_ne!(before["wrapped_key"]["nonce"], after["wrapped_key"]["nonce"]);
    assert_ne!(before["wrapped_key"]["ciphertext"], after["wrapped_key"]["ciphertext"]);
    assert_eq!(vault.data_key(), key_before);
    assert_eq!(read_json(&path)["data"], before["data"]);

    let err = Vault::open(&path, PASSWORD).unwrap_err();
    assert!(matches!(err, VaultError::WrongPassword), "got {err:?}");
    let reopened = Vault::open(&path, NEW_PASSWORD).unwrap();
    assert_eq!(reopened.secret("api"), Some("sk-value"));
    assert_eq!(reopened.item("i1"), Some(&json!({"n": 1})));
    assert_eq!(reopened.data_key(), key_before);
    // Still openable with the raw key.
    assert!(Vault::open_with_key(&path, key_before).is_ok());
}

#[test]
fn change_password_flushes_dirty_state() {
    let root = TempRoot::new("change-password-dirty");
    let path = root.file();
    let mut vault = Vault::create(&path, PASSWORD, KdfParams::fast_for_tests()).unwrap();
    vault.set_secret("fresh", "unsaved");
    vault.change_password(NEW_PASSWORD).unwrap();
    drop(vault);

    let reopened = Vault::open(&path, NEW_PASSWORD).unwrap();
    assert_eq!(reopened.secret("fresh"), Some("unsaved"));
}

#[test]
fn seal_blob_open_blob_roundtrip_and_aad_binding() {
    let root = TempRoot::new("blob");
    let path = root.file();
    let mut vault = Vault::create(&path, PASSWORD, KdfParams::fast_for_tests()).unwrap();
    vault.set_secret("k", "v");
    vault.save().unwrap();

    let report = b"{\"report\": \"verbatim bytes\", \"n\": 42}";
    let aad = b"report:abc123";
    let blob = vault.seal_blob(aad, report).unwrap();
    let parsed: Value = serde_json::from_slice(&blob).unwrap();
    assert_eq!(parsed["format"], json!("oni-vault-blob"));
    assert_eq!(parsed["version"], json!(1));
    assert_eq!(b64_len(&parsed["nonce"]), 24);
    assert!(!String::from_utf8_lossy(&blob).contains("verbatim"));

    assert_eq!(vault.open_blob(aad, &blob).unwrap(), report);
    // Fresh nonce per seal.
    let blob2 = vault.seal_blob(aad, report).unwrap();
    assert_ne!(blob, blob2);

    // Wrong AAD fails authentication.
    let err = vault.open_blob(b"report:other", &blob).unwrap_err();
    assert!(matches!(err, VaultError::Authentication), "got {err:?}");

    // Tampered ciphertext fails authentication.
    let mut tampered: Value = serde_json::from_slice(&blob).unwrap();
    let mut ct = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        tampered["ciphertext"].as_str().unwrap(),
    )
    .unwrap();
    ct[0] ^= 0x01;
    tampered["ciphertext"] = json!(base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        ct
    ));
    let tampered_bytes = serde_json::to_vec(&tampered).unwrap();
    let err = vault.open_blob(aad, &tampered_bytes).unwrap_err();
    assert!(matches!(err, VaultError::Authentication), "got {err:?}");

    // Not a blob envelope at all.
    let err = vault.open_blob(aad, b"not json").unwrap_err();
    assert!(matches!(err, VaultError::Format(_)), "got {err:?}");
    let err = vault.open_blob(aad, br#"{"format":"other","version":1,"nonce":"","ciphertext":""}"#).unwrap_err();
    assert!(matches!(err, VaultError::Format(_)), "got {err:?}");

    // Survives reopen and password change: same data key.
    vault.change_password(NEW_PASSWORD).unwrap();
    drop(vault);
    let reopened = Vault::open(&path, NEW_PASSWORD).unwrap();
    assert_eq!(reopened.open_blob(aad, &blob).unwrap(), report);
}

#[test]
fn tampered_headers_and_wrong_password_fail() {
    let root = TempRoot::new("tamper");
    let path = root.file();
    let mut vault = Vault::create(&path, PASSWORD, KdfParams::fast_for_tests()).unwrap();
    vault.set_secret("k", "v");
    vault.save().unwrap();
    // Exercise the primary file only; a .bak would legitimately recover from
    // structural header damage.
    fs::remove_file(root.join("vault.json.bak")).unwrap();
    let good = read_json(&path);

    let write = |value: &Value| fs::write(&path, serde_json::to_vec(value).unwrap()).unwrap();

    // Format mismatch.
    let mut v = good.clone();
    v["format"] = json!("other-vault");
    write(&v);
    assert!(matches!(Vault::open(&path, PASSWORD).unwrap_err(), VaultError::Format(_)));

    // Unsupported version.
    let mut v = good.clone();
    v["version"] = json!(2);
    write(&v);
    assert!(matches!(
        Vault::open(&path, PASSWORD).unwrap_err(),
        VaultError::UnsupportedVersion(2)
    ));

    // Unknown KDF.
    let mut v = good.clone();
    v["kdf"]["alg"] = json!("scrypt");
    write(&v);
    assert!(matches!(Vault::open(&path, PASSWORD).unwrap_err(), VaultError::UnsupportedKdf(_)));

    // Out-of-bounds KDF parameters.
    let mut v = good.clone();
    v["kdf"]["m_cost_kib"] = json!(4);
    write(&v);
    assert!(matches!(Vault::open(&path, PASSWORD).unwrap_err(), VaultError::InvalidKdf(_)));

    // Header tampering (KDF cost) breaks the wrapped-key AAD binding.
    let mut v = good.clone();
    v["kdf"]["m_cost_kib"] = json!(65);
    write(&v);
    assert!(matches!(
        Vault::open(&path, PASSWORD).unwrap_err(),
        VaultError::WrongPassword
    ));

    // Tampered wrapped key.
    let mut v = good.clone();
    let mut wrapped = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        v["wrapped_key"]["ciphertext"].as_str().unwrap(),
    )
    .unwrap();
    wrapped[0] ^= 0x01;
    v["wrapped_key"]["ciphertext"] = json!(base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        wrapped
    ));
    write(&v);
    assert!(matches!(
        Vault::open(&path, PASSWORD).unwrap_err(),
        VaultError::WrongPassword
    ));

    // Tampered data ciphertext.
    let mut v = good.clone();
    let mut data = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        v["data"]["ciphertext"].as_str().unwrap(),
    )
    .unwrap();
    data[0] ^= 0x01;
    v["data"]["ciphertext"] = json!(base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        data
    ));
    write(&v);
    assert!(matches!(
        Vault::open(&path, PASSWORD).unwrap_err(),
        VaultError::WrongPassword
    ));

    // Bad nonce length is a format error.
    let mut v = good.clone();
    v["data"]["nonce"] = json!("AAAA");
    write(&v);
    assert!(matches!(Vault::open(&path, PASSWORD).unwrap_err(), VaultError::Format(_)));

    // Restore good file and confirm it still opens.
    write(&good);
    assert_eq!(Vault::open(&path, PASSWORD).unwrap().secret("k"), Some("v"));
}

#[test]
fn corrupt_main_recovers_from_bak() {
    let root = TempRoot::new("bak-recover");
    let path = root.file();
    let mut vault = Vault::create(&path, PASSWORD, KdfParams::fast_for_tests()).unwrap();
    vault.set_secret("k", "first");
    vault.save().unwrap();
    vault.set_secret("k", "second");
    vault.save().unwrap();
    // .bak now holds the "first" version; main holds "second".
    let bak_bytes = fs::read(root.join("vault.json.bak")).unwrap();

    // Structural corruption: the .bak opens and the primary is restored.
    fs::write(&path, b"{ not a vault").unwrap();
    let recovered = Vault::open(&path, PASSWORD).unwrap();
    assert_eq!(recovered.secret("k"), Some("first"));
    assert_eq!(fs::read(&path).unwrap(), bak_bytes);

    // AEAD failure is not a fallback case: a tampered ciphertext fails closed
    // with WrongPassword and never swaps in an older backup.
    let mut raw = read_json(&path);
    raw["wrapped_key"]["ciphertext"] = json!("AAAA");
    let tampered_bytes = serde_json::to_vec(&raw).unwrap();
    fs::write(&path, &tampered_bytes).unwrap();
    assert!(matches!(
        Vault::open(&path, PASSWORD).unwrap_err(),
        VaultError::WrongPassword
    ));
    assert_eq!(fs::read(&path).unwrap(), tampered_bytes);

    // Wrong password is still wrong even with a backup present.
    fs::write(&path, &bak_bytes).unwrap();
    let err = Vault::open(&path, "nope").unwrap_err();
    assert!(matches!(err, VaultError::WrongPassword), "got {err:?}");
}

#[test]
fn corrupt_main_without_backup_fails_format() {
    let root = TempRoot::new("no-bak");
    let path = root.file();
    Vault::create(&path, PASSWORD, KdfParams::fast_for_tests()).unwrap();
    assert!(!root.join("vault.json.bak").exists());
    fs::write(&path, b"garbage").unwrap();
    let err = Vault::open(&path, PASSWORD).unwrap_err();
    assert!(matches!(err, VaultError::Format(_)), "got {err:?}");
    assert_eq!(fs::read(&path).unwrap(), b"garbage");
}

#[test]
fn wipe_file_removes_main_bak_and_tmp() {
    let root = TempRoot::new("wipe");
    let path = root.file();
    let mut vault = Vault::create(&path, PASSWORD, KdfParams::fast_for_tests()).unwrap();
    vault.set_secret("k", "v");
    vault.save().unwrap();
    vault.set_secret("k", "v2");
    vault.save().unwrap();
    fs::write(root.join("vault.json.tmp"), b"leftover").unwrap();
    assert!(path.is_file());
    assert!(root.join("vault.json.bak").is_file());
    assert!(root.join("vault.json.tmp").is_file());

    wipe_file(&path).unwrap();
    assert!(!path.exists());
    assert!(!root.join("vault.json.bak").exists());
    assert!(!root.join("vault.json.tmp").exists());

    // Idempotent on missing files.
    wipe_file(&path).unwrap();
}

#[test]
fn debug_redacts_secrets_and_items() {
    let root = TempRoot::new("debug");
    let path = root.file();
    let mut vault = Vault::create(&path, PASSWORD, KdfParams::fast_for_tests()).unwrap();
    vault.set_secret("api_key", "sk-super-secret-value");
    vault.put_item("conv", json!({"text": "private conversation body"}));
    vault.save().unwrap();

    let vault_dbg = format!("{vault:?}");
    assert!(vault_dbg.contains("redacted"));
    assert!(!vault_dbg.contains("sk-super-secret-value"));
    assert!(!vault_dbg.contains("private conversation body"));
    assert!(!vault_dbg.contains("api_key"));
    assert!(!vault_dbg.contains(PASSWORD));

    let data_dbg = format!("{:?}", vault.data());
    assert!(data_dbg.contains("redacted"));
    assert!(!data_dbg.contains("sk-super-secret-value"));
    assert!(!data_dbg.contains("private conversation body"));
    assert!(!data_dbg.contains("api_key"));
}

#[test]
fn vault_data_methods() {
    let mut data = VaultData::default();
    data.set_secret("b", "2");
    data.set_secret("a", "1");
    assert_eq!(data.secret("a"), Some("1"));
    assert_eq!(data.secret("zzz"), None);
    assert_eq!(data.secret_names(), vec!["a", "b"]);
    assert_eq!(data.remove_secret("a"), Some("1".to_string()));
    assert_eq!(data.remove_secret("a"), None);
    assert_eq!(data.secret_names(), vec!["b"]);

    data.put_item("i2", json!(2));
    data.put_item("i1", json!({"x": 1}));
    assert_eq!(data.item("i1"), Some(&json!({"x": 1})));
    assert_eq!(data.item_ids(), vec!["i1", "i2"]);
    assert_eq!(data.remove_item("i2"), Some(json!(2)));
    assert_eq!(data.remove_item("i2"), None);
    assert_eq!(data.item_ids(), vec!["i1"]);
}

#[test]
fn vault_accessors_and_removals_mark_dirty_and_persist() {
    let root = TempRoot::new("accessors");
    let path = root.file();
    let mut vault = Vault::create(&path, PASSWORD, KdfParams::fast_for_tests()).unwrap();
    vault.set_secret("a", "1");
    vault.set_secret("b", "2");
    vault.put_item("i1", json!("one"));
    vault.put_item("i2", json!("two"));
    assert_eq!(vault.remove_secret("a"), Some("1".to_string()));
    assert_eq!(vault.remove_item("i2"), Some(json!("two")));
    vault.data_mut().set_secret("c", "3");
    vault.save().unwrap();

    let reopened = Vault::open(&path, PASSWORD).unwrap();
    assert_eq!(reopened.secret_names(), vec!["b", "c"]);
    assert_eq!(reopened.item_ids(), vec!["i1"]);
    assert_eq!(reopened.kdf_params(), KdfParams::fast_for_tests());
}

#[test]
fn default_kdf_params_roundtrip() {
    let root = TempRoot::new("default-kdf");
    let path = root.file();
    let mut vault = Vault::create(&path, PASSWORD, KdfParams::default()).unwrap();
    vault.set_secret("k", "v");
    vault.save().unwrap();
    let raw = read_json(&path);
    assert_eq!(raw["kdf"]["m_cost_kib"], json!(19_456));
    assert_eq!(raw["kdf"]["t_cost"], json!(2));
    assert_eq!(raw["kdf"]["p_cost"], json!(1));

    let reopened = Vault::open(&path, PASSWORD).unwrap();
    assert_eq!(reopened.secret("k"), Some("v"));
    assert_eq!(reopened.kdf_params(), KdfParams::default());
}

// ---------------------------------------------------------------------------
// Keystore (Windows DPAPI)
// ---------------------------------------------------------------------------

#[cfg(windows)]
#[test]
fn dpapi_seal_unseal_roundtrip() {
    let key = [0x42u8; 32];
    let sealed = seal_key(&key).unwrap();
    assert_ne!(sealed.as_slice(), &key);
    assert!(sealed.len() > key.len());
    let opened = unseal_key(&sealed).unwrap();
    assert_eq!(opened, key);

    // Sealing again produces a different ciphertext but unseals the same.
    let sealed2 = seal_key(&key).unwrap();
    assert_ne!(sealed, sealed2);
    assert_eq!(unseal_key(&sealed2).unwrap(), key);
}

#[cfg(windows)]
#[test]
fn dpapi_unseal_rejects_tampered_empty_and_garbage() {
    assert!(matches!(seal_key(&[]), Err(VaultError::InvalidInput(_))));
    assert!(matches!(unseal_key(&[]), Err(VaultError::Keystore(_))));
    assert!(matches!(
        unseal_key(b"not a dpapi blob"),
        Err(VaultError::Keystore(_))
    ));

    let sealed = seal_key(b"thirty-two-byte-vault-key-123456").unwrap();
    for idx in [0usize, sealed.len() / 2, sealed.len() - 1] {
        let mut tampered = sealed.clone();
        tampered[idx] ^= 0x01;
        assert!(
            matches!(unseal_key(&tampered), Err(VaultError::Keystore(_))),
            "tamper at byte {idx} was accepted"
        );
    }
    let truncated = &sealed[..sealed.len() - 1];
    assert!(matches!(unseal_key(truncated), Err(VaultError::Keystore(_))));
}

#[cfg(windows)]
#[test]
fn keystore_load_or_create_roundtrip_and_tamper() {
    let root = TempRoot::new("keystore");
    let path = root.join("nested").join("keystore.bin");

    let key1 = Keystore::load_or_create(&path).unwrap();
    assert_eq!(key1.len(), 32);
    assert!(key1.iter().any(|b| *b != 0));
    assert!(path.is_file());
    let on_disk = fs::read(&path).unwrap();
    assert_ne!(on_disk.as_slice(), &key1);
    assert!(!on_disk.windows(32).any(|w| w == key1));

    // Reopening unseals the same key.
    let key2 = Keystore::load_or_create(&path).unwrap();
    assert_eq!(key1, key2);

    // Tampering fails rather than producing a different key.
    let mut tampered = on_disk.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0x01;
    fs::write(&path, &tampered).unwrap();
    assert!(matches!(
        Keystore::load_or_create(&path),
        Err(VaultError::Keystore(_))
    ));

    // Empty file fails.
    fs::write(&path, b"").unwrap();
    assert!(matches!(
        Keystore::load_or_create(&path),
        Err(VaultError::Keystore(_))
    ));

    // A valid DPAPI blob that is not 32 bytes is rejected.
    let short = seal_key(b"short").unwrap();
    fs::write(&path, &short).unwrap();
    assert!(matches!(
        Keystore::load_or_create(&path),
        Err(VaultError::Keystore(_))
    ));
}

// ---------------------------------------------------------------------------
// Findings store (RF-12)
// ---------------------------------------------------------------------------

fn finding(id: &str, host: &str, level: Level, captured_at_ms: u64) -> FindingMeta {
    FindingMeta {
        id: id.to_string(),
        label: String::new(),
        level,
        host: host.to_string(),
        url: format!("http://{host}/"),
        title: format!("Finding {id}"),
        source: FindingSource::AutoOnion,
        category: "secret".to_string(),
        rule_id: "R-001".to_string(),
        captured_at_ms,
        evidence_hash: format!("hash-{id}"),
        status: "new".to_string(),
    }
}

#[test]
fn level_suffix_dirs_and_parse() {
    assert_eq!(Level::Normal.label_suffix(), "Normal");
    assert_eq!(Level::Critico.label_suffix(), "CRITICO");
    assert_eq!(Level::Normal.dir_name(), "normal");
    assert_eq!(Level::Critico.dir_name(), "critico");

    assert_eq!(Level::parse("normal"), Some(Level::Normal));
    assert_eq!(Level::parse("NORMAL"), Some(Level::Normal));
    assert_eq!(Level::parse("  Normal "), Some(Level::Normal));
    assert_eq!(Level::parse("critico"), Some(Level::Critico));
    assert_eq!(Level::parse("CRITICO"), Some(Level::Critico));
    assert_eq!(Level::parse("Crítico"), Some(Level::Critico));
    assert_eq!(Level::parse("CRÍTICO"), Some(Level::Critico));
    assert_eq!(Level::parse("high"), None);
    assert_eq!(Level::parse(""), None);

    // Serde uses NORMAL / CRITICO and accepts any case on read.
    assert_eq!(serde_json::to_string(&Level::Normal).unwrap(), "\"NORMAL\"");
    assert_eq!(serde_json::to_string(&Level::Critico).unwrap(), "\"CRITICO\"");
    let parsed: Level = serde_json::from_str("\"critico\"").unwrap();
    assert_eq!(parsed, Level::Critico);
    assert!(serde_json::from_str::<Level>("\"bogus\"").is_err());
}

#[test]
fn sanitize_component_cases() {
    assert_eq!(
        sanitize_component("  <bad>:\"/\\|?*\u{0007}host.onion  "),
        "badhost.onion"
    );
    assert_eq!(sanitize_component("a\u{0000}b\u{001f}c"), "abc");
    assert_eq!(sanitize_component("name..."), "name");
    assert_eq!(sanitize_component("name. . ."), "name");
    assert_eq!(sanitize_component("normal name"), "normal name");
    assert_eq!(sanitize_component(""), "finding");
    assert_eq!(sanitize_component("   \t\n "), "finding");
    assert_eq!(sanitize_component("<>:\"/\\|?*"), "finding");
    assert_eq!(sanitize_component("..."), "finding");

    let long = "a".repeat(300);
    let sanitized = sanitize_component(&long);
    assert_eq!(sanitized.chars().count(), MAX_COMPONENT_LEN);
    assert_eq!(sanitized.len(), MAX_COMPONENT_LEN);

    // Caps by characters, not bytes.
    let unicode = "é".repeat(300);
    let sanitized = sanitize_component(&unicode);
    assert_eq!(sanitized.chars().count(), MAX_COMPONENT_LEN);
    assert!(sanitized.len() > MAX_COMPONENT_LEN);

    // Truncation never leaves a trailing dot.
    let dotted = format!("{}.tail", "x".repeat(118));
    let sanitized = sanitize_component(&dotted);
    assert!(!sanitized.ends_with('.'));
    assert!(sanitized.chars().count() <= MAX_COMPONENT_LEN);
}

#[test]
fn make_label_cases() {
    assert_eq!(make_label("abcdef.onion", Level::Critico), "Site abcdef.onion CRITICO");
    assert_eq!(make_label("abcdef.onion", Level::Normal), "Site abcdef.onion Normal");
    assert_eq!(make_label("", Level::Critico), "Site finding CRITICO");
    assert_eq!(make_label("  <evil>/host?  ", Level::Normal), "Site evilhost Normal");

    let long = format!("{}.onion", "x".repeat(300));
    let label = make_label(&long, Level::Critico);
    assert_eq!(label.chars().count(), MAX_COMPONENT_LEN);
    assert!(label.starts_with("Site xxx"));
    assert!(label.ends_with(" CRITICO"));
    assert!(!label.contains(['<', '>', ':', '"', '/', '\\', '|', '?', '*']));

    let long_normal = make_label(&long, Level::Normal);
    assert!(long_normal.ends_with(" Normal"));
    assert!(long_normal.chars().count() <= MAX_COMPONENT_LEN);
}

#[test]
fn save_layout_and_verbatim_report() {
    let root = TempRoot::new("findings-save");
    let store = FindingsStore::new(root.path());
    assert_eq!(store.root(), root.path());

    let report = b"{\"sealed\":\"bytes\",\"n\":7}";
    let normal = finding("n1", "abcdef.onion", Level::Normal, 1000);
    let saved_normal = store.save(&normal, report).unwrap();
    assert_eq!(saved_normal.meta.label, "Site abcdef.onion Normal");
    assert_eq!(saved_normal.meta.level, Level::Normal);
    assert_eq!(
        saved_normal.dir,
        root.join("findings").join("normal").join("Site abcdef.onion Normal")
    );
    assert_eq!(saved_normal.report_path, saved_normal.dir.join("report.json"));
    assert_eq!(saved_normal.evidence_dir, saved_normal.dir.join("evidence"));
    assert_eq!(fs::read(&saved_normal.report_path).unwrap(), report);
    assert!(saved_normal.evidence_dir.is_dir());
    assert!(root.join("findings").join("index.json").is_file());

    let crit_report = b"critical report bytes";
    let crit = finding("c1", "XYZ.onion", Level::Critico, 500);
    let saved_crit = store.save(&crit, crit_report).unwrap();
    assert_eq!(saved_crit.meta.label, "Site XYZ.onion CRITICO");
    assert_eq!(
        saved_crit.dir,
        root.join("findings").join("critico").join("Site XYZ.onion CRITICO")
    );
    assert_eq!(fs::read(&saved_crit.report_path).unwrap(), crit_report);
    assert!(saved_crit.evidence_dir.is_dir());
    assert!(!root.join("findings").join("normal").join("index.json").exists());

    // list reflects both, critico first.
    let listed = store.list().unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].id, "c1");
    assert_eq!(listed[1].id, "n1");
}

#[test]
fn list_orders_critico_first_then_newest() {
    let root = TempRoot::new("findings-order");
    let store = FindingsStore::new(root.path());
    store.save(&finding("n-old", "a.onion", Level::Normal, 50), b"r").unwrap();
    store.save(&finding("n-new", "b.onion", Level::Normal, 1000), b"r").unwrap();
    store.save(&finding("n-mid", "c.onion", Level::Normal, 500), b"r").unwrap();
    store.save(&finding("c-old", "d.onion", Level::Critico, 100), b"r").unwrap();
    store.save(&finding("c-new", "e.onion", Level::Critico, 900), b"r").unwrap();

    let ids: Vec<String> = store.list().unwrap().into_iter().map(|m| m.id).collect();
    assert_eq!(ids, ["c-new", "c-old", "n-new", "n-mid", "n-old"]);
}

#[test]
fn collision_suffix_never_overwrites_existing_folders() {
    let root = TempRoot::new("findings-collision");
    let store = FindingsStore::new(root.path());
    let first = store.save(&finding("id-1", "dup.onion", Level::Normal, 10), b"first").unwrap();
    let second = store.save(&finding("id-2", "dup.onion", Level::Normal, 20), b"second").unwrap();
    let third = store.save(&finding("id-3", "dup.onion", Level::Critico, 30), b"third-crit").unwrap();
    let fourth = store.save(&finding("id-4", "dup.onion", Level::Critico, 40), b"fourth-crit").unwrap();

    assert_eq!(first.meta.label, "Site dup.onion Normal");
    assert_ne!(second.meta.label, first.meta.label);
    assert!(second.meta.label.starts_with("Site dup.onion Normal ["));
    assert!(second.meta.label.ends_with(']'));
    assert_ne!(second.dir, first.dir);
    assert_eq!(fs::read(&first.report_path).unwrap(), b"first");
    assert_eq!(fs::read(&second.report_path).unwrap(), b"second");
    assert!(first.dir.is_dir());
    assert!(second.dir.is_dir());

    // Critico labels carry the CRITICO suffix plus the collision hash.
    assert_eq!(third.meta.label, "Site dup.onion CRITICO");
    assert!(fourth.meta.label.starts_with("Site dup.onion CRITICO ["));
    assert_eq!(fs::read(&fourth.report_path).unwrap(), b"fourth-crit");

    // Four distinct folders in total; nothing overwritten.
    assert_eq!(store.list().unwrap().len(), 4);
    assert!(first.report_path.is_file() && second.report_path.is_file());
    assert!(third.report_path.is_file() && fourth.report_path.is_file());

    // All labels stay within the component cap.
    for meta in store.list().unwrap() {
        assert!(meta.label.chars().count() <= MAX_COMPONENT_LEN);
    }
}

#[test]
fn collision_suffix_fits_long_hosts_within_cap() {
    let root = TempRoot::new("findings-collision-long");
    let store = FindingsStore::new(root.path());
    let long_host = format!("{}.onion", "h".repeat(300));
    let first = store.save(&finding("l1", &long_host, Level::Critico, 1), b"a").unwrap();
    let second = store.save(&finding("l2", &long_host, Level::Critico, 2), b"b").unwrap();
    assert_eq!(first.meta.label.chars().count(), MAX_COMPONENT_LEN);
    assert!(second.meta.label.chars().count() <= MAX_COMPONENT_LEN);
    assert!(second.meta.label.ends_with(']'));
    assert!(second.meta.label.ends_with(Level::Critico.label_suffix()) == false);
    assert!(first.dir.is_dir() && second.dir.is_dir());
    assert_ne!(first.dir, second.dir);
}

#[test]
fn save_rejects_duplicate_id_and_empty_id() {
    let root = TempRoot::new("findings-dup-id");
    let store = FindingsStore::new(root.path());
    let meta = finding("same", "x.onion", Level::Normal, 1);
    store.save(&meta, b"one").unwrap();
    let before = fs::read(root.join("findings").join("index.json")).unwrap();

    let err = store.save(&meta, b"two").unwrap_err();
    assert!(matches!(err, VaultError::AlreadyExists(_)), "got {err:?}");
    assert_eq!(fs::read(root.join("findings").join("index.json")).unwrap(), before);
    assert_eq!(store.list().unwrap().len(), 1);
    // The original report was not overwritten.
    let dir = root.join("findings").join("normal").join("Site x.onion Normal");
    assert_eq!(fs::read(dir.join("report.json")).unwrap(), b"one");

    let mut empty = finding("", "x.onion", Level::Normal, 2);
    let err = store.save(&empty, b"x").unwrap_err();
    assert!(matches!(err, VaultError::InvalidInput(_)), "got {err:?}");
    empty.id = "   ".to_string();
    assert!(matches!(store.save(&empty, b"x"), Err(VaultError::InvalidInput(_))));
}

#[test]
fn delete_rules_for_critico_and_normal() {
    let root = TempRoot::new("findings-delete");
    let store = FindingsStore::new(root.path());
    let normal = store.save(&finding("n1", "n.onion", Level::Normal, 1), b"n").unwrap();
    let crit = store.save(&finding("c1", "c.onion", Level::Critico, 2), b"c").unwrap();

    // Critico without manual confirmation is refused; nothing changes.
    let err = store.delete("c1", false).unwrap_err();
    assert!(matches!(err, VaultError::ConfirmationRequired(_)), "got {err:?}");
    assert!(crit.dir.is_dir());
    assert!(store.get("c1").unwrap().is_some());

    // Critico with manual confirmation is removed: folder and index entry.
    store.delete("c1", true).unwrap();
    assert!(!crit.dir.exists());
    assert!(store.get("c1").unwrap().is_none());
    assert_eq!(store.list().unwrap().len(), 1);

    // Normal deletes without manual confirmation.
    store.delete("n1", false).unwrap();
    assert!(!normal.dir.exists());
    assert!(store.get("n1").unwrap().is_none());
    assert!(store.list().unwrap().is_empty());

    // Missing id is NotFound.
    let err = store.delete("missing", true).unwrap_err();
    assert!(matches!(err, VaultError::NotFound(_)), "got {err:?}");
}

#[test]
fn retention_deletes_only_old_normal_findings() {
    let root = TempRoot::new("findings-retention");
    let store = FindingsStore::new(root.path());
    const DAY: u64 = 86_400_000;
    let now = 100 * DAY;

    let old_normal = store
        .save(&finding("old-normal", "a.onion", Level::Normal, now - 6 * DAY), b"a")
        .unwrap();
    let boundary_normal = store
        .save(&finding("boundary-normal", "b.onion", Level::Normal, now - 5 * DAY), b"b")
        .unwrap();
    let recent_normal = store
        .save(&finding("recent-normal", "c.onion", Level::Normal, now - DAY), b"c")
        .unwrap();
    let old_critico = store
        .save(&finding("old-critico", "d.onion", Level::Critico, 0), b"d")
        .unwrap();
    let future_normal = store
        .save(&finding("future-normal", "e.onion", Level::Normal, now + DAY), b"e")
        .unwrap();

    let removed = store.apply_retention(5, now).unwrap();
    let removed_ids: Vec<&str> = removed.iter().map(|m| m.id.as_str()).collect();
    assert_eq!(removed_ids, ["old-normal"]);

    assert!(!old_normal.dir.exists());
    assert!(boundary_normal.dir.is_dir());
    assert!(recent_normal.dir.is_dir());
    // Retention NEVER deletes CRITICO, however old.
    assert!(old_critico.dir.is_dir());
    assert!(future_normal.dir.is_dir());

    let remaining: Vec<String> = store.list().unwrap().into_iter().map(|m| m.id).collect();
    assert_eq!(
        remaining,
        ["old-critico", "future-normal", "recent-normal", "boundary-normal"]
    );

    // Second pass removes nothing.
    assert!(store.apply_retention(5, now).unwrap().is_empty());

    // Very small retention window still spares CRITICO.
    let removed = store.apply_retention(0, now + 10 * DAY).unwrap();
    let removed_ids: Vec<&str> = removed.iter().map(|m| m.id.as_str()).collect();
    assert!(!removed_ids.contains(&"old-critico"));
    assert!(old_critico.dir.is_dir());
    assert!(store.get("old-critico").unwrap().is_some());

    // Saturating max age removes nothing.
    assert!(store.apply_retention(u64::MAX, now).unwrap().is_empty());
}

#[test]
fn reclassify_moves_folder_and_appends_audit() {
    let root = TempRoot::new("findings-reclassify");
    let store = FindingsStore::new(root.path());
    let saved = store
        .save(&finding("r1", "site.onion", Level::Normal, 100), b"report-body")
        .unwrap();
    assert_eq!(saved.meta.label, "Site site.onion Normal");

    // Empty / whitespace reasons are refused and change nothing.
    for bad_reason in ["", "   ", "\t\n"] {
        let err = store.reclassify("r1", Level::Critico, bad_reason, 200).unwrap_err();
        assert!(matches!(err, VaultError::InvalidInput(_)), "got {err:?}");
    }
    assert!(saved.dir.is_dir());
    assert!(store.audit_trail().unwrap().is_empty());

    // Reclassifying to the same level is refused.
    let err = store.reclassify("r1", Level::Normal, "no-op", 200).unwrap_err();
    assert!(matches!(err, VaultError::InvalidInput(_)), "got {err:?}");

    // Normal -> CRITICO.
    let updated = store
        .reclassify("r1", Level::Critico, "  token de sessão confirmado  ", 12_345)
        .unwrap();
    assert_eq!(updated.id, "r1");
    assert_eq!(updated.level, Level::Critico);
    assert_eq!(updated.label, "Site site.onion CRITICO");
    let new_dir = root
        .join("findings")
        .join("critico")
        .join("Site site.onion CRITICO");
    assert_eq!(updated.label, "Site site.onion CRITICO");
    assert!(!saved.dir.exists());
    assert!(new_dir.is_dir());
    assert_eq!(fs::read(new_dir.join("report.json")).unwrap(), b"report-body");
    assert!(new_dir.join("evidence").is_dir());
    assert!(root.join("findings").join("normal").is_dir());

    let listed = store.list().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0], updated);
    assert_eq!(store.get("r1").unwrap(), Some(updated.clone()));

    let audit = store.audit_trail().unwrap();
    assert_eq!(audit.len(), 1);
    let event = &audit[0];
    assert_eq!(event.timestamp_ms, 12_345);
    assert_eq!(event.id, "r1");
    assert_eq!(event.from, Level::Normal);
    assert_eq!(event.to, Level::Critico);
    assert_eq!(event.reason, "token de sessão confirmado");

    // Audit trail file is JSONL under findings/.
    let raw_audit = fs::read_to_string(root.join("findings").join("audit-trail.jsonl")).unwrap();
    assert_eq!(raw_audit.lines().count(), 1);
    let line: Value = serde_json::from_str(raw_audit.lines().next().unwrap()).unwrap();
    assert_eq!(line["from"], json!("NORMAL"));
    assert_eq!(line["to"], json!("CRITICO"));
    assert_eq!(line["id"], json!("r1"));
    assert_eq!(line["timestamp_ms"], json!(12_345));
    assert_eq!(line["reason"], json!("token de sessão confirmado"));

    // CRITICO -> Normal moves back and appends a second event.
    let reverted = store
        .reclassify("r1", Level::Normal, "falso positivo", 23_456)
        .unwrap();
    assert_eq!(reverted.level, Level::Normal);
    assert_eq!(reverted.label, "Site site.onion Normal");
    assert!(!new_dir.exists());
    assert!(saved.dir.is_dir());
    assert_eq!(fs::read(saved.dir.join("report.json")).unwrap(), b"report-body");

    let audit = store.audit_trail().unwrap();
    assert_eq!(audit.len(), 2);
    assert_eq!(audit[1].timestamp_ms, 23_456);
    assert_eq!(audit[1].from, Level::Critico);
    assert_eq!(audit[1].to, Level::Normal);
    assert_eq!(audit[1].reason, "falso positivo");

    // Missing finding.
    let err = store.reclassify("missing", Level::Critico, "x", 1).unwrap_err();
    assert!(matches!(err, VaultError::NotFound(_)), "got {err:?}");
}

#[test]
fn index_survives_reopen_and_recovers_from_bak() {
    let root = TempRoot::new("findings-reopen");
    let index_path = root.join("findings").join("index.json");
    {
        let store = FindingsStore::new(root.path());
        store.save(&finding("a", "a.onion", Level::Normal, 10), b"a").unwrap();
        store.save(&finding("b", "b.onion", Level::Critico, 20), b"b").unwrap();
        store.reclassify("a", Level::Critico, "revisado", 30).unwrap();
        assert!(index_path.is_file());
        assert!(root.join("findings").join("index.json.bak").is_file());
    }

    // Fresh handle sees the same index and audit.
    let reopened = FindingsStore::new(root.path());
    let listed = reopened.list().unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].id, "b");
    assert_eq!(listed[1].id, "a");
    assert_eq!(listed[1].level, Level::Critico);
    assert_eq!(listed[1].label, "Site a.onion CRITICO");
    assert_eq!(reopened.get("a").unwrap().unwrap().label, "Site a.onion CRITICO");
    assert_eq!(reopened.audit_trail().unwrap().len(), 1);

    // Corrupt index.json: the .bak (previous good index) is used instead of
    // silently dropping findings.
    fs::write(&index_path, b"{ definitely not json").unwrap();
    let recovered = reopened.list().unwrap();
    assert_eq!(recovered.len(), 2);
    assert!(recovered.iter().any(|m| m.id == "a"));
    assert!(recovered.iter().any(|m| m.id == "b"));

    // Corrupt index and no usable backup: explicit format error, never empty.
    fs::write(&index_path, b"{ definitely not json").unwrap();
    fs::write(root.join("findings").join("index.json.bak"), b"also bad").unwrap();
    let err = reopened.list().unwrap_err();
    assert!(matches!(err, VaultError::Format(_)), "got {err:?}");
}

#[test]
fn find_meta_json_has_all_fields_and_expected_encoding() {
    let mut meta = finding("f-1", "abc.onion", Level::Critico, 4242);
    meta.label = "Site abc.onion CRITICO".to_string();
    meta.source = FindingSource::ManualClearnet;
    meta.status = "triaged".to_string();

    let json_text = meta.to_json().unwrap();
    let value: Value = serde_json::from_str(&json_text).unwrap();
    assert_eq!(value["id"], json!("f-1"));
    assert_eq!(value["label"], json!("Site abc.onion CRITICO"));
    assert_eq!(value["level"], json!("CRITICO"));
    assert_eq!(value["host"], json!("abc.onion"));
    assert_eq!(value["url"], json!("http://abc.onion/"));
    assert_eq!(value["title"], json!("Finding f-1"));
    assert_eq!(value["source"], json!("manual_clearnet"));
    assert_eq!(value["category"], json!("secret"));
    assert_eq!(value["rule_id"], json!("R-001"));
    assert_eq!(value["captured_at_ms"], json!(4242));
    assert_eq!(value["evidence_hash"], json!("hash-f-1"));
    assert_eq!(value["status"], json!("triaged"));

    // Round-trips through serde; auto_onion encoding.
    let back: FindingMeta = serde_json::from_value(value).unwrap();
    assert_eq!(back, meta);
    let auto = finding("f-2", "x.onion", Level::Normal, 1);
    let auto_value: Value = serde_json::from_str(&auto.to_json().unwrap()).unwrap();
    assert_eq!(auto_value["source"], json!("auto_onion"));
    assert_eq!(auto_value["level"], json!("NORMAL"));
    assert_eq!(auto_value["label"], json!(""));
}

#[test]
fn audit_trail_empty_then_accumulates_and_ignores_blank_lines() {
    let root = TempRoot::new("findings-audit");
    let store = FindingsStore::new(root.path());
    assert!(store.audit_trail().unwrap().is_empty());

    store.save(&finding("a", "a.onion", Level::Normal, 1), b"r").unwrap();
    store.reclassify("a", Level::Critico, "motivo 1", 100).unwrap();
    store.reclassify("a", Level::Normal, "motivo 2", 200).unwrap();

    let audit_path = root.join("findings").join("audit-trail.jsonl");
    let mut text = fs::read_to_string(&audit_path).unwrap();
    text.push('\n');
    text.push_str("   \n");
    fs::write(&audit_path, text).unwrap();

    let events = store.audit_trail().unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].reason, "motivo 1");
    assert_eq!(events[1].reason, "motivo 2");
    assert_eq!(events[0].from, Level::Normal);
    assert_eq!(events[0].to, Level::Critico);
    assert_eq!(events[1].from, Level::Critico);
    assert_eq!(events[1].to, Level::Normal);

    // Malformed audit line is an explicit format error.
    let mut bad = fs::read_to_string(&audit_path).unwrap();
    bad.push_str("not json\n");
    fs::write(&audit_path, bad).unwrap();
    assert!(matches!(store.audit_trail().unwrap_err(), VaultError::Format(_)));
}

#[test]
fn sealed_reports_roundtrip_through_findings_store() {
    let root = TempRoot::new("findings-sealed");
    let vault_path = root.join("vault.json");
    let store_root = root.join("data");
    let store = FindingsStore::new(&store_root);

    let mut vault = Vault::create(&vault_path, PASSWORD, KdfParams::fast_for_tests()).unwrap();
    vault.set_secret("api", "sk-secret");
    vault.put_item("conv", json!({"msg": "hello"}));
    vault.save().unwrap();

    let meta = finding("sealed-1", "secret.onion", Level::Critico, 777);
    let aad = format!("report:{}:{}", meta.id, meta.captured_at_ms);
    let plaintext = b"the evidence report, stored sealed";
    let sealed = vault.seal_blob(aad.as_bytes(), plaintext).unwrap();

    let saved = store.save(&meta, &sealed).unwrap();
    assert_eq!(fs::read(&saved.report_path).unwrap(), sealed);
    // Plaintext never touches the findings tree.
    assert!(!String::from_utf8_lossy(&fs::read(&saved.report_path).unwrap()).contains("evidence report"));

    drop(vault);
    let reopened = Vault::open(&vault_path, PASSWORD).unwrap();
    let on_disk = fs::read(&saved.report_path).unwrap();
    assert_eq!(
        reopened.open_blob(aad.as_bytes(), &on_disk).unwrap(),
        plaintext
    );
    assert!(matches!(
        reopened.open_blob(b"report:other", &on_disk),
        Err(VaultError::Authentication)
    ));
    assert_eq!(store.list().unwrap().len(), 1);
}

#[test]
fn portable_backup_roundtrip_wrong_password_and_tamper() {
    use base64::Engine as _;
    let payload = br#"{"kind":"oni-backup","secret":"sk-test-value"}"#;
    let bytes = create_backup(PASSWORD, KdfParams::fast_for_tests(), payload).unwrap();

    // Whitespace-free JSON with the documented format/version and no plaintext.
    let raw: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(raw["format"], json!(BACKUP_FORMAT));
    assert_eq!(raw["version"], json!(BACKUP_VERSION));
    assert_eq!(raw["kdf"]["alg"], json!("argon2id"));
    assert!(raw.get("wrapped_key").is_none());
    assert!(!String::from_utf8_lossy(&bytes).contains("sk-test-value"));
    assert!(!String::from_utf8_lossy(&bytes).contains("oni-backup"));

    assert_eq!(
        open_backup(PASSWORD, &bytes).unwrap(),
        payload.to_vec()
    );
    // Fresh salt/nonce on every call.
    let second = create_backup(PASSWORD, KdfParams::fast_for_tests(), payload).unwrap();
    assert_ne!(bytes, second);
    assert_eq!(open_backup(PASSWORD, &second).unwrap(), payload.to_vec());

    // Wrong password and wrong key are indistinguishable rejection errors.
    assert!(matches!(
        open_backup(NEW_PASSWORD, &bytes),
        Err(VaultError::WrongPassword)
    ));

    // Tampering with the ciphertext fails authentication.
    let mut tampered: Value = serde_json::from_slice(&bytes).unwrap();
    let mut ct = base64::engine::general_purpose::STANDARD
        .decode(tampered["ciphertext"].as_str().unwrap())
        .unwrap();
    ct[0] ^= 0x01;
    tampered["ciphertext"] = json!(base64::engine::general_purpose::STANDARD.encode(ct));
    let tampered_bytes = serde_json::to_vec(&tampered).unwrap();
    assert!(matches!(
        open_backup(PASSWORD, &tampered_bytes),
        Err(VaultError::WrongPassword)
    ));

    // Tampering with the KDF header fails authentication (AAD binds it).
    let mut header: Value = serde_json::from_slice(&bytes).unwrap();
    header["kdf"]["t_cost"] = json!(header["kdf"]["t_cost"].as_u64().unwrap() + 1);
    let header_bytes = serde_json::to_vec(&header).unwrap();
    assert!(matches!(
        open_backup(PASSWORD, &header_bytes),
        Err(VaultError::WrongPassword)
    ));

    // Format, version and KDF validation errors are explicit.
    let mut bad_format: Value = serde_json::from_slice(&bytes).unwrap();
    bad_format["format"] = json!("something-else");
    assert!(matches!(
        open_backup(
            PASSWORD,
            &serde_json::to_vec(&bad_format).unwrap()
        ),
        Err(VaultError::Format(_))
    ));
    let mut bad_version: Value = serde_json::from_slice(&bytes).unwrap();
    bad_version["version"] = json!(99);
    assert!(matches!(
        open_backup(
            PASSWORD,
            &serde_json::to_vec(&bad_version).unwrap()
        ),
        Err(VaultError::UnsupportedVersion(99))
    ));
    let mut bad_kdf: Value = serde_json::from_slice(&bytes).unwrap();
    bad_kdf["kdf"]["alg"] = json!("scrypt");
    assert!(matches!(
        open_backup(PASSWORD, &serde_json::to_vec(&bad_kdf).unwrap()),
        Err(VaultError::UnsupportedKdf(_))
    ));
    assert!(matches!(
        open_backup(PASSWORD, b"not json"),
        Err(VaultError::Format(_))
    ));

    // Invalid cost parameters are rejected on create.
    let invalid = KdfParams {
        m_cost_kib: 1,
        t_cost: 1,
        p_cost: 1,
    };
    assert!(matches!(
        create_backup(PASSWORD, invalid, payload),
        Err(VaultError::InvalidKdf(_))
    ));
}
