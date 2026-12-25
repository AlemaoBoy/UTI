use super::*;
use std::fs;
use std::path::{Path, PathBuf};

/// Diretório temporário exclusivo deste teste; removido no `Drop`.
struct TempRoot {
    path: PathBuf,
}

impl TempRoot {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "oni-config-test-{}-{}",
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
        self.path.join("settings.json")
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

fn bak_path(path: &Path) -> PathBuf {
    sibling(path, ".bak")
}

fn tmp_path(path: &Path) -> PathBuf {
    sibling(path, ".tmp")
}

fn read_settings(path: &Path) -> Settings {
    let bytes = fs::read(path).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn read_json(path: &Path) -> serde_json::Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

#[test]
fn defaults_are_the_documented_values() {
    let settings = Settings::default();
    assert_eq!(SCHEMA_VERSION, 1);
    assert_eq!(settings.schema_version, SCHEMA_VERSION);
    assert!(!settings.tor.route_clearnet_via_tor);
    assert!(settings.privacy.disable_quic);
    assert!(settings.privacy.disable_webrtc);
    assert!(settings.privacy.deny_device_permissions);
    assert!(settings.privacy.https_only);
    assert!(settings.privacy.block_third_party_cookies);
    assert!(settings.privacy.trim_referrer);
    assert!(settings.adblock.enabled);
    assert!(settings.adblock.allowlist.is_empty());
    assert_eq!(settings.ai.provider, "deepseek");
    assert_eq!(settings.ai.model, "deepseek-chat");
    assert!(settings.ai.base_urls.is_empty());
    assert_eq!(settings.data.history_days, 90);
    assert_eq!(settings.data.captures_days, 30);
    assert_eq!(settings.data.reports_days, 180);
    settings.validate().unwrap();
}

#[test]
fn data_settings_roundtrip_legacy_and_validation() {
    let root = TempRoot::new("data-roundtrip");
    let path = root.file();
    let mut store = ConfigStore::open(path.clone()).unwrap();

    store
        .update(|s| {
            s.data.history_days = 7;
            s.data.captures_days = 0;
            s.data.reports_days = MAX_RETENTION_DAYS;
        })
        .unwrap();
    let raw = read_json(&path);
    assert_eq!(raw["data"]["history_days"], serde_json::json!(7));
    assert_eq!(raw["data"]["captures_days"], serde_json::json!(0));
    assert_eq!(
        raw["data"]["reports_days"],
        serde_json::json!(MAX_RETENTION_DAYS)
    );
    let reopened = ConfigStore::open(path.clone()).unwrap();
    assert_eq!(reopened.settings().data.history_days, 7);
    assert_eq!(reopened.settings().data.captures_days, 0);
    assert_eq!(reopened.settings().data.reports_days, MAX_RETENTION_DAYS);

    // Arquivo anterior à seção `data`: defaults preenchem sem virar backup.
    let legacy_path = root.path().join("legacy.json");
    fs::write(
        &legacy_path,
        br#"{"schema_version": 1, "tor": {}, "privacy": {}, "adblock": {}, "ai": {}}"#,
    )
    .unwrap();
    let legacy = ConfigStore::open(legacy_path.clone()).unwrap();
    assert_eq!(legacy.settings().data, DataSettings::default());
    assert!(!sibling(&legacy_path, ".bak").exists());

    // Valores acima do teto são rejeitados sem tocar disco nem memória.
    let before = store.settings().clone();
    let disk_before = fs::read(&path).unwrap();
    for mutate in [
        Box::new(|s: &mut Settings| s.data.history_days = MAX_RETENTION_DAYS + 1) as Box<dyn Fn(&mut Settings)>,
        Box::new(|s: &mut Settings| s.data.captures_days = u32::MAX),
        Box::new(|s: &mut Settings| s.data.reports_days = MAX_RETENTION_DAYS + 1),
    ] {
        let err = store.update(mutate).unwrap_err();
        assert!(matches!(err, ConfigError::Invalid(_)), "got {err:?}");
        assert_eq!(store.settings(), &before);
        assert_eq!(fs::read(&path).unwrap(), disk_before);
    }
}

#[test]
fn ai_settings_roundtrip_and_legacy_defaults() {
    let root = TempRoot::new("ai-roundtrip");
    let path = root.file();
    let mut store = ConfigStore::open(path.clone()).unwrap();

    store
        .update(|s| {
            s.ai.provider = "openai".to_string();
            s.ai.model = "gpt-4.1".to_string();
            s.ai
                .base_urls
                .insert("deepseek".to_string(), "http://127.0.0.1:11434/v1".to_string());
        })
        .unwrap();
    let raw = read_json(&path);
    assert_eq!(raw["ai"]["provider"], serde_json::json!("openai"));
    assert_eq!(raw["ai"]["model"], serde_json::json!("gpt-4.1"));
    assert_eq!(
        raw["ai"]["base_urls"]["deepseek"],
        serde_json::json!("http://127.0.0.1:11434/v1")
    );
    // Nenhuma chave de API entra no config.
    assert!(raw["ai"].get("api_key").is_none());
    assert!(raw["ai"].get("keys").is_none());

    let reopened = ConfigStore::open(path.clone()).unwrap();
    assert_eq!(reopened.settings().ai.provider, "openai");
    assert_eq!(reopened.settings().ai.model, "gpt-4.1");
    assert_eq!(
        reopened.settings().ai.base_urls.get("deepseek").map(String::as_str),
        Some("http://127.0.0.1:11434/v1")
    );

    // Arquivo anterior à seção `ai`: defaults preenchem sem virar backup.
    let legacy_path = root.path().join("legacy.json");
    fs::write(
        &legacy_path,
        br#"{"schema_version": 1, "tor": {}, "privacy": {}, "adblock": {}}"#,
    )
    .unwrap();
    let legacy = ConfigStore::open(legacy_path.clone()).unwrap();
    assert_eq!(legacy.settings().ai, AiSettings::default());
    assert!(!sibling(&legacy_path, ".bak").exists());
}

#[test]
fn ai_settings_validation_rejects_bad_values_and_keeps_disk_intact() {
    let valid_urls = [
        "",
        "https://api.example.com/v1",
        "http://127.0.0.1:11434/v1",
        "http://localhost:8080",
        "HTTPS://Example.COM/base/",
        "https://[::1]:8443/v1",
    ];
    for url in valid_urls {
        let mut settings = Settings::default();
        settings
            .ai
            .base_urls
            .insert("deepseek".to_string(), url.to_string());
        assert!(settings.validate().is_ok(), "url válida rejeitada: {url:?}");
    }

    let bad_urls = [
        "http://",
        "https://",
        "ftp://example.com/v1",
        "http://user:pass@example.com/v1",
        "http://user@example.com/v1",
        "https://example.com/v1?x=1",
        "https://example.com/v1#frag",
        " https://example.com/v1",
        "https://example.com/v 1",
        "https://example.com/v1\n",
        "not a url",
        "https://.example.com",
        "https:///v1",
    ];
    for url in bad_urls {
        let mut settings = Settings::default();
        settings
            .ai
            .base_urls
            .insert("deepseek".to_string(), url.to_string());
        assert!(settings.validate().is_err(), "url inválida aceita: {url:?}");
    }

    let root = TempRoot::new("ai-invalid");
    let path = root.file();
    let mut store = ConfigStore::open(path.clone()).unwrap();
    let disk_before = fs::read(&path).unwrap();

    let bad_cases: [(&str, Box<dyn Fn(&mut Settings)>); 7] = [
        ("provider", Box::new(|s| s.ai.provider = "mistral".to_string())),
        ("empty-model", Box::new(|s| s.ai.model.clear())),
        (
            "long-model",
            Box::new(|s| s.ai.model = "m".repeat(MAX_AI_MODEL_CHARS + 1)),
        ),
        (
            "control-model",
            Box::new(|s| s.ai.model = "gpt\n4".to_string()),
        ),
        (
            "unknown-provider-url",
            Box::new(|s| {
                s.ai
                    .base_urls
                    .insert("mistral".to_string(), "https://example.com".to_string());
            }),
        ),
        (
            "bad-url",
            Box::new(|s| {
                s.ai
                    .base_urls
                    .insert("openai".to_string(), "ftp://example.com".to_string());
            }),
        ),
        (
            "userinfo-url",
            Box::new(|s| {
                s.ai
                    .base_urls
                    .insert("anthropic".to_string(), "https://a:b@example.com".to_string());
            }),
        ),
    ];
    for (name, mutate) in bad_cases {
        let err = store.update(mutate).unwrap_err();
        assert!(matches!(err, ConfigError::Invalid(_)), "{name}: got {err:?}");
        assert_eq!(store.settings(), &Settings::default(), "{name}");
        assert_eq!(fs::read(&path).unwrap(), disk_before, "{name}");
    }
}

#[test]
fn adblock_settings_roundtrip_and_legacy_defaults() {
    let root = TempRoot::new("adblock-roundtrip");
    let path = root.file();
    let mut store = ConfigStore::open(path.clone()).unwrap();

    store
        .update(|s| {
            s.adblock.enabled = false;
            s.adblock.allowlist = vec!["example.com".to_string(), "ads.test".to_string()];
        })
        .unwrap();
    let raw = read_json(&path);
    assert_eq!(raw["adblock"]["enabled"], serde_json::json!(false));
    assert_eq!(
        raw["adblock"]["allowlist"],
        serde_json::json!(["example.com", "ads.test"])
    );
    let reopened = ConfigStore::open(path.clone()).unwrap();
    assert!(!reopened.settings().adblock.enabled);
    assert_eq!(
        reopened.settings().adblock.allowlist,
        vec!["example.com".to_string(), "ads.test".to_string()]
    );

    // Arquivo anterior à seção `adblock`: defaults preenchem sem virar backup.
    let legacy_path = root.path().join("legacy.json");
    fs::write(
        &legacy_path,
        br#"{"schema_version": 1, "tor": {}, "privacy": {}}"#,
    )
    .unwrap();
    let legacy = ConfigStore::open(legacy_path.clone()).unwrap();
    assert!(legacy.settings().adblock.enabled);
    assert!(legacy.settings().adblock.allowlist.is_empty());
    assert!(!sibling(&legacy_path, ".bak").exists());
}

#[test]
fn privacy_settings_roundtrip_and_legacy_defaults() {
    let root = TempRoot::new("privacy-roundtrip");
    let path = root.file();
    let mut store = ConfigStore::open(path.clone()).unwrap();

    store
        .update(|s| {
            s.privacy.https_only = false;
            s.privacy.block_third_party_cookies = false;
            s.privacy.trim_referrer = false;
            s.privacy.disable_quic = false;
        })
        .unwrap();
    let raw = read_json(&path);
    assert_eq!(raw["schema_version"], serde_json::json!(SCHEMA_VERSION));
    assert_eq!(raw["privacy"]["https_only"], serde_json::json!(false));
    assert_eq!(
        raw["privacy"]["block_third_party_cookies"],
        serde_json::json!(false)
    );
    assert_eq!(raw["privacy"]["trim_referrer"], serde_json::json!(false));
    assert_eq!(raw["privacy"]["disable_quic"], serde_json::json!(false));
    let reopened = ConfigStore::open(path.clone()).unwrap();
    assert!(!reopened.settings().privacy.https_only);
    assert!(!reopened.settings().privacy.block_third_party_cookies);
    assert!(!reopened.settings().privacy.trim_referrer);
    assert!(!reopened.settings().privacy.disable_quic);

    // Arquivo anterior aos campos novos: defaults preenchem sem virar backup.
    let legacy_path = root.path().join("legacy.json");
    fs::write(
        &legacy_path,
        br#"{"schema_version": 1, "privacy": {"disable_quic": false}}"#,
    )
    .unwrap();
    let legacy = ConfigStore::open(legacy_path.clone()).unwrap();
    assert!(!legacy.settings().privacy.disable_quic);
    assert!(legacy.settings().privacy.https_only);
    assert!(legacy.settings().privacy.block_third_party_cookies);
    assert!(legacy.settings().privacy.trim_referrer);
    assert!(!sibling(&legacy_path, ".bak").exists());
}

#[test]
fn open_missing_writes_defaults_and_reopen_preserves() {
    let root = TempRoot::new("open-missing");
    let path = root.file();

    let store = ConfigStore::open(path.clone()).unwrap();
    assert_eq!(store.path(), path.as_path());
    assert_eq!(store.settings(), &Settings::default());
    assert!(path.is_file());

    let raw = read_json(&path);
    assert_eq!(raw["schema_version"], serde_json::json!(SCHEMA_VERSION));
    assert_eq!(raw["tor"]["route_clearnet_via_tor"], serde_json::json!(false));
    assert_eq!(raw["privacy"]["disable_quic"], serde_json::json!(true));
    assert_eq!(raw["privacy"]["disable_webrtc"], serde_json::json!(true));
    assert_eq!(
        raw["privacy"]["deny_device_permissions"],
        serde_json::json!(true)
    );
    assert!(!bak_path(&path).exists());
    assert!(!tmp_path(&path).exists());

    let reopened = ConfigStore::open(path.clone()).unwrap();
    assert_eq!(reopened.settings(), &Settings::default());
    assert_eq!(read_settings(&path), Settings::default());
    assert!(!bak_path(&path).exists());
}

#[test]
fn set_persists_and_reopens() {
    let root = TempRoot::new("set-roundtrip");
    let path = root.file();
    let mut store = ConfigStore::open(path.clone()).unwrap();

    let mut next = store.settings().clone();
    next.tor.route_clearnet_via_tor = true;
    next.privacy.disable_quic = false;
    store.set(next.clone()).unwrap();

    assert_eq!(store.settings(), &next);
    assert!(store.settings().tor.route_clearnet_via_tor);
    assert!(!store.settings().privacy.disable_quic);
    assert!(store.settings().privacy.disable_webrtc);
    assert!(store.settings().privacy.deny_device_permissions);
    assert!(!tmp_path(&path).exists());

    let reopened = ConfigStore::open(path.clone()).unwrap();
    assert_eq!(reopened.settings(), &next);
    assert_eq!(read_settings(&path), next);
    assert!(!bak_path(&path).exists());
}

#[test]
fn update_persists_and_failed_update_leaves_memory_and_disk_unchanged() {
    let root = TempRoot::new("update");
    let path = root.file();
    let mut store = ConfigStore::open(path.clone()).unwrap();

    store
        .update(|s| {
            s.tor.route_clearnet_via_tor = true;
            s.privacy.deny_device_permissions = false;
        })
        .unwrap();
    assert!(store.settings().tor.route_clearnet_via_tor);
    assert!(!store.settings().privacy.deny_device_permissions);

    let persisted = store.settings().clone();
    assert_eq!(read_settings(&path), persisted);
    assert_eq!(
        ConfigStore::open(path.clone()).unwrap().settings(),
        &persisted
    );

    let memory_before = store.settings().clone();
    let disk_before = fs::read(&path).unwrap();

    let err = store
        .update(|s| {
            s.tor.route_clearnet_via_tor = false;
            s.schema_version = 99;
        })
        .unwrap_err();
    assert!(matches!(err, ConfigError::Invalid(_)), "got {err:?}");
    assert_eq!(store.settings(), &memory_before);
    assert_eq!(fs::read(&path).unwrap(), disk_before);

    let err = store
        .update(|s| {
            s.privacy.disable_quic = true;
            s.schema_version = 0;
        })
        .unwrap_err();
    assert!(matches!(err, ConfigError::Invalid(_)), "got {err:?}");
    assert_eq!(store.settings(), &memory_before);
    assert_eq!(fs::read(&path).unwrap(), disk_before);
    assert!(!tmp_path(&path).exists());
    assert!(!bak_path(&path).exists());
    assert_eq!(
        ConfigStore::open(path.clone()).unwrap().settings(),
        &memory_before
    );
}

#[test]
fn open_corrupt_json_moves_original_to_bak_and_writes_defaults() {
    let root = TempRoot::new("corrupt");
    let path = root.file();
    fs::create_dir_all(root.path()).unwrap();
    let original = b"{\"schema_version\": 1, \"tor\": { this is not json";
    fs::write(&path, original).unwrap();
    // Um backup anterior é sobrescrito, não preservado.
    fs::write(bak_path(&path), b"stale backup").unwrap();

    let store = ConfigStore::open(path.clone()).unwrap();
    assert_eq!(store.settings(), &Settings::default());
    assert_eq!(fs::read(bak_path(&path)).unwrap(), original);
    assert_eq!(read_settings(&path), Settings::default());
    assert_eq!(read_json(&path)["schema_version"], serde_json::json!(1));
    assert!(!tmp_path(&path).exists());
}

#[test]
fn open_future_schema_version_moves_original_to_bak_and_writes_defaults() {
    let root = TempRoot::new("future-version");
    let path = root.file();
    fs::create_dir_all(root.path()).unwrap();
    let original = br#"{
        "schema_version": 999,
        "tor": { "route_clearnet_via_tor": true },
        "privacy": { "disable_quic": false, "disable_webrtc": false, "deny_device_permissions": false }
    }"#;
    fs::write(&path, original).unwrap();

    let store = ConfigStore::open(path.clone()).unwrap();
    assert_eq!(store.settings(), &Settings::default());
    assert_eq!(fs::read(bak_path(&path)).unwrap(), original);
    assert_eq!(read_settings(&path), Settings::default());
    assert_eq!(read_settings(&path).schema_version, SCHEMA_VERSION);
    assert!(!tmp_path(&path).exists());
}

#[test]
fn open_legacy_schema_version_zero_migrates_and_rewrites() {
    let root = TempRoot::new("legacy-zero");
    let path = root.file();
    fs::create_dir_all(root.path()).unwrap();
    let original = br#"{
        "schema_version": 0,
        "tor": { "route_clearnet_via_tor": true },
        "privacy": { "disable_quic": false }
    }"#;
    fs::write(&path, original).unwrap();

    let store = ConfigStore::open(path.clone()).unwrap();
    assert_eq!(store.settings().schema_version, SCHEMA_VERSION);
    assert!(store.settings().tor.route_clearnet_via_tor);
    assert!(!store.settings().privacy.disable_quic);
    assert!(store.settings().privacy.disable_webrtc);
    assert!(store.settings().privacy.deny_device_permissions);

    let on_disk = read_settings(&path);
    assert_eq!(on_disk, *store.settings());
    assert_eq!(on_disk.schema_version, SCHEMA_VERSION);
    assert_eq!(read_json(&path)["schema_version"], serde_json::json!(1));
    assert!(!bak_path(&path).exists());
    assert!(!tmp_path(&path).exists());

    let reopened = ConfigStore::open(path.clone()).unwrap();
    assert_eq!(reopened.settings(), store.settings());
}

#[test]
fn set_with_wrong_schema_version_is_invalid_and_leaves_memory_intact() {
    let root = TempRoot::new("set-bad-schema");
    let path = root.file();
    let mut store = ConfigStore::open(path.clone()).unwrap();
    store
        .update(|s| {
            s.tor.route_clearnet_via_tor = true;
        })
        .unwrap();

    let before = store.settings().clone();
    let disk_before = fs::read(&path).unwrap();

    for version in [0, 2, 99] {
        let mut bad = before.clone();
        bad.schema_version = version;
        let err = store.set(bad).unwrap_err();
        assert!(
            matches!(err, ConfigError::Invalid(_)),
            "version {version}: got {err:?}"
        );
        assert_eq!(store.settings(), &before);
        assert_eq!(fs::read(&path).unwrap(), disk_before);
    }
    assert!(!tmp_path(&path).exists());
    assert!(!bak_path(&path).exists());
}

#[test]
fn open_creates_parent_directories() {
    let root = TempRoot::new("parent-dirs");
    let path = root
        .path()
        .join("a")
        .join("b")
        .join("c")
        .join("settings.json");
    assert!(!root.path().exists());

    let store = ConfigStore::open(path.clone()).unwrap();
    assert!(path.is_file());
    assert_eq!(store.path(), path.as_path());
    assert_eq!(store.settings(), &Settings::default());
    assert_eq!(read_settings(&path), Settings::default());
}

#[test]
fn open_absent_schema_version_is_legacy_and_is_rewritten() {
    let root = TempRoot::new("legacy-absent");
    let path = root.file();
    fs::create_dir_all(root.path()).unwrap();
    fs::write(&path, br#"{"tor": {"route_clearnet_via_tor": true}}"#).unwrap();

    let store = ConfigStore::open(path.clone()).unwrap();
    assert_eq!(store.settings().schema_version, SCHEMA_VERSION);
    assert!(store.settings().tor.route_clearnet_via_tor);
    assert!(store.settings().privacy.disable_quic);
    assert!(store.settings().privacy.disable_webrtc);
    assert!(store.settings().privacy.deny_device_permissions);
    assert!(!bak_path(&path).exists());

    let raw = read_json(&path);
    assert_eq!(raw["schema_version"], serde_json::json!(SCHEMA_VERSION));
    assert_eq!(raw["tor"]["route_clearnet_via_tor"], serde_json::json!(true));
    assert_eq!(read_settings(&path), *store.settings());
}

#[test]
fn open_invalid_schema_version_or_shape_is_treated_as_corrupt() {
    let cases: [(&str, &[u8]); 4] = [
        ("string-version", br#"{"schema_version": "1"}"#),
        ("negative-version", br#"{"schema_version": -1}"#),
        ("float-version", br#"{"schema_version": 1.5}"#),
        ("wrong-field-type", br#"{"schema_version": 1, "privacy": "nope"}"#),
    ];
    for (name, original) in cases {
        let root = TempRoot::new(name);
        let path = root.file();
        fs::create_dir_all(root.path()).unwrap();
        fs::write(&path, original).unwrap();

        let store = ConfigStore::open(path.clone()).unwrap();
        assert_eq!(store.settings(), &Settings::default(), "{name}");
        assert_eq!(fs::read(bak_path(&path)).unwrap(), original, "{name}");
        assert_eq!(read_settings(&path), Settings::default(), "{name}");
        assert!(!tmp_path(&path).exists(), "{name}");
    }
}

#[test]
fn save_rewrites_current_state() {
    let root = TempRoot::new("save");
    let path = root.file();
    let mut store = ConfigStore::open(path.clone()).unwrap();
    store
        .update(|s| s.privacy.disable_webrtc = false)
        .unwrap();

    fs::remove_file(&path).unwrap();
    assert!(!path.exists());
    store.save().unwrap();

    assert_eq!(read_settings(&path), *store.settings());
    assert!(!store.settings().privacy.disable_webrtc);
    assert!(!tmp_path(&path).exists());
    assert!(!bak_path(&path).exists());
}

#[test]
fn failed_atomic_write_removes_tmp_and_keeps_memory() {
    let root = TempRoot::new("failed-write");
    let path = root.file();
    let mut store = ConfigStore::open(path.clone()).unwrap();
    let before = store.settings().clone();

    // Substitui o arquivo por um diretório para forçar a falha do rename final.
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();

    let mut next = before.clone();
    next.privacy.disable_quic = false;
    let err = store.set(next).unwrap_err();
    assert!(matches!(err, ConfigError::Io(_)), "got {err:?}");
    assert_eq!(store.settings(), &before);
    assert!(!tmp_path(&path).exists());
    assert!(path.is_dir());
    assert!(!bak_path(&path).exists());
}
