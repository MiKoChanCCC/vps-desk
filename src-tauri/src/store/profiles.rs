use crate::models::{RdpPreferences, ServerProfile, WireGuardConfig};
use crate::store::atomic_write_json;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredWireGuardPrefs {
    listen_port: u16,
    ssid: String,
}

#[derive(Debug, Clone)]
pub struct ProfileStore {
    dir: PathBuf,
}

impl ProfileStore {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    fn profiles_path(&self) -> PathBuf {
        self.dir.join("profiles.json")
    }

    fn rdp_prefs_path(&self) -> PathBuf {
        self.dir.join("rdp_prefs.json")
    }

    fn wireguard_prefs_path(&self) -> PathBuf {
        self.dir.join("wireguard_prefs.json")
    }

    pub fn list(&self) -> Result<Vec<ServerProfile>, String> {
        let path = self.profiles_path();
        if !path.exists() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(&path).map_err(|e| format!("读取服务器列表失败：{e}"))?;
        serde_json::from_str(&raw).map_err(|e| format!("解析服务器列表失败：{e}"))
    }

    pub fn upsert(&self, profile: ServerProfile) -> Result<(), String> {
        let mut items = self.list()?;
        if let Some(existing) = items.iter_mut().find(|p| p.id == profile.id) {
            *existing = profile;
        } else {
            items.insert(0, profile);
        }
        let bytes = serde_json::to_vec_pretty(&items).map_err(|e| format!("序列化服务器列表失败：{e}"))?;
        atomic_write_json(&self.profiles_path(), &bytes)
    }

    pub fn delete(&self, id: &str) -> Result<(), String> {
        let mut items = self.list()?;
        items.retain(|p| p.id != id);
        let bytes = serde_json::to_vec_pretty(&items).map_err(|e| format!("序列化服务器列表失败：{e}"))?;
        atomic_write_json(&self.profiles_path(), &bytes)
    }

    pub fn read_rdp_preferences(&self) -> RdpPreferences {
        let path = self.rdp_prefs_path();
        let Ok(raw) = fs::read_to_string(&path) else {
            return RdpPreferences::default();
        };
        match serde_json::from_str::<RdpPreferences>(&raw) {
            Ok(prefs) if prefs.validate().is_ok() => prefs,
            _ => RdpPreferences::default(),
        }
    }

    pub fn save_rdp_preferences(&self, prefs: &RdpPreferences) -> Result<(), String> {
        prefs.validate()?;
        let bytes = serde_json::to_vec_pretty(prefs).map_err(|e| format!("序列化远程桌面设置失败：{e}"))?;
        atomic_write_json(&self.rdp_prefs_path(), &bytes)
    }

    pub fn read_wireguard_prefs(&self) -> WireGuardConfig {
        let path = self.wireguard_prefs_path();
        let Ok(raw) = fs::read_to_string(&path) else {
            return WireGuardConfig::default();
        };
        match serde_json::from_str::<StoredWireGuardPrefs>(&raw) {
            Ok(p) if p.listen_port > 0 && !p.ssid.trim().is_empty() => WireGuardConfig {
                listen_port: p.listen_port,
                ssid: p.ssid,
                passphrase: String::new(),
            },
            _ => WireGuardConfig::default(),
        }
    }

    pub fn save_wireguard_prefs(&self, cfg: &WireGuardConfig) -> Result<(), String> {
        cfg.validate_server()?;
        let ssid = cfg.ssid.trim();
        if ssid.is_empty() || ssid.len() > 32 || ssid.chars().any(|c| c.is_control()) {
            return Err("热点 Wi-Fi 名称（SSID）须为 1–32 个有效字符。".into());
        }
        let stored = StoredWireGuardPrefs {
            listen_port: cfg.listen_port,
            ssid: ssid.to_string(),
        };
        let bytes = serde_json::to_vec_pretty(&stored)
            .map_err(|e| format!("序列化 WireGuard 热点设置失败：{e}"))?;
        atomic_write_json(&self.wireguard_prefs_path(), &bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{RdpPreferences, RdpResizeMode, ServerProfile};

    #[test]
    fn profile_store_upserts_lists_and_deletes_without_passwords() {
        let dir = tempfile::tempdir().unwrap();
        let store = ProfileStore::new(dir.path().to_path_buf());
        assert!(store.list().unwrap().is_empty());

        let p = ServerProfile {
            id: "srv-1".into(),
            host: "203.0.113.10".into(),
            port: 22,
            username: "root".into(),
            note: "US VPS".into(),
        };
        store.upsert(p.clone()).unwrap();
        assert_eq!(store.list().unwrap(), vec![p]);

        let raw = std::fs::read_to_string(dir.path().join("profiles.json")).unwrap();
        assert!(!raw.contains("password"));

        store.delete("srv-1").unwrap();
        assert!(store.list().unwrap().is_empty());
    }

    #[test]
    fn rdp_preferences_roundtrip_and_reject_invalid() {
        let dir = tempfile::tempdir().unwrap();
        let store = ProfileStore::new(dir.path().to_path_buf());
        assert_eq!(store.read_rdp_preferences(), RdpPreferences::default());

        let custom = RdpPreferences {
            width: 1920,
            height: 1080,
            resize_mode: RdpResizeMode::Dynamic,
            fullscreen: true,
        };
        store.save_rdp_preferences(&custom).unwrap();
        assert_eq!(store.read_rdp_preferences(), custom);

        let bad = RdpPreferences {
            width: 100,
            height: 100,
            resize_mode: RdpResizeMode::Original,
            fullscreen: false,
        };
        assert!(store.save_rdp_preferences(&bad).is_err());
    }
}
