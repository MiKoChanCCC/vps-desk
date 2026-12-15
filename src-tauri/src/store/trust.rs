use crate::store::atomic_write_json;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustOutcome {
    Trusted,
    FirstSeen,
    Changed { previous: String, current: String },
}

#[derive(Debug, Clone)]
pub struct HostTrustStore {
    dir: PathBuf,
}

impl HostTrustStore {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    fn path(&self) -> PathBuf {
        self.dir.join("known_hosts.json")
    }

    fn key(host: &str, port: u16) -> String {
        format!("{}:{}", host.trim().to_ascii_lowercase(), port)
    }

    fn load_map(&self) -> Result<BTreeMap<String, String>, String> {
        let path = self.path();
        if !path.exists() {
            return Ok(BTreeMap::new());
        }
        let raw = fs::read_to_string(&path).map_err(|e| format!("读取主机指纹记录失败：{e}"))?;
        serde_json::from_str(&raw).map_err(|e| format!("解析主机指纹记录失败：{e}"))
    }

    pub fn check(&self, host: &str, port: u16, fingerprint: &str) -> Result<TrustOutcome, String> {
        let map = self.load_map()?;
        match map.get(&Self::key(host, port)) {
            None => Ok(TrustOutcome::FirstSeen),
            Some(existing) if existing == fingerprint => Ok(TrustOutcome::Trusted),
            Some(existing) => Ok(TrustOutcome::Changed {
                previous: existing.clone(),
                current: fingerprint.to_string(),
            }),
        }
    }

    pub fn record(&self, host: &str, port: u16, fingerprint: &str) -> Result<(), String> {
        let mut map = self.load_map()?;
        map.insert(Self::key(host, port), fingerprint.to_string());
        let bytes = serde_json::to_vec_pretty(&map).map_err(|e| format!("序列化主机指纹失败：{e}"))?;
        atomic_write_json(&self.path(), &bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trust_store_distinguishes_first_seen_trusted_and_changed() {
        let dir = tempfile::tempdir().unwrap();
        let store = HostTrustStore::new(dir.path().to_path_buf());
        assert_eq!(
            store.check("203.0.113.10", 22, "SHA256:aaa").unwrap(),
            TrustOutcome::FirstSeen
        );
        store.record("203.0.113.10", 22, "SHA256:aaa").unwrap();
        assert_eq!(
            store.check("203.0.113.10", 22, "SHA256:aaa").unwrap(),
            TrustOutcome::Trusted
        );
        assert_eq!(
            store.check("203.0.113.10", 22, "SHA256:bbb").unwrap(),
            TrustOutcome::Changed {
                previous: "SHA256:aaa".into(),
                current: "SHA256:bbb".into(),
            }
        );
    }
}
