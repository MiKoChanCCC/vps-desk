use std::collections::HashMap;
use std::sync::Mutex;

const SERVICE_NAME: &str = "com.vpsdesk.client";

pub trait SecretStore: Send + Sync {
    fn set_ssh_password(&self, profile_id: &str, password: &str) -> Result<(), String>;
    fn get_ssh_password(&self, profile_id: &str) -> Result<Option<String>, String>;
    fn delete_ssh_password(&self, profile_id: &str) -> Result<(), String>;
}

#[derive(Debug, Default, Clone)]
pub struct KeyringSecretStore;

impl KeyringSecretStore {
    fn entry(profile_id: &str) -> Result<keyring::Entry, String> {
        keyring::Entry::new(SERVICE_NAME, &format!("ssh-pass:{profile_id}"))
            .map_err(|e| format!("无法访问系统钥匙串：{e}"))
    }

    fn hotspot_entry() -> Result<keyring::Entry, String> {
        keyring::Entry::new(SERVICE_NAME, "wg-hotspot-passphrase")
            .map_err(|e| format!("无法访问系统钥匙串：{e}"))
    }

    pub fn set_hotspot_passphrase(&self, passphrase: &str) -> Result<(), String> {
        Self::hotspot_entry()?
            .set_password(passphrase)
            .map_err(|e| format!("保存热点密码到系统钥匙串失败：{e}"))
    }

    pub fn get_hotspot_passphrase(&self) -> Result<Option<String>, String> {
        match Self::hotspot_entry()?.get_password() {
            Ok(secret) => Ok(Some(secret)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(format!("从系统钥匙串读取热点密码失败：{e}")),
        }
    }
}

impl SecretStore for KeyringSecretStore {
    fn set_ssh_password(&self, profile_id: &str, password: &str) -> Result<(), String> {
        Self::entry(profile_id)?
            .set_password(password)
            .map_err(|e| format!("保存密码到系统钥匙串失败：{e}"))
    }

    fn get_ssh_password(&self, profile_id: &str) -> Result<Option<String>, String> {
        match Self::entry(profile_id)?.get_password() {
            Ok(secret) => Ok(Some(secret)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(format!("从系统钥匙串读取密码失败：{e}")),
        }
    }

    fn delete_ssh_password(&self, profile_id: &str) -> Result<(), String> {
        match Self::entry(profile_id)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(format!("从系统钥匙串删除密码失败：{e}")),
        }
    }
}

#[derive(Debug, Default)]
pub struct MemorySecretStore {
    map: Mutex<HashMap<String, String>>,
}

impl SecretStore for MemorySecretStore {
    fn set_ssh_password(&self, profile_id: &str, password: &str) -> Result<(), String> {
        self.map
            .lock()
            .unwrap()
            .insert(profile_id.to_string(), password.to_string());
        Ok(())
    }

    fn get_ssh_password(&self, profile_id: &str) -> Result<Option<String>, String> {
        Ok(self.map.lock().unwrap().get(profile_id).cloned())
    }

    fn delete_ssh_password(&self, profile_id: &str) -> Result<(), String> {
        self.map.lock().unwrap().remove(profile_id);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_secret_store_sets_gets_and_deletes() {
        let store = MemorySecretStore::default();
        assert_eq!(store.get_ssh_password("p1").unwrap(), None);
        store.set_ssh_password("p1", "S3cretPass!").unwrap();
        assert_eq!(store.get_ssh_password("p1").unwrap().as_deref(), Some("S3cretPass!"));
        store.delete_ssh_password("p1").unwrap();
        assert_eq!(store.get_ssh_password("p1").unwrap(), None);
    }
}
