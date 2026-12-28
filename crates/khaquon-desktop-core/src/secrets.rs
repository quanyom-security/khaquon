//! Secret storage. On Windows, Credential Manager (DPAPI, current user).
//! There is no plaintext fallback: without a store, callers get an error.

use crate::error::{io, Result};
use rand::RngCore;
use zeroize::Zeroizing;

pub trait SecretStore: Send + Sync {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>>;
    fn set(&self, name: &str, value: &[u8]) -> Result<()>;
    fn delete(&self, name: &str) -> Result<()>;
}

/// Read a 32-byte secret, creating it from the OS random generator on first use.
pub fn get_or_create_32(store: &dyn SecretStore, name: &str) -> Result<Zeroizing<[u8; 32]>> {
    let mut out = Zeroizing::new([0u8; 32]);
    match store.get(name)? {
        // A damaged key must not be silently replaced: old receipts depend on it.
        Some(v) if v.len() != 32 => return Err(io(format!("Stored secret '{name}' is damaged."))),
        Some(v) => out.copy_from_slice(&v),
        None => {
            rand::rngs::OsRng.fill_bytes(out.as_mut());
            store.set(name, out.as_ref())?;
        }
    }
    Ok(out)
}

pub struct OsSecretStore {
    #[cfg_attr(not(windows), allow(dead_code))]
    service: String,
}

impl OsSecretStore {
    pub fn new(service: &str) -> Self {
        Self {
            service: service.to_string(),
        }
    }
}

#[cfg(windows)]
impl OsSecretStore {
    fn entry(&self, name: &str) -> Result<keyring::Entry> {
        keyring::Entry::new(&self.service, name).map_err(io)
    }
}

#[cfg(windows)]
impl SecretStore for OsSecretStore {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        match self.entry(name)?.get_secret() {
            Ok(v) => Ok(Some(Zeroizing::new(v))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(io(format!("Windows Credential Manager: {e}"))),
        }
    }

    fn set(&self, name: &str, value: &[u8]) -> Result<()> {
        self.entry(name)?
            .set_secret(value)
            .map_err(|e| io(format!("Windows Credential Manager: {e}")))
    }

    fn delete(&self, name: &str) -> Result<()> {
        match self.entry(name)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(io(format!("Windows Credential Manager: {e}"))),
        }
    }
}

#[cfg(not(windows))]
impl SecretStore for OsSecretStore {
    fn get(&self, _: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        Err(io("Secure storage is only implemented on Windows."))
    }
    fn set(&self, _: &str, _: &[u8]) -> Result<()> {
        Err(io("Secure storage is only implemented on Windows."))
    }
    fn delete(&self, _: &str) -> Result<()> {
        Err(io("Secure storage is only implemented on Windows."))
    }
}

/// In-memory store for tests.
#[derive(Default)]
pub struct MemorySecretStore(std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>>);

impl SecretStore for MemorySecretStore {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let map = self.0.lock().map_err(io)?;
        Ok(map.get(name).cloned().map(Zeroizing::new))
    }
    fn set(&self, name: &str, value: &[u8]) -> Result<()> {
        let mut map = self.0.lock().map_err(io)?;
        map.insert(name.into(), value.to_vec());
        Ok(())
    }
    fn delete(&self, name: &str) -> Result<()> {
        self.0.lock().map_err(io)?.remove(name);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_is_created_once_and_damage_is_reported() {
        let store = MemorySecretStore::default();
        let a = get_or_create_32(&store, "k").unwrap();
        let b = get_or_create_32(&store, "k").unwrap();
        assert_eq!(*a, *b);
        store.set("k", b"short").unwrap();
        assert!(get_or_create_32(&store, "k").is_err());
    }

    #[cfg(windows)]
    #[test]
    fn credential_manager_round_trip() {
        let store = OsSecretStore::new(&format!("khaquon-desktop-test-{}", std::process::id()));
        assert!(store.get("k").unwrap().is_none());
        store.set("k", &[7u8; 1500]).unwrap();
        assert_eq!(store.get("k").unwrap().unwrap().as_slice(), &[7u8; 1500]);
        store.delete("k").unwrap();
        assert!(store.get("k").unwrap().is_none());
    }
}
