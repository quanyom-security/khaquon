//! Local policy packs, pinned by SHA-256.

use crate::entitlement::{Entitlement, FEATURE_UNLIMITED_PACKS};
use crate::error::{invalid, io, DesktopError, Result};
use crate::paths::{check_local_path, write_atomic};
use crate::COMMUNITY_POLICY_PACKS;
use caplane_proxy::policy_file::{parse_policy_str, LoadedPolicy};
use caplane_receipts::sha256_hex;
use caplane_scan::fs_guard::read_file_bounded;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const MAX_POLICY_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    /// Pack name to pinned SHA-256.
    packs: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackInfo {
    pub name: String,
    pub sha256: String,
    /// The file on disk no longer matches its pin.
    pub drift: bool,
}

pub struct PolicyStore {
    dir: PathBuf,
    /// Serialises read-modify-write of the manifest.
    lock: Mutex<()>,
}

/// Lowercase slug, so a name can never address another file or a Windows device.
pub fn check_pack_name(name: &str) -> Result<()> {
    let ok = (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-');
    if ok {
        Ok(())
    } else {
        Err(invalid(
            "Pack names use 1-64 lowercase letters, digits and hyphens.",
        ))
    }
}

impl PolicyStore {
    pub fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            lock: Mutex::new(()),
        }
    }

    fn manifest_path(&self) -> PathBuf {
        self.dir.join("packs.json")
    }

    /// The prefix keeps names such as `con` from becoming Windows device names.
    fn pack_path(&self, name: &str) -> PathBuf {
        self.dir.join(format!("pack-{name}.json"))
    }

    fn manifest(&self) -> Result<Manifest> {
        let path = self.manifest_path();
        if !path.exists() {
            return Ok(Manifest::default());
        }
        let raw = read_file_bounded(&path, MAX_POLICY_BYTES).map_err(io)?;
        let m: Manifest = serde_json::from_str(&raw).map_err(invalid)?;
        m.packs.keys().try_for_each(|name| check_pack_name(name))?;
        Ok(m)
    }

    fn save(&self, m: &Manifest) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(m).map_err(invalid)?;
        write_atomic(&self.manifest_path(), &bytes)
    }

    fn read_pack(&self, name: &str) -> Result<String> {
        read_file_bounded(&self.pack_path(name), MAX_POLICY_BYTES).map_err(io)
    }

    pub fn list(&self) -> Result<Vec<PackInfo>> {
        let _guard = self.lock.lock().map_err(io)?;
        Ok(self
            .manifest()?
            .packs
            .into_iter()
            .map(|(name, sha256)| PackInfo {
                drift: self
                    .read_pack(&name)
                    .map(|text| sha256_hex(text.as_bytes()) != sha256)
                    .unwrap_or(true),
                name,
                sha256,
            })
            .collect())
    }

    /// Validate, copy and pin a policy file. Only a new pack beyond the free
    /// limit needs an entitlement; packs already stored always keep working.
    pub fn import(&self, name: &str, source: &Path, ent: &Entitlement) -> Result<PackInfo> {
        check_pack_name(name)?;
        let text =
            read_file_bounded(&check_local_path(source)?, MAX_POLICY_BYTES).map_err(invalid)?;
        parse_policy_str(&text).map_err(invalid)?;
        let _guard = self.lock.lock().map_err(io)?;
        let mut m = self.manifest()?;
        if !m.packs.contains_key(name)
            && m.packs.len() >= COMMUNITY_POLICY_PACKS
            && !ent.has(FEATURE_UNLIMITED_PACKS)
        {
            return Err(DesktopError::UpgradeRequired(format!(
                "Community includes {COMMUNITY_POLICY_PACKS} shared policy packs. More packs need Team, which is on a beta waitlist."
            )));
        }
        let sha256 = sha256_hex(text.as_bytes());
        write_atomic(&self.pack_path(name), text.as_bytes())?;
        m.packs.insert(name.into(), sha256.clone());
        self.save(&m)?;
        Ok(PackInfo {
            name: name.into(),
            sha256,
            drift: false,
        })
    }

    pub fn remove(&self, name: &str) -> Result<()> {
        check_pack_name(name)?;
        let _guard = self.lock.lock().map_err(io)?;
        let mut m = self.manifest()?;
        if m.packs.remove(name).is_none() {
            return Err(invalid("No such policy pack."));
        }
        self.save(&m)?;
        match std::fs::remove_file(self.pack_path(name)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(io(e)),
            _ => Ok(()),
        }
    }

    /// Load a pack for the proxy. The hash is checked over the same bytes that
    /// are parsed, and a drifted pack is refused.
    pub fn load(&self, name: &str) -> Result<LoadedPolicy> {
        check_pack_name(name)?;
        let _guard = self.lock.lock().map_err(io)?;
        let pinned = self
            .manifest()?
            .packs
            .remove(name)
            .ok_or_else(|| invalid("No such policy pack."))?;
        let text = self.read_pack(name)?;
        if sha256_hex(text.as_bytes()) != pinned {
            return Err(DesktopError::Denied(format!(
                "Policy pack '{name}' changed since it was pinned. Import it again to accept the change."
            )));
        }
        parse_policy_str(&text).map_err(invalid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entitlement::Phase;

    fn setup() -> (tempfile::TempDir, PolicyStore, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src.json");
        std::fs::write(&src, r#"{"version":1,"allowed_tools":["fs.read"]}"#).unwrap();
        let store = PolicyStore::new(dir.path().join("policies"));
        (dir, store, src)
    }

    fn team() -> Entitlement {
        Entitlement {
            phase: Phase::Active,
            features: vec![FEATURE_UNLIMITED_PACKS.into()],
            ..Entitlement::community()
        }
    }

    #[test]
    fn fourth_pack_needs_team_and_nothing_is_lost_afterwards() {
        let (_d, store, src) = setup();
        let free = Entitlement::community();
        for name in ["a", "b", "c"] {
            store.import(name, &src, &free).unwrap();
        }
        store.import("a", &src, &free).expect("update is not new");
        assert!(matches!(
            store.import("d", &src, &free),
            Err(DesktopError::UpgradeRequired(_))
        ));
        store.import("d", &src, &team()).unwrap();
        // Subscription over: all four still load, and can be updated.
        assert_eq!(store.list().unwrap().len(), 4);
        store.load("d").unwrap();
        store.import("d", &src, &free).unwrap();
    }

    #[test]
    fn drift_is_reported_and_refused_until_reimported() {
        let (_d, store, src) = setup();
        let free = Entitlement::community();
        store.import("a", &src, &free).unwrap();
        std::fs::write(store.pack_path("a"), r#"{"allowed_tools":["shell.exec"]}"#).unwrap();
        assert!(store.list().unwrap()[0].drift);
        assert!(matches!(store.load("a"), Err(DesktopError::Denied(_))));
        store.import("a", &src, &free).unwrap();
        assert!(!store.list().unwrap()[0].drift);
        store.remove("a").unwrap();
        assert!(store.list().unwrap().is_empty() && !store.pack_path("a").exists());
    }

    #[test]
    fn refuses_unsafe_names_and_invalid_policies() {
        let (_d, store, src) = setup();
        let free = Entitlement::community();
        for bad in [
            "",
            "../x",
            "A",
            "a/b",
            "a\\b",
            "a:b",
            "-a",
            "a.b",
            &"a".repeat(65),
        ] {
            assert!(store.import(bad, &src, &free).is_err(), "{bad}");
        }
        std::fs::write(&src, r#"{"egress_allowlist":["https://x.example"]}"#).unwrap();
        assert!(store.import("a", &src, &free).is_err());
        assert!(store.list().unwrap().is_empty());
    }
}
