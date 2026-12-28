use caplane_receipts::Keypair;
use caplane_scan::model::ScanReport;
use khaquon_desktop_core::entitlement::{self, Entitlement};
use khaquon_desktop_core::paths::check_local_path;
use khaquon_desktop_core::policy::PolicyStore;
use khaquon_desktop_core::proxy::ProxyController;
use khaquon_desktop_core::receipts::ReceiptVerdict;
use khaquon_desktop_core::redteam::Scenario;
use khaquon_desktop_core::secrets::{get_or_create_32, OsSecretStore, SecretStore};
use khaquon_desktop_core::{now_unix_ms, Result};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

const ENTITLEMENT: &str = "entitlement";
const SIGNING_SEED: &str = "receipt-signing-seed";
const DEVICE_SEED: &str = "device-seed";

/// Results kept for the exports. Everything belongs to the current target.
#[derive(Default)]
pub struct Session {
    pub target: Option<PathBuf>,
    pub scan: Option<ScanReport>,
    pub redteam: Option<Vec<Scenario>>,
    pub receipts: Option<ReceiptVerdict>,
}

pub struct AppState {
    dir: PathBuf,
    secrets: OsSecretStore,
    pub policies: PolicyStore,
    pub proxy: ProxyController,
    session: Mutex<Session>,
}

impl AppState {
    pub fn new(dir: PathBuf) -> Self {
        Self {
            policies: PolicyStore::new(dir.join("policies")),
            secrets: OsSecretStore::new("com.quanyom.khaquon"),
            proxy: ProxyController::default(),
            session: Mutex::default(),
            dir,
        }
    }

    pub fn session(&self) -> MutexGuard<'_, Session> {
        self.session.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Set the audit target and drop results of the previous one.
    pub fn set_target(&self, path: &Path) -> Result<String> {
        let path = check_local_path(path)?;
        let shown = path.display().to_string();
        let mut s = self.session();
        s.target = Some(path);
        s.scan = None;
        Ok(shown)
    }

    pub fn settings_path(&self) -> PathBuf {
        self.dir.join("settings.json")
    }

    pub fn new_receipt_log(&self) -> PathBuf {
        let name = format!("run-{}.jsonl", now_unix_ms());
        self.dir.join("receipts").join(name)
    }

    pub fn signer(&self) -> Result<Keypair> {
        let seed = get_or_create_32(&self.secrets, SIGNING_SEED)?;
        Ok(Keypair::from_seed_32(*seed))
    }

    /// Random per-installation ID. It is derived from no hardware identifier.
    pub fn device_id(&self) -> Result<String> {
        let seed = get_or_create_32(&self.secrets, DEVICE_SEED)?;
        Ok(hex::encode(&seed[..16]))
    }

    /// Any problem with a stored entitlement means the free tier, never an error.
    pub fn entitlement(&self) -> Entitlement {
        let load = || -> Result<Entitlement> {
            let Some(raw) = self.secrets.get(ENTITLEMENT)? else {
                return Ok(Entitlement::community());
            };
            self.verify_entitlement(&String::from_utf8_lossy(&raw))
        };
        load().unwrap_or_else(|_| Entitlement::community())
    }

    fn verify_entitlement(&self, raw: &str) -> Result<Entitlement> {
        let issuers = entitlement::built_in_issuers();
        entitlement::verify(raw, &issuers, &self.device_id()?, now_unix_ms())
    }

    pub fn import_entitlement(&self, path: &Path) -> Result<Entitlement> {
        let raw = entitlement::read_file(path)?;
        let ent = self.verify_entitlement(&raw)?;
        self.secrets.set(ENTITLEMENT, raw.trim().as_bytes())?;
        Ok(ent)
    }

    pub fn remove_entitlement(&self) -> Result<()> {
        self.secrets.delete(ENTITLEMENT)
    }
}
