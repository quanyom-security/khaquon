use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use subtle::ConstantTimeEq;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Admin,
    Approver,
    Auditor,
    ReadOnly,
}

impl Role {
    pub fn can_read_inventory(self) -> bool {
        true
    }
    pub fn can_approve(self) -> bool {
        matches!(self, Role::Admin | Role::Approver)
    }
    pub fn can_export_compliance(self) -> bool {
        matches!(self, Role::Admin | Role::Auditor)
    }
    pub fn can_manage_keys_or_mode(self) -> bool {
        matches!(self, Role::Admin)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredApiKey {
    pub key_id: String,
    pub label: String,
    pub role: Role,
    pub key_hash_sha256_hex: String,
    pub created_unix_ms: u64,
    pub revoked: bool,
}

#[derive(Debug, Clone)]
pub struct SessionRecord {
    pub session_id_hash: String,
    pub csrf_token: String,
    pub role: Role,
    pub expires_unix_ms: u64,
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

#[derive(Default)]
pub struct AuthStore {
    api_keys: BTreeMap<String, StoredApiKey>,
    sessions: BTreeMap<String, SessionRecord>,
    auth_attempts: BTreeMap<String, VecDeque<u64>>,
}

impl AuthStore {
    /// Mint a scoped `khq_` API key. Returns `(metadata, plaintext_key_shown_once)`.
    /// Only the SHA-256 hash is stored at rest.
    pub fn mint_api_key(
        &mut self,
        label: &str,
        role: Role,
        now_unix_ms: u64,
    ) -> (StoredApiKey, String) {
        let key_id = format!("kid_{}", random_hex(6));
        let plaintext = format!("khq_{}", random_hex(24));
        let meta = StoredApiKey {
            key_id: key_id.clone(),
            label: label.to_string(),
            role,
            key_hash_sha256_hex: sha256_hex(plaintext.as_bytes()),
            created_unix_ms: now_unix_ms,
            revoked: false,
        };
        self.api_keys.insert(key_id, meta.clone());
        (meta, plaintext)
    }

    pub fn list_keys_redacted(&self) -> Vec<StoredApiKey> {
        self.api_keys
            .values()
            .cloned()
            .map(|mut k| {
                k.key_hash_sha256_hex = "<hashed-at-rest>".into();
                k
            })
            .collect()
    }

    pub fn revoke_key(&mut self, key_id: &str) -> bool {
        if let Some(k) = self.api_keys.get_mut(key_id) {
            k.revoked = true;
            return true;
        }
        false
    }

    /// Sliding-window rate limit for auth attempts (max 10 attempts per 60s per client key).
    pub fn check_auth_rate_limit(&mut self, client_key: &str, now_unix_ms: u64) -> bool {
        const MAX_ATTEMPTS: usize = 10;
        const WINDOW_MS: u64 = 60_000;
        const MAX_CLIENTS: usize = 4_096;
        let cutoff = now_unix_ms.saturating_sub(WINDOW_MS);
        self.auth_attempts.retain(|_, q| {
            while q.front().is_some_and(|&t| t < cutoff) {
                q.pop_front();
            }
            !q.is_empty()
        });
        if !self.auth_attempts.contains_key(client_key) && self.auth_attempts.len() >= MAX_CLIENTS {
            return false;
        }
        let q = self
            .auth_attempts
            .entry(client_key.to_string())
            .or_default();
        if q.len() >= MAX_ATTEMPTS {
            return false;
        }
        q.push_back(now_unix_ms);
        true
    }

    /// Sliding-window rate limit for mutating endpoints (max 60 per 60s per client key).
    pub fn check_mutate_rate_limit(&mut self, client_key: &str, now_unix_ms: u64) -> bool {
        const MAX_ATTEMPTS: usize = 60;
        const WINDOW_MS: u64 = 60_000;
        let cutoff = now_unix_ms.saturating_sub(WINDOW_MS);
        let key = format!("mut:{client_key}");
        let q = self.auth_attempts.entry(key).or_default();
        while q.front().is_some_and(|&t| t < cutoff) {
            q.pop_front();
        }
        if q.len() >= MAX_ATTEMPTS {
            return false;
        }
        q.push_back(now_unix_ms);
        true
    }

    pub fn verify_api_key(&self, presented: &str) -> Option<Role> {
        if !presented.starts_with("khq_") || presented.len() > 128 {
            return None;
        }
        let presented_hash = sha256_hex(presented.as_bytes());
        let mut matched_role: Option<Role> = None;
        for key in self.api_keys.values() {
            if key.revoked {
                continue;
            }
            let eq = key
                .key_hash_sha256_hex
                .as_bytes()
                .ct_eq(presented_hash.as_bytes());
            if bool::from(eq) {
                matched_role = Some(key.role);
            }
        }
        matched_role
    }

    /// Issue an HttpOnly/SameSite=Strict session cookie + CSRF token with expiry pruning & cap.
    pub fn create_session(
        &mut self,
        role: Role,
        now_unix_ms: u64,
        ttl_ms: u64,
    ) -> (String, String) {
        const MAX_SESSIONS: usize = 1_024;
        self.sessions
            .retain(|_, s| s.expires_unix_ms >= now_unix_ms);
        if self.sessions.len() >= MAX_SESSIONS {
            if let Some(oldest_key) = self
                .sessions
                .iter()
                .min_by_key(|(_, s)| s.expires_unix_ms)
                .map(|(k, _)| k.clone())
            {
                self.sessions.remove(&oldest_key);
            }
        }
        let raw_cookie = format!("ksid_{}", random_hex(24));
        let csrf = random_hex(16);
        let hash = sha256_hex(raw_cookie.as_bytes());
        self.sessions.insert(
            hash.clone(),
            SessionRecord {
                session_id_hash: hash,
                csrf_token: csrf.clone(),
                role,
                expires_unix_ms: now_unix_ms.saturating_add(ttl_ms),
            },
        );
        (raw_cookie, csrf)
    }

    pub fn remove_session(&mut self, raw_cookie: &str) -> bool {
        let h = sha256_hex(raw_cookie.as_bytes());
        self.sessions.remove(&h).is_some()
    }

    pub fn verify_session(&mut self, raw_cookie: &str, now_unix_ms: u64) -> Option<SessionRecord> {
        self.sessions
            .retain(|_, s| s.expires_unix_ms >= now_unix_ms);
        let h = sha256_hex(raw_cookie.as_bytes());
        self.sessions.get(&h).cloned()
    }

    pub fn verify_csrf(session: &SessionRecord, presented_csrf: &str) -> bool {
        !presented_csrf.is_empty()
            && bool::from(
                session
                    .csrf_token
                    .as_bytes()
                    .ct_eq(presented_csrf.as_bytes()),
            )
    }
}
