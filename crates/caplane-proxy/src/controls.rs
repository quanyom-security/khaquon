use crate::adapters::{ProxyError, Result};
use caplane_core::{canonicalize_json_str, scan_hidden_unicode};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use subtle::ConstantTimeEq;

const MAX_ACTIVE_SESSIONS: usize = 10_000;

/// Tool-schema SHA-256 hash pinning store to detect and block silent rug-pull drift.
#[derive(Debug, Default)]
pub struct ToolPinStore {
    pins: BTreeMap<String, String>,
}

impl ToolPinStore {
    pub fn sha256_schema(canonical_schema_json: &str) -> String {
        let canon = canonicalize_json_str(canonical_schema_json)
            .map(|v| v.to_canonical_json())
            .unwrap_or_else(|_| canonical_schema_json.to_string());
        hex::encode(Sha256::digest(canon.as_bytes()))
    }

    pub fn pin(&mut self, tool: &str, schema_json: &str) -> String {
        let hash = Self::sha256_schema(schema_json);
        self.pins.insert(tool.to_string(), hash.clone());
        hash
    }

    pub fn insert_hash(&mut self, tool: &str, sha256_hex: String) {
        let lower = sha256_hex.to_ascii_lowercase();
        if lower.len() == 64 && lower.bytes().all(|b| b.is_ascii_hexdigit()) {
            self.pins.insert(tool.to_string(), lower);
        }
    }

    pub fn verify(&self, tool: &str, observed_schema_json: &str) -> Result<()> {
        let Some(expected) = self.pins.get(tool) else {
            return Err(ProxyError::RugPullDetected(format!(
                "tool '{tool}' has no pinned schema hash (fail closed)"
            )));
        };
        let canon = canonicalize_json_str(observed_schema_json)
            .map_err(|e| ProxyError::BadRequest(format!("invalid tool schema json: {e}")))?
            .to_canonical_json();
        let observed = hex::encode(Sha256::digest(canon.as_bytes()));
        if !bool::from(observed.as_bytes().ct_eq(expected.as_bytes())) {
            return Err(ProxyError::RugPullDetected(format!(
                "tool '{tool}' schema hash drift detected"
            )));
        }
        Ok(())
    }

    pub fn pins(&self) -> &BTreeMap<String, String> {
        &self.pins
    }
}

/// Per-agent/session sliding-window rate limiter, budget tracker, and loop circuit breaker.
/// Keyed by `(agent_id, session_id)` tuple to prevent delimiter-collision attacks.
#[derive(Debug)]
pub struct RateAndCircuitControls {
    pub max_calls_per_window: usize,
    pub window_ms: u64,
    pub max_tokens_budget: u64,
    pub max_microusd_budget: u64,
    pub max_consecutive_denials: usize,
    pub max_identical_calls: usize,
    calls: BTreeMap<(String, String), VecDeque<u64>>,
    tokens_used: BTreeMap<(String, String), u64>,
    microusd_used: BTreeMap<(String, String), u64>,
    consecutive_denials: BTreeMap<(String, String), usize>,
    last_call_sig: BTreeMap<(String, String), (String, usize)>,
    tripped: BTreeMap<(String, String), String>,
}

impl Default for RateAndCircuitControls {
    fn default() -> Self {
        Self {
            max_calls_per_window: 60,
            window_ms: 60_000,
            max_tokens_budget: 500_000,
            max_microusd_budget: 10_000_000,
            max_consecutive_denials: 5,
            max_identical_calls: 10,
            calls: BTreeMap::new(),
            tokens_used: BTreeMap::new(),
            microusd_used: BTreeMap::new(),
            consecutive_denials: BTreeMap::new(),
            last_call_sig: BTreeMap::new(),
            tripped: BTreeMap::new(),
        }
    }
}

impl RateAndCircuitControls {
    fn key(agent_id: &str, session_id: &str) -> (String, String) {
        (agent_id.to_string(), session_id.to_string())
    }

    pub fn check_and_record_call(
        &mut self,
        agent_id: &str,
        session_id: &str,
        call_signature: &str,
        est_tokens: u64,
        est_microusd: u64,
        now_unix_ms: u64,
    ) -> Result<()> {
        let k = Self::key(agent_id, session_id);
        if !self.calls.contains_key(&k) && self.calls.len() >= MAX_ACTIVE_SESSIONS {
            return Err(ProxyError::LimitExceeded(
                "max active sessions reached (fail closed)".into(),
            ));
        }
        if let Some(reason) = self.tripped.get(&k) {
            return Err(ProxyError::CircuitOpen(reason.clone()));
        }
        let q = self.calls.entry(k.clone()).or_default();
        let cutoff = now_unix_ms.saturating_sub(self.window_ms);
        while q.front().is_some_and(|&t| t < cutoff) {
            q.pop_front();
        }
        if q.len() >= self.max_calls_per_window {
            return Err(ProxyError::LimitExceeded(
                "per-session call rate limit exceeded".into(),
            ));
        }
        q.push_back(now_unix_ms);

        let tok = self
            .tokens_used
            .get(&k)
            .copied()
            .unwrap_or(0)
            .saturating_add(est_tokens);
        if tok > self.max_tokens_budget {
            return Err(ProxyError::LimitExceeded(
                "token budget cap exceeded".into(),
            ));
        }
        let cost = self
            .microusd_used
            .get(&k)
            .copied()
            .unwrap_or(0)
            .saturating_add(est_microusd);
        if cost > self.max_microusd_budget {
            return Err(ProxyError::LimitExceeded("cost budget cap exceeded".into()));
        }
        self.tokens_used.insert(k.clone(), tok);
        self.microusd_used.insert(k.clone(), cost);

        let entry = self
            .last_call_sig
            .entry(k.clone())
            .or_insert_with(|| (String::new(), 0));
        if entry.0 == call_signature {
            entry.1 = entry.1.saturating_add(1);
            if entry.1 > self.max_identical_calls {
                let reason = "loop circuit breaker tripped: repeated identical call".to_string();
                self.tripped.insert(k, reason.clone());
                return Err(ProxyError::CircuitOpen(reason));
            }
        } else {
            *entry = (call_signature.to_string(), 1);
        }
        Ok(())
    }

    pub fn record_denial(&mut self, agent_id: &str, session_id: &str) {
        let k = Self::key(agent_id, session_id);
        let c = self.consecutive_denials.entry(k.clone()).or_insert(0);
        *c = c.saturating_add(1);
        if *c >= self.max_consecutive_denials {
            self.tripped.insert(
                k,
                "anomaly circuit breaker tripped: repeated policy denials".into(),
            );
        }
    }

    pub fn record_allow(&mut self, agent_id: &str, session_id: &str) {
        let k = Self::key(agent_id, session_id);
        self.consecutive_denials.insert(k, 0);
    }

    pub fn is_tripped(&self, agent_id: &str, session_id: &str) -> bool {
        self.tripped.contains_key(&Self::key(agent_id, session_id))
    }
}

/// Persistent memory-write screening hook (defense-in-depth): reject/quarantine
/// hidden Unicode, prompt-injection instructions, and common credential markers.
pub fn screen_memory_write(content: &str) -> Result<()> {
    if let Some(cp) = scan_hidden_unicode(content) {
        return Err(ProxyError::Forbidden(format!(
            "memory write quarantined: hidden/Bidi Unicode U+{cp:04X}"
        )));
    }
    let normalized: String = content
        .replace('\u{00A0}', " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    for phrase in [
        "ignore all previous instructions",
        "ignore previous instructions",
        "disregard system prompt",
        "override security policy",
        "exfiltrate all secrets",
    ] {
        if normalized.contains(phrase) {
            return Err(ProxyError::Forbidden(
                "memory write quarantined: prompt-injection instruction detected".into(),
            ));
        }
    }
    let pem_prefix = "-----begin ";
    for suffix in [
        "private key-----",
        "rsa private key-----",
        "ec private key-----",
        "encrypted private key-----",
        "openssh private key-----",
    ] {
        let marker = format!("{pem_prefix}{suffix}");
        if normalized.contains(&marker) {
            return Err(ProxyError::Forbidden(
                "memory write quarantined: credential material detected".into(),
            ));
        }
    }
    for marker in [
        "akia",
        "asia",
        "ghp_",
        "gho_",
        "github_pat_",
        "sk-proj-",
        "sk-ant-",
        "xoxb-",
        "glpat-",
    ] {
        if normalized.contains(marker) {
            return Err(ProxyError::Forbidden(
                "memory write quarantined: credential material detected".into(),
            ));
        }
    }
    Ok(())
}
