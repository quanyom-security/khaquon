use caplane_core::scan_hidden_unicode;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("step-up required: {0}")]
    StepUpRequired(String),
    #[error("bad request: {0}")]
    BadRequest(String),
    #[error("rate/budget limit: {0}")]
    LimitExceeded(String),
    #[error("circuit breaker open: {0}")]
    CircuitOpen(String),
    #[error("tool pin drift: {0}")]
    RugPullDetected(String),
    #[error("ssrf blocked: {0}")]
    SsrfBlocked(String),
    #[error("receipt/io error: {0}")]
    Internal(String),
    #[error("stubbed capability unavailable: {0}")]
    Stubbed(String),
}

pub type Result<T> = std::result::Result<T, ProxyError>;

/// Adapter envelope for Agent-to-Agent (A2A) delegation calls.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct A2aDelegationEnvelope {
    pub caller_agent: String,
    pub target_agent: String,
    pub session_id: String,
    pub task_id: String,
    pub scope: Vec<String>,
    pub max_hops: u8,
    pub current_hop: u8,
    pub canonical_payload: String,
}

impl A2aDelegationEnvelope {
    pub fn validate(&self) -> Result<()> {
        if self.caller_agent.is_empty()
            || self.target_agent.is_empty()
            || self.session_id.is_empty()
            || self.task_id.is_empty()
        {
            return Err(ProxyError::BadRequest(
                "A2A envelope missing required identity field".into(),
            ));
        }
        if self.max_hops == 0
            || self.max_hops > crate::a2a::MAX_A2A_HOPS
            || self.current_hop >= self.max_hops
        {
            return Err(ProxyError::Forbidden(
                "A2A delegation hop limit exceeded".into(),
            ));
        }
        for s in [
            &self.caller_agent,
            &self.target_agent,
            &self.session_id,
            &self.task_id,
        ] {
            if scan_hidden_unicode(s).is_some() || s.chars().any(char::is_control) {
                return Err(ProxyError::BadRequest("A2A envelope unsafe unicode".into()));
            }
        }
        if self.scope.is_empty() || self.scope.len() > 64 {
            return Err(ProxyError::Forbidden("A2A invalid scope set".into()));
        }
        let mut seen = std::collections::BTreeSet::new();
        for s in &self.scope {
            if s.is_empty()
                || s.len() > 128
                || s.contains('*')
                || s.chars().any(char::is_control)
                || scan_hidden_unicode(s).is_some()
            {
                return Err(ProxyError::Forbidden(
                    "A2A invalid or wildcard scope".into(),
                ));
            }
            if !seen.insert(s.as_str()) {
                return Err(ProxyError::BadRequest("A2A duplicate scope".into()));
            }
        }
        Ok(())
    }
}

/// Raw CLI/shell tool invocation adapter (argv only, zero shell interpolation).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CliToolRequest {
    pub program: String,
    pub args: Vec<String>,
    pub allowed_programs: Vec<String>,
}

impl CliToolRequest {
    pub fn validate(&self) -> Result<()> {
        if self.program.is_empty() || !self.allowed_programs.iter().any(|p| p == &self.program) {
            return Err(ProxyError::Forbidden("CLI program not allowlisted".into()));
        }
        if self.program.contains('\0')
            || scan_hidden_unicode(&self.program).is_some()
            || self
                .args
                .iter()
                .any(|a| a.contains('\0') || scan_hidden_unicode(a).is_some())
        {
            return Err(ProxyError::BadRequest(
                "CLI argv contains unsafe chars".into(),
            ));
        }
        Ok(())
    }
}

pub trait A2aAdapter: Send + Sync {
    fn authorize_delegation(&self, env: &A2aDelegationEnvelope) -> Result<()>;
}

pub trait CliToolAdapter: Send + Sync {
    fn execute_argv(&self, req: &CliToolRequest) -> Result<String>;
}
