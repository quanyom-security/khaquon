#![forbid(unsafe_code)]

pub mod canonical;
pub mod compiled;
pub mod error;
pub mod gate;
pub mod kill_switch;
pub mod policy;
pub mod taint;
pub mod temporal;

pub use canonical::{canonicalize_json_str, CanonicalValue};
pub use compiled::CompiledPolicy;
pub use error::{CaplaneError, Result};
pub use gate::Gate;
pub use kill_switch::{KillScope, KillSwitch};
pub use policy::{
    is_path_confusable, is_valid_trusted_root, is_windows_reserved_name, normalize_lexical,
    scan_hidden_unicode, ArgSchema, Decision, DecisionKind, Policy, PolicyEngine, RequestContext,
};
pub use taint::{TaintAction, TaintState, ToolEffect};
pub use temporal::{HistoryEvent, Precondition, SessionHistory};
