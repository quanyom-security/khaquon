//! Combined per-session decision gate: kill -> policy -> taint -> temporal.
//!
//! Ordering is deliberate: the kill switch short-circuits everything first;
//! the typed policy denies disallowed tools/args before taint/temporal state
//! is consulted; taint blocks/step-ups apply before temporal preconditions.
//!
//! Taint and temporal history are keyed by session id, so a single `Gate` may
//! safely serve multiple sessions (and agents) without cross-session taint,
//! approval, or history leakage. Policy snapshots and kill-switch scopes are
//! shared across the gate.

use crate::compiled::CompiledPolicy;
use crate::error::Result;
use crate::kill_switch::{KillScope, KillSwitch};
use crate::policy::{Decision, DecisionKind, Policy, PolicyEngine, RequestContext};
use crate::taint::{TaintAction, TaintState};
use crate::temporal::{HistoryEvent, SessionHistory};
use std::collections::BTreeMap;

pub struct Gate {
    policy: CompiledPolicy,
    history_capacity: usize,
    histories: BTreeMap<String, SessionHistory>,
    taints: BTreeMap<String, TaintState>,
    kill: KillSwitch,
}

impl Gate {
    pub fn new(policy: Policy, history_capacity: usize) -> Self {
        Self {
            policy: CompiledPolicy::new(policy),
            history_capacity,
            histories: BTreeMap::new(),
            taints: BTreeMap::new(),
            kill: KillSwitch::new(),
        }
    }

    /// Atomically swap the policy snapshot used by future evaluations.
    pub fn reload_policy(&self, policy: Policy) -> bool {
        self.policy.reload(policy)
    }

    pub fn record_read(&mut self, session: &str, source: &str) {
        let snapshot = self.policy.current();
        let taint = self.taints.entry(session.to_string()).or_default();
        taint.mark_read_with_policy(source, snapshot.taint_unknown_sources);
    }

    pub fn record_event(&mut self, session: &str, event: HistoryEvent) {
        let capacity = self.history_capacity;
        self.histories
            .entry(session.to_string())
            .or_insert_with(|| SessionHistory::new(capacity))
            .record(event);
    }

    pub fn set_history(&mut self, session: &str, history: SessionHistory) {
        self.histories.insert(session.to_string(), history);
    }

    pub fn activate_kill(&mut self, scope: KillScope) {
        self.kill.activate(scope);
    }

    pub fn deactivate_kill(&mut self, scope: &KillScope) {
        self.kill.deactivate(scope);
    }

    /// True if an active kill-switch scope covers this call.
    ///
    /// A kill is not an ordinary policy deny: enforcement points must block it
    /// in every mode, including observe-only ones.
    pub fn is_killed(&self, agent: &str, tool: &str, session: &str) -> bool {
        self.kill.is_blocked(agent, tool, session)
    }

    /// True if the tool may be shown to this caller: allowlisted and not killed.
    pub fn is_listed(&self, agent: &str, session: &str, tool: &str) -> bool {
        !self.is_killed(agent, tool, session)
            && self
                .policy
                .current()
                .allowed_tools
                .iter()
                .any(|t| t == tool)
    }

    pub fn clear_taint_after_approval(&mut self, session: &str) {
        if let Some(taint) = self.taints.get_mut(session) {
            taint.clear_after_approval();
        }
    }

    pub fn evaluate(&self, agent: &str, session: &str, req: &RequestContext) -> Result<Decision> {
        if self.is_killed(agent, &req.tool, session) {
            return Ok(Decision::deny("kill switch active"));
        }
        let snapshot = self.policy.current();
        let base = PolicyEngine::evaluate(&snapshot, req)?;
        if base.kind == DecisionKind::Deny {
            return Ok(base);
        }
        let taint_action = match self.taints.get(session) {
            Some(taint) => taint.gate_with_effects(&req.tool, &snapshot.tool_effects),
            None => TaintAction::Allow,
        };
        match taint_action {
            TaintAction::Deny => Ok(Decision::deny(
                "tainted session: tool blocked by effect classification",
            )),
            TaintAction::StepUpRequired => Ok(Decision {
                kind: DecisionKind::RequireApproval,
                reason: "tainted session: bulk/untrusted read requires step-up".into(),
            }),
            TaintAction::Allow => {
                let history_allows = self
                    .histories
                    .get(session)
                    .is_none_or(|history| history.is_allowed(&req.tool));
                if !history_allows {
                    return Ok(Decision::deny("temporal precondition not met"));
                }
                Ok(base)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonical::canonicalize_json_str;
    use crate::temporal::Precondition;
    use std::time::Duration;

    fn policy() -> Policy {
        Policy {
            allowed_tools: vec!["fs.read".into(), "email.send".into(), "bulk.read".into()],
            ..Default::default()
        }
    }

    fn req(tool: &str) -> RequestContext {
        RequestContext {
            tool: tool.into(),
            args: canonicalize_json_str("{}").unwrap_or(crate::CanonicalValue::Null),
        }
    }

    #[test]
    fn clean_gate_allows_allowlisted_tool() {
        let g = Gate::new(policy(), 8);
        assert_eq!(
            g.evaluate("a", "s", &req("fs.read")).unwrap().kind,
            DecisionKind::Allow
        );
    }

    #[test]
    fn kill_switch_overrides_allow() {
        let mut g = Gate::new(policy(), 8);
        g.activate_kill(KillScope::Agent("a".into()));
        assert_eq!(
            g.evaluate("a", "s", &req("fs.read")).unwrap().kind,
            DecisionKind::Deny
        );
        assert_eq!(
            g.evaluate("b", "s", &req("fs.read")).unwrap().kind,
            DecisionKind::Allow
        );
    }

    #[test]
    fn taint_denies_mutation_and_requires_step_up() {
        let mut g = Gate::new(policy(), 8);
        g.record_read("s", "email");
        assert_eq!(
            g.evaluate("a", "s", &req("email.send")).unwrap().kind,
            DecisionKind::Deny
        );
        assert_eq!(
            g.evaluate("a", "s", &req("bulk.read")).unwrap().kind,
            DecisionKind::RequireApproval
        );
    }

    #[test]
    fn temporal_precondition_enforced() {
        let mut g = Gate::new(policy(), 8);
        g.set_history(
            "s",
            SessionHistory::with_preconditions(
                8,
                vec![Precondition {
                    tool: "email.send".into(),
                    required: HistoryEvent::Approval {
                        tool: "email.send".into(),
                    },
                    ttl: Duration::from_secs(60),
                }],
            ),
        );
        assert_eq!(
            g.evaluate("a", "s", &req("email.send")).unwrap().kind,
            DecisionKind::Deny
        );
        g.record_event(
            "s",
            HistoryEvent::Approval {
                tool: "email.send".into(),
            },
        );
        assert_eq!(
            g.evaluate("a", "s", &req("email.send")).unwrap().kind,
            DecisionKind::Allow
        );
    }

    #[test]
    fn policy_deny_short_circuits_before_gates() {
        let g = Gate::new(policy(), 8);
        assert_eq!(
            g.evaluate("a", "s", &req("not.allowed")).unwrap().kind,
            DecisionKind::Deny
        );
    }

    #[test]
    fn tainted_gate_denies_unlisted_mutators_and_normalizes_labels() {
        let p = Policy {
            allowed_tools: vec![
                "fs.read".into(),
                "fs.write".into(),
                "shell.exec".into(),
                "custom.mutator".into(),
                "exec_write".into(),
                "email.send".into(),
                "sql.write".into(),
                "sql.export".into(),
                "bulk.read".into(),
            ],
            ..Default::default()
        };
        let mut g = Gate::new(p, 8);
        g.record_read("s", "Email");
        assert_eq!(
            g.evaluate("a", "s", &req("fs.read")).unwrap().kind,
            DecisionKind::Allow
        );
        for tool in [
            "fs.write",
            "shell.exec",
            "custom.mutator",
            "exec_write",
            "email.send",
            "sql.write",
            "sql.export",
        ] {
            assert_eq!(
                g.evaluate("a", "s", &req(tool)).unwrap().kind,
                DecisionKind::Deny,
                "tool must be denied while tainted: {tool}"
            );
        }
        assert_eq!(
            g.evaluate("a", "s", &req("bulk.read")).unwrap().kind,
            DecisionKind::RequireApproval
        );
    }

    #[test]
    fn policy_unknown_source_flag_controls_conservative_taint() {
        let mut p = policy();
        p.taint_unknown_sources = false;
        let mut g = Gate::new(p, 8);
        g.record_read("s", "mystery-source");
        assert_eq!(
            g.evaluate("a", "s", &req("email.send")).unwrap().kind,
            DecisionKind::Allow
        );
        g.record_read("s", "WEB");
        assert_eq!(
            g.evaluate("a", "s", &req("email.send")).unwrap().kind,
            DecisionKind::Deny
        );
    }

    #[test]
    fn shared_gate_isolates_taint_and_approval_per_session() {
        let p = Policy {
            allowed_tools: vec![
                "fs.read".into(),
                "fs.write".into(),
                "bulk.read".into(),
                "email.send".into(),
            ],
            ..Default::default()
        };
        let mut g = Gate::new(p, 8);
        g.record_read("sess-a", "web");
        assert_eq!(
            g.evaluate("agent-a", "sess-a", &req("fs.write"))
                .unwrap()
                .kind,
            DecisionKind::Deny
        );
        assert_eq!(
            g.evaluate("agent-b", "sess-b", &req("fs.write"))
                .unwrap()
                .kind,
            DecisionKind::Allow
        );
        assert_eq!(
            g.evaluate("agent-b", "sess-b", &req("bulk.read"))
                .unwrap()
                .kind,
            DecisionKind::Allow
        );
        g.record_read("sess-b", "email");
        assert_eq!(
            g.evaluate("agent-b", "sess-b", &req("fs.write"))
                .unwrap()
                .kind,
            DecisionKind::Deny
        );
        g.clear_taint_after_approval("sess-a");
        assert_eq!(
            g.evaluate("agent-a", "sess-a", &req("fs.write"))
                .unwrap()
                .kind,
            DecisionKind::Allow
        );
        assert_eq!(
            g.evaluate("agent-b", "sess-b", &req("fs.write"))
                .unwrap()
                .kind,
            DecisionKind::Deny
        );
    }

    #[test]
    fn shared_gate_isolates_history_per_session() {
        let p = Policy {
            allowed_tools: vec!["email.send".into()],
            ..Default::default()
        };
        let mut g = Gate::new(p, 8);
        let preconditions = || {
            SessionHistory::with_preconditions(
                8,
                vec![Precondition {
                    tool: "email.send".into(),
                    required: HistoryEvent::Approval {
                        tool: "email.send".into(),
                    },
                    ttl: Duration::from_secs(60),
                }],
            )
        };
        g.set_history("sess-a", preconditions());
        g.set_history("sess-b", preconditions());
        g.record_event(
            "sess-a",
            HistoryEvent::Approval {
                tool: "email.send".into(),
            },
        );
        assert_eq!(
            g.evaluate("agent-a", "sess-a", &req("email.send"))
                .unwrap()
                .kind,
            DecisionKind::Allow
        );
        assert_eq!(
            g.evaluate("agent-a", "sess-b", &req("email.send"))
                .unwrap()
                .kind,
            DecisionKind::Deny
        );
    }

    #[test]
    fn policy_tool_effects_are_authoritative_and_unknown_tools_fail_closed() {
        use crate::taint::ToolEffect;
        use std::collections::BTreeMap;

        let mut p = policy();
        p.allowed_tools.push("custom.read".into());
        p.allowed_tools.push("custom.write".into());
        let mut effects = BTreeMap::new();
        effects.insert("custom.read".to_string(), ToolEffect::ReadTrusted);
        effects.insert("custom.write".to_string(), ToolEffect::Mutating);
        p.tool_effects = effects;
        let mut g = Gate::new(p, 8);
        g.record_read("s", "email");
        assert_eq!(
            g.evaluate("a", "s", &req("custom.read")).unwrap().kind,
            DecisionKind::Allow
        );
        assert_eq!(
            g.evaluate("a", "s", &req("custom.write")).unwrap().kind,
            DecisionKind::Deny
        );
        assert_eq!(
            g.evaluate("a", "s", &req("fs.read")).unwrap().kind,
            DecisionKind::Deny
        );
        assert_eq!(
            g.evaluate("a", "s", &req("email.send")).unwrap().kind,
            DecisionKind::Deny
        );
    }
}
