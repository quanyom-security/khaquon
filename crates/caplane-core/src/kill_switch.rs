//! Instant fail-closed kill switch with four scopes.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KillScope {
    Global,
    Agent(String),
    Tool(String),
    Session(String),
}

#[derive(Debug, Clone, Default)]
pub struct KillSwitch {
    active: Vec<KillScope>,
}

impl KillSwitch {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn activate(&mut self, scope: KillScope) {
        if !self.active.contains(&scope) {
            self.active.push(scope);
        }
    }

    pub fn deactivate(&mut self, scope: &KillScope) {
        self.active.retain(|s| s != scope);
    }

    /// True if any active scope matches this (agent, tool, session) triple.
    pub fn is_blocked(&self, agent: &str, tool: &str, session: &str) -> bool {
        self.active.iter().any(|s| match s {
            KillScope::Global => true,
            KillScope::Agent(a) => a == agent,
            KillScope::Tool(t) => t == tool,
            KillScope::Session(id) => id == session,
        })
    }

    pub fn is_globally_blocked(&self) -> bool {
        self.active.contains(&KillScope::Global)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_allows() {
        let k = KillSwitch::new();
        assert!(!k.is_blocked("agent", "tool", "session"));
    }

    #[test]
    fn global_blocks_everything() {
        let mut k = KillSwitch::new();
        k.activate(KillScope::Global);
        assert!(k.is_globally_blocked());
        assert!(k.is_blocked("any", "any", "any"));
        k.deactivate(&KillScope::Global);
        assert!(!k.is_blocked("any", "any", "any"));
    }

    #[test]
    fn scoped_blocks_are_exact() {
        let mut k = KillSwitch::new();
        k.activate(KillScope::Agent("agent-a".into()));
        k.activate(KillScope::Tool("email.send".into()));
        k.activate(KillScope::Session("s-1".into()));
        assert!(k.is_blocked("agent-a", "fs.read", "s-2"));
        assert!(k.is_blocked("agent-b", "email.send", "s-2"));
        assert!(k.is_blocked("agent-b", "fs.read", "s-1"));
        assert!(!k.is_blocked("agent-b", "fs.read", "s-2"));
    }
}
