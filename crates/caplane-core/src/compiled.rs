//! Immutable policy snapshot with atomic reload (std-only equivalent of ArcSwap).

use crate::policy::Policy;
use std::sync::{Arc, RwLock};

/// Holds an immutable `Arc<Policy>` that readers clone cheaply. Reload swaps the
/// whole snapshot; there is no partially-updated policy observable by readers.
pub struct CompiledPolicy {
    inner: RwLock<Arc<Policy>>,
}

impl CompiledPolicy {
    pub fn new(policy: Policy) -> Self {
        Self {
            inner: RwLock::new(Arc::new(policy)),
        }
    }

    /// Returns the current snapshot. A poisoned lock fails closed to an empty
    /// (deny-by-default) policy rather than exposing possibly inconsistent state.
    pub fn current(&self) -> Arc<Policy> {
        match self.inner.read() {
            Ok(guard) => Arc::clone(&guard),
            Err(_) => Arc::new(Policy::default()),
        }
    }

    /// Atomically replaces the snapshot. Returns false (keeping the old policy)
    /// if the lock is poisoned.
    pub fn reload(&self, policy: Policy) -> bool {
        match self.inner.write() {
            Ok(mut guard) => {
                *guard = Arc::new(policy);
                true
            }
            Err(_) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reload_swaps_snapshot() {
        let cp = CompiledPolicy::new(Policy::default());
        assert!(cp.current().allowed_tools.is_empty());
        let mut next = Policy::default();
        next.allowed_tools.push("fs.read".into());
        assert!(cp.reload(next));
        assert_eq!(cp.current().allowed_tools, vec!["fs.read".to_string()]);
    }

    #[test]
    fn current_snapshot_is_stable_after_reload() {
        let cp = CompiledPolicy::new(Policy::default());
        let held = cp.current();
        let next = Policy {
            version: 2,
            ..Default::default()
        };
        assert!(cp.reload(next));
        assert_eq!(held.version, 1);
        assert_eq!(cp.current().version, 2);
    }
}
