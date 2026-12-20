//! Bounded per-session history with TTL preconditions (temporal enforcement).

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// A fact that may satisfy a precondition. Derives equality so matching is exact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoryEvent {
    Read { source: String },
    Approval { tool: String },
    Exec { tool: String },
}

#[derive(Debug, Clone)]
struct Record {
    event: HistoryEvent,
    at: Instant,
}

/// Requirement that `tool` may only proceed if `required` happened within `ttl`.
#[derive(Debug, Clone)]
pub struct Precondition {
    pub tool: String,
    pub required: HistoryEvent,
    pub ttl: Duration,
}

/// Bounded ring buffer of historical events plus immutable precondition rules.
pub struct SessionHistory {
    capacity: usize,
    events: VecDeque<Record>,
    preconditions: Vec<Precondition>,
}

impl SessionHistory {
    const MAX_CAPACITY: usize = 4096;

    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.clamp(1, Self::MAX_CAPACITY),
            events: VecDeque::new(),
            preconditions: Vec::new(),
        }
    }

    pub fn with_preconditions(capacity: usize, preconditions: Vec<Precondition>) -> Self {
        let mut s = Self::new(capacity);
        s.preconditions = preconditions;
        s
    }

    /// Record an event now (bounded: oldest events are dropped first).
    pub fn record(&mut self, event: HistoryEvent) {
        self.record_at(event, Instant::now());
    }

    pub fn record_at(&mut self, event: HistoryEvent, at: Instant) {
        if self.events.len() == self.capacity {
            self.events.pop_front();
        }
        self.events.push_back(Record { event, at });
    }

    /// True if no precondition applies, or a matching event occurred within TTL.
    pub fn is_allowed(&self, tool: &str) -> bool {
        self.is_allowed_at(tool, Instant::now())
    }

    pub fn is_allowed_at(&self, tool: &str, now: Instant) -> bool {
        // Every precondition attached to the tool must be satisfied; checking
        // only the first would silently drop later rules.
        self.preconditions
            .iter()
            .filter(|p| p.tool == tool)
            .all(|rule| {
                self.events.iter().rev().any(|rec| {
                    rec.event == rule.required
                        && rec.at <= now
                        && now.duration_since(rec.at) <= rule.ttl
                })
            })
    }

    pub fn event_count(&self) -> usize {
        self.events.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gated() -> SessionHistory {
        SessionHistory::with_preconditions(
            4,
            vec![Precondition {
                tool: "send_email".into(),
                required: HistoryEvent::Approval {
                    tool: "send_email".into(),
                },
                ttl: Duration::from_secs(60),
            }],
        )
    }

    #[test]
    fn precondition_required_before_mutating_tool() {
        let h = gated();
        let now = Instant::now();
        assert!(!h.is_allowed_at("send_email", now));
        assert!(h.is_allowed_at("other.tool", now));
    }

    #[test]
    fn approval_within_ttl_allows_and_expiry_denies() {
        let mut h = gated();
        let t0 = Instant::now();
        let approval = HistoryEvent::Approval {
            tool: "send_email".into(),
        };
        h.record_at(approval, t0);
        assert!(h.is_allowed_at("send_email", t0 + Duration::from_secs(30)));
        assert!(!h.is_allowed_at("send_email", t0 + Duration::from_secs(61)));
    }

    #[test]
    fn wrong_approval_does_not_satisfy_precondition() {
        let mut h = gated();
        h.record_at(
            HistoryEvent::Approval {
                tool: "transfer".into(),
            },
            Instant::now(),
        );
        assert!(!h.is_allowed("send_email"));
    }

    #[test]
    fn ring_buffer_is_bounded() {
        let mut h = SessionHistory::new(2);
        for i in 0..10 {
            h.record_at(
                HistoryEvent::Exec {
                    tool: format!("t{i}"),
                },
                Instant::now(),
            );
        }
        assert_eq!(h.event_count(), 2);
    }

    #[test]
    fn all_preconditions_for_a_tool_must_be_satisfied() {
        let mut h = SessionHistory::with_preconditions(
            8,
            vec![
                Precondition {
                    tool: "transfer".into(),
                    required: HistoryEvent::Approval {
                        tool: "first".into(),
                    },
                    ttl: Duration::from_secs(60),
                },
                Precondition {
                    tool: "transfer".into(),
                    required: HistoryEvent::Read {
                        source: "account".into(),
                    },
                    ttl: Duration::from_secs(60),
                },
            ],
        );
        let t0 = Instant::now();
        h.record_at(
            HistoryEvent::Approval {
                tool: "first".into(),
            },
            t0,
        );
        assert!(!h.is_allowed_at("transfer", t0));
        h.record_at(
            HistoryEvent::Read {
                source: "account".into(),
            },
            t0,
        );
        assert!(h.is_allowed_at("transfer", t0));
    }
}
