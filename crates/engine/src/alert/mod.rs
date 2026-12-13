//! The alert model (DETECTION.md, alert model; RULES.md section 8): how a
//! match becomes an `alert.raise` event.
//!
//! Builders are pure: no clock reads, no I/O, no lookups. Times come from
//! the triggering event; process facts the event lacks come from the
//! caller ([`Context`]).

mod build;
mod object;

pub use build::{
    AgentAlert, Cited, Context, IOC_RULE_PREFIX, KNOWN_BAD_TITLE, KnownBad, Matched, RuleMatch,
    Trigger, build_agent_alert, build_known_bad_alert, build_rule_alert,
};
pub use object::key_part;

#[cfg(test)]
mod tests;
