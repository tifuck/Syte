//! Detection engine: process tree state, behavior rules, first-seen,
//! provenance, IOC and YARA-X matching, FIM and risk scoring.
#![warn(missing_docs)]

pub mod alert;
pub mod allowlist;
pub mod incident;
pub mod ioc;
pub mod network;
pub mod network_context;
pub mod pack;
pub mod process_tree;
pub mod rules;
pub mod yara;
