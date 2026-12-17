//! The desktop acknowledgement helper (P10.1.7, proposed ADR-0022): one
//! administrator-authorized, conditional `alerts.ack` per action, on the
//! local system bus as `org.antimalware.AlertAck1`. Design:
//! `docs/architecture/DESKTOP-ACK.md`; status and interface: this crate's
//! README.
//!
//! The library holds everything but the bus glue, so it is tested without a
//! bus, polkit or an agent: [`protocol`] (names, the frozen target, outcome
//! bytes, journal records), [`machine`] (the one-action state machine),
//! [`authority`] (reading polkit answers), [`members`] (admin group
//! eligibility) and [`agent`] (the conditional request and its answer).
//! The binary (`src/main.rs`, `src/bus.rs`) connects them to GIO.

pub mod agent;
pub mod authority;
pub mod machine;
pub mod members;
pub mod protocol;
