//! The behavior rule parser (RULES.md, P3.1.2).

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the schema layer (next step) uses the collector")
)]
mod diag;
pub mod limits;
#[expect(dead_code, reason = "the schema layer (next step) consumes the tree")]
mod yaml;

pub use diag::{Code, Diagnostic, Level, Position};
