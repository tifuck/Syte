//! The behavior rule parser (RULES.md, P3.1.2).

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the schema layer (step 4) uses the collector")
)]
mod diag;
#[expect(dead_code, reason = "the schema layer (step 4) uses the field table")]
mod fields;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the schema layer (step 4) parses operands")
)]
mod glob;
pub mod limits;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the schema layer (step 4) parses operands")
)]
mod literal;
#[expect(dead_code, reason = "the schema layer (step 4) builds the model")]
mod model;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the schema layer (step 4) parses operands")
)]
mod pattern;
#[expect(dead_code, reason = "the schema layer (step 4) consumes the tree")]
mod yaml;

pub use diag::{Code, Diagnostic, Level, Position};
pub use fields::{EnumDomain, Field, IntWidth, RESERVED_FIELDS, ValueClass};
pub use model::{
    Action, Alias, Cidr, Compare, Condition, Document, Entry, EnumValue, FieldTest, Form, Glob,
    GlobOp, GlobToken, KindSet, Op, Override, RegexPattern, Rule, RuleClass, RuleId, Sequence,
    Single, Source, Status, Step, StepRef, Target, TextMatch, TextOp, TextPattern, Threshold,
    Values,
};
