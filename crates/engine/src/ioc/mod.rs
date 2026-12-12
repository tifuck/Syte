//! Known-bad indicators (IOC-LISTS.md, P3.3.1): the list parser, the set
//! of SHA-256 digests and IP networks, bounded file hashing by descriptor
//! and the verdict cache keyed by file identity.
//!
//! List files and scanned files are hostile input (THREAT-MODEL.md).
//! [`parse_list`] reads one list file as bytes; [`IocSetBuilder`] applies
//! the failure policy of IOC-LISTS.md 2.3 and builds an immutable
//! [`IocSet`], which the agent swaps in whole on an update. Both are pure:
//! the caller reads the files.

mod diag;
pub mod limits;
mod parse;

pub use diag::{Code, Diagnostic};
pub use parse::{ListInfo, ListType, Origin, ParsedList, parse_list};
