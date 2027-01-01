//! Known-bad indicators (IOC-LISTS.md, P3.3.1): the list parser, the set
//! of SHA-256 digests and IP networks, bounded file hashing by descriptor
//! and the verdict cache keyed by file identity.
//!
//! List files and scanned files are hostile input (THREAT-MODEL.md).
//! [`parse_list`] reads one list file as bytes; [`IocSetBuilder`] applies
//! the failure policy of IOC-LISTS.md 2.3 and builds an immutable
//! [`IocSet`], which the agent swaps in whole on an update. Both are pure:
//! the caller reads the files.
//!
//! For files: [`open_regular`] opens a path safely, [`FileHasher`]
//! hashes an open file within a size cap and a deadline, [`VerdictCache`]
//! keeps digests by [`FileIdentity`], and [`check_file`] combines them.
//! For rules: [`IocSet::lookup_ip`] is the `net.remote.ioc` signal.
//!
//! ```
//! use syte_engine::ioc::{IocSetBuilder, parse_list};
//! use syte_engine::rules::Source;
//!
//! let text = "#ioc-list 1
//! #type: ip
//! #id: local-demo
//! #source: in-house
//! #license: MIT OR Apache-2.0
//! 198.51.100.0/24 Demo
//! ";
//! let list = parse_list(Source::Local, "demo.ioc.txt", text.as_bytes());
//! assert!(!list.has_errors(), "{:?}", list.diagnostics());
//! let mut builder = IocSetBuilder::new();
//! builder.add(list);
//! let set = builder.finish().into_set();
//! let hit = set.lookup_ip("198.51.100.7".parse().unwrap()).unwrap();
//! assert_eq!(hit.list().id(), "local-demo");
//! assert_eq!(hit.label(), Some("Demo"));
//! ```

mod cache;
mod check;
mod diag;
mod hash;
pub mod limits;
pub mod network;
mod parse;
mod set;

pub use cache::{CacheStats, Insert, VerdictCache};
pub use check::{FileVerdict, check_file};
pub use diag::{Code, Diagnostic};
pub use hash::{
    FileHasher, FileIdentity, FileKind, HashLimits, Hashed, NotChecked, OpenError, OpenedFile,
    open_regular, open_regular_at,
};
pub use parse::{ListInfo, ListType, Origin, ParsedList, parse_list};
pub use set::{HashMatch, IocLoad, IocSet, IocSetBuilder, IpMatch};
