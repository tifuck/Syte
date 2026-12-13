//! Reading `agent.toml` from disk: the reader is
//! [`antimalware_trusted_files::config_file`], shared with `ctl config
//! check` (P1.4.9). Re-exported for the agent's modules.

pub use antimalware_trusted_files::config_file::{LoadError, Origin, load};
