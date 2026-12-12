//! Event payloads, one module per domain.

mod process;

pub use process::{
    Capabilities, Container, CredChange, Credentials, Exec, ExecEnv, Exit, Fileless, Fork,
    MemfdCreate, ProcessAccess, ProcessSnapshot, Rename, Stdio, StdioKind,
};
