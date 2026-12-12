//! Event kinds and their stable dotted names.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::ParseError;
use crate::wire;

/// Defines [`EventKind`] from one table of variants and wire names, so the
/// enum, [`EventKind::ALL`], [`EventKind::as_str`] and parsing cannot drift.
macro_rules! event_kinds {
    ($($(#[doc = $doc:literal])+ $variant:ident => $name:literal,)+) => {
        /// What happened: selects the payload and the rules that see an
        /// event.
        ///
        /// Each kind has a stable dotted name, `<domain>.<action>`, used on
        /// the wire, in rules and in `ctl` output. Names never change once
        /// released; a kind is added, never renamed.
        ///
        /// Forward compatibility: parsing an unknown name fails with
        /// [`ParseError::UnknownEventKind`], and so does decoding an event
        /// that carries one. A reader older than the writer must treat that
        /// error on one event as "skip it and count it", not as a broken
        /// stream: the line decoders return
        /// [`Decoded::Skipped`](crate::Decoded::Skipped) for it.
        ///
        /// Kinds name what happened, not one platform's API, but some exist
        /// on Linux only (`process.memfd_create`, `kernel.bpf_load`,
        /// `kernel.kexec_load`): a sensor of another platform never emits
        /// them, and the engine needs no case for platforms.
        ///
        /// The enum is deliberately not `#[non_exhaustive]`: every consumer
        /// lives in this workspace, and an exhaustive `match` makes the
        /// compiler point at each place that must handle a new kind.
        /// `#[non_exhaustive]` would not help the wire anyway.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum EventKind {
            $($(#[doc = $doc])+ $variant,)+
        }

        impl EventKind {
            /// Every kind, in declaration order.
            pub const ALL: &'static [EventKind] = &[$(EventKind::$variant,)+];

            /// The stable dotted name, for example `process.exec`.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(EventKind::$variant => $name,)+
                }
            }
        }

        impl FromStr for EventKind {
            type Err = ParseError;

            /// Parses an exact dotted name; anything else, including other
            /// case or surrounding whitespace, is
            /// [`ParseError::UnknownEventKind`].
            fn from_str(s: &str) -> Result<Self, ParseError> {
                match s {
                    $($name => Ok(EventKind::$variant),)+
                    _ => Err(ParseError::UnknownEventKind),
                }
            }
        }
    };
}

event_kinds! {
    /// A process started running a new program (exec).
    ProcessExec => "process.exec",
    /// A process created a child process (fork).
    ProcessFork => "process.fork",
    /// A process exited.
    ProcessExit => "process.exit",
    /// A process changed its credentials or capabilities (`setuid` family,
    /// `commit_creds`).
    ProcessCredChange => "process.cred_change",
    /// A process got a new process name (`prctl(PR_SET_NAME)` or a write to
    /// `/proc/<pid>/comm`).
    ProcessRename => "process.rename",
    /// A process attached to another with `ptrace`.
    ProcessPtrace => "process.ptrace",
    /// A process wrote into another process's memory (`process_vm_writev`).
    ProcessVmWrite => "process.vm_write",
    /// A process created a memory file (`memfd_create`).
    ProcessMemfdCreate => "process.memfd_create",
    /// A file was created.
    FileCreate => "file.create",
    /// A file opened for writing was closed.
    FileWriteClose => "file.write_close",
    /// A file was renamed or moved. One event carries both paths; the
    /// destination is the file's path, so rules on `file.path` see the new
    /// name.
    FileRenameTo => "file.rename_to",
    /// A file was deleted.
    FileDelete => "file.delete",
    /// A file's attributes (metadata such as mode or owner) changed.
    FileAttrChange => "file.attr_change",
    /// A process opened a watched sensitive file for reading (credentials,
    /// keys, browser profiles, wallets, shell history) or another process's
    /// memory through `/proc/<pid>/mem`.
    FileSensitiveRead => "file.sensitive_read",
    /// A process connected a socket to a remote address.
    NetConnect => "net.connect",
    /// A process accepted an incoming connection.
    NetAccept => "net.accept",
    /// A process started listening on a socket.
    NetListen => "net.listen",
    /// A connection was closed.
    NetClose => "net.close",
    /// A process created a raw or packet socket.
    NetRawSocket => "net.raw_socket",
    /// A network interface entered or left promiscuous mode.
    NetPromisc => "net.promisc",
    /// A login attempt (SSH, console or another login service), successful
    /// or not.
    AuthLogin => "auth.login",
    /// A `sudo` attempt, successful or not.
    AuthSudo => "auth.sudo",
    /// A `su` attempt, successful or not.
    AuthSu => "auth.su",
    /// A kernel module was loaded.
    KernelModuleLoad => "kernel.module_load",
    /// A kernel module was unloaded.
    KernelModuleUnload => "kernel.module_unload",
    /// A process loaded an eBPF program.
    KernelBpfLoad => "kernel.bpf_load",
    /// A process loaded a new kernel for `kexec`.
    KernelKexecLoad => "kernel.kexec_load",
    /// A process mounted a file system.
    KernelMount => "kernel.mount",
    /// A rule matched and raised an alert.
    AlertRaise => "alert.raise",
}

impl fmt::Display for EventKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for EventKind {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for EventKind {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        wire::deserialize_str(d, "an event kind name", str::parse)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn every_kind_round_trips_through_its_name() {
        for &kind in EventKind::ALL {
            assert_eq!(kind.as_str().parse::<EventKind>(), Ok(kind));
            assert_eq!(kind.to_string(), kind.as_str());
            let json = format!("\"{}\"", kind.as_str());
            assert_eq!(serde_json::to_string(&kind).unwrap(), json);
            assert_eq!(serde_json::from_str::<EventKind>(&json).unwrap(), kind);
        }
    }

    #[test]
    fn names_are_unique() {
        let names: HashSet<_> = EventKind::ALL.iter().map(|k| k.as_str()).collect();
        assert_eq!(names.len(), EventKind::ALL.len());
        let kinds: HashSet<_> = EventKind::ALL.iter().collect();
        assert_eq!(kinds.len(), EventKind::ALL.len());
    }

    #[test]
    fn names_are_dotted_lowercase() {
        for kind in EventKind::ALL {
            let name = kind.as_str();
            let (domain, action) = name.split_once('.').unwrap();
            assert!(
                matches!(
                    domain,
                    "process" | "file" | "net" | "auth" | "kernel" | "alert"
                ),
                "{name}"
            );
            assert!(!action.is_empty() && !action.starts_with('_'), "{name}");
            assert!(
                action.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
                "{name}"
            );
        }
    }

    #[test]
    fn names_from_the_design_docs_exist() {
        for name in [
            "process.exec",
            "process.exit",
            "file.write_close",
            "file.create",
            "file.rename_to",
            "net.connect",
        ] {
            assert!(name.parse::<EventKind>().is_ok(), "{name}");
        }
    }

    #[test]
    fn rejects_unknown_and_malformed_names() {
        let long = "process.exec".repeat(1000);
        for bad in [
            "",
            "process",
            "process.",
            ".exec",
            "process.exec ",
            " process.exec",
            "Process.Exec",
            "PROCESS.EXEC",
            "process.exec\0",
            "process_exec",
            "process.spawn",
            "file.rename",
            "usb.detach",
            "usb.attach",
            "pr\u{f6}cess.exec",
            long.as_str(),
        ] {
            assert_eq!(
                bad.parse::<EventKind>(),
                Err(ParseError::UnknownEventKind),
                "{bad:?}"
            );
        }
        for bad in [
            "\"process.spawn\"",
            "\"\"",
            "1",
            "null",
            "[\"process.exec\"]",
        ] {
            assert!(serde_json::from_str::<EventKind>(bad).is_err(), "{bad}");
        }
    }
}
