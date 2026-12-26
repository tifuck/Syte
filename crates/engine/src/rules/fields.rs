//! The field reference of RULES.md section 4, as data: every field name a
//! rule can use, its value class, the event kinds it exists on and whether
//! it can be absent.
//!
//! [`Field`] has one variant per name, so the evaluator (P3.1.3) builds an
//! accessor per variant and never matches strings at evaluation time. A
//! test compares the table with the field tables of RULES.md section 4.

use syte_common::EventKind;
use syte_common::limits::{ARGV_MAX_BYTES, ENV_MAX_BYTES, NAME_MAX_BYTES, PATH_MAX_BYTES};

use crate::rules::model::KindSet;

/// The width of an integer field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IntWidth {
    /// `u16`.
    U16,
    /// `u32`.
    U32,
    /// `u64`.
    U64,
}

impl IntWidth {
    /// The largest value of this width.
    pub const fn max(self) -> u64 {
        match self {
            Self::U16 => u16::MAX as u64,
            Self::U32 => u32::MAX as u64,
            Self::U64 => u64::MAX,
        }
    }
}

/// The names an enum field takes (RULES.md 4.1, 5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EnumDomain {
    /// `event.kind`: the kind names of `EventKind` except `alert.raise`.
    EventKind,
    /// `StdioKind`: `process.stdin`, `process.stdout`, `process.stderr`.
    StdioKind,
    /// `Fileless`: `process.fileless`.
    Fileless,
    /// `Protocol`, open: `net.protocol`.
    Protocol,
    /// `Direction`: `net.direction`.
    Direction,
    /// `SocketFamily`: `net.raw.family`.
    SocketFamily,
    /// `AuthService`, open: `auth.service`.
    AuthService,
    /// `Outcome`: `auth.outcome`.
    Outcome,
}

/// The value class of a field (RULES.md 4.1): it decides which operators
/// apply and how a literal is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ValueClass {
    /// Bounded text of at most this many bytes.
    Text(usize),
    /// A path (`PathText`); `~` expands in some patterns (5.6).
    Path,
    /// An argument list (`Argv`): text operators apply to any argument.
    Args,
    /// An unsigned integer of this width.
    Int(IntWidth),
    /// A user id, as its POSIX number.
    Uid,
    /// A group id, as its POSIX number.
    Gid,
    /// `true` or `false`.
    Bool,
    /// One of the names of the domain.
    Enum(EnumDomain),
    /// An IP address.
    Ip,
    /// A port, 0 to 65535.
    Port,
    /// An opaque file identity: no literal, only `ref` and `exists`.
    FileId,
    /// An opaque process key: no literal, only `ref` and `exists`.
    ProcKey,
}

impl ValueClass {
    /// The class name as RULES.md 4.1 writes it.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Text(_) => "text",
            Self::Path => "path",
            Self::Args => "args",
            Self::Int(_) => "int",
            Self::Uid => "uid",
            Self::Gid => "gid",
            Self::Bool => "bool",
            Self::Enum(_) => "enum",
            Self::Ip => "ip",
            Self::Port => "port",
            Self::FileId => "file_id",
            Self::ProcKey => "proc_key",
        }
    }

    /// Whether text operators apply: `text`, `path` and `args`.
    pub const fn is_textual(self) -> bool {
        matches!(self, Self::Text(_) | Self::Path | Self::Args)
    }

    /// The longest value of a textual field, in bytes (for `args`, of one
    /// argument). A literal pattern longer than this can never match.
    pub const fn max_bytes(self) -> Option<usize> {
        match self {
            Self::Text(max) => Some(max),
            Self::Path => Some(PATH_MAX_BYTES),
            Self::Args => Some(ARGV_MAX_BYTES),
            _ => None,
        }
    }

    /// The largest integer literal of a numeric class.
    pub(crate) const fn int_max(self) -> Option<u64> {
        match self {
            Self::Int(width) => Some(width.max()),
            Self::Uid | Self::Gid => Some(u32::MAX as u64),
            Self::Port => Some(u16::MAX as u64),
            _ => None,
        }
    }

    /// Two classes `ref` and `by` treat as one (7.4: `int` and `port`
    /// count as one class; enums compare within their domain).
    pub(crate) fn same_class(self, other: Self) -> bool {
        let numeric = |c: Self| matches!(c, Self::Int(_) | Self::Port);
        (numeric(self) && numeric(other)) || self == other
    }

    /// Whether `ref` may compare this class (7.4).
    pub(crate) const fn ref_allowed(self) -> bool {
        matches!(
            self,
            Self::ProcKey
                | Self::FileId
                | Self::Int(_)
                | Self::Uid
                | Self::Gid
                | Self::Port
                | Self::Ip
                | Self::Enum(_)
        )
    }

    /// Whether `by` and `distinct` may use this class (7.2).
    pub(crate) const fn by_allowed(self) -> bool {
        match self {
            Self::Text(max) => max <= NAME_MAX_BYTES,
            Self::Path | Self::Args => false,
            _ => self.ref_allowed() || matches!(self, Self::Bool),
        }
    }
}

const NAME: ValueClass = ValueClass::Text(NAME_MAX_BYTES);
const ENV: ValueClass = ValueClass::Text(ENV_MAX_BYTES);
const CMDLINE: ValueClass = ValueClass::Text(ARGV_MAX_BYTES);
const U16: ValueClass = ValueClass::Int(IntWidth::U16);
const U32: ValueClass = ValueClass::Int(IntWidth::U32);
const U64: ValueClass = ValueClass::Int(IntWidth::U64);

use EventKind as K;

/// Every kind a rule can name: all but `alert.raise`.
pub(crate) const RULE_KINDS: KindSet = KindSet::of(&[
    K::ProcessExec,
    K::ProcessFork,
    K::ProcessExit,
    K::ProcessCredChange,
    K::ProcessRename,
    K::ProcessPtrace,
    K::ProcessVmWrite,
    K::ProcessMemfdCreate,
    K::FileCreate,
    K::FileWriteClose,
    K::FileRenameTo,
    K::FileDelete,
    K::FileAttrChange,
    K::FileSensitiveRead,
    K::NetConnect,
    K::NetAccept,
    K::NetListen,
    K::NetClose,
    K::NetRawSocket,
    K::NetPromisc,
    K::AuthLogin,
    K::AuthSudo,
    K::AuthSu,
    K::KernelModuleLoad,
    K::KernelModuleUnload,
    K::KernelBpfLoad,
    K::KernelKexecLoad,
    K::KernelMount,
]);
/// "Every kind with a process": the acting process can be on any kind.
const ALL: KindSet = RULE_KINDS;
const TARGET: KindSet = KindSet::of(&[K::ProcessPtrace, K::ProcessVmWrite, K::FileSensitiveRead]);
/// The file kinds (4.8).
pub(crate) const FILE_KINDS: KindSet = KindSet::of(&[
    K::FileCreate,
    K::FileWriteClose,
    K::FileRenameTo,
    K::FileDelete,
    K::FileAttrChange,
    K::FileSensitiveRead,
]);
const FILE_META: KindSet = KindSet::of(&[
    K::FileCreate,
    K::FileWriteClose,
    K::FileRenameTo,
    K::FileDelete,
    K::FileAttrChange,
]);
const CONN: KindSet = KindSet::of(&[K::NetConnect, K::NetAccept, K::NetListen, K::NetClose]);
const CONN_START: KindSet = KindSet::of(&[K::NetConnect, K::NetAccept]);
/// The auth kinds (4.10).
pub(crate) const AUTH_KINDS: KindSet = KindSet::of(&[K::AuthLogin, K::AuthSudo, K::AuthSu]);
const AUTH: KindSet = AUTH_KINDS;
const EXEC: KindSet = KindSet::of(&[K::ProcessExec]);
const EXIT: KindSet = KindSet::of(&[K::ProcessExit]);
const CRED: KindSet = KindSet::of(&[K::ProcessCredChange]);
const RENAME: KindSet = KindSet::of(&[K::ProcessRename]);
const MEMFD: KindSet = KindSet::of(&[K::ProcessMemfdCreate]);
const RENAME_TO: KindSet = KindSet::of(&[K::FileRenameTo]);
const RAW: KindSet = KindSet::of(&[K::NetRawSocket]);
const PROMISC: KindSet = KindSet::of(&[K::NetPromisc]);
const MODULE: KindSet = KindSet::of(&[K::KernelModuleLoad, K::KernelModuleUnload]);
const BPF: KindSet = KindSet::of(&[K::KernelBpfLoad]);
const KEXEC: KindSet = KindSet::of(&[K::KernelKexecLoad]);
const MOUNT: KindSet = KindSet::of(&[K::KernelMount]);

/// Defines [`Field`] from one table of variants, names, classes, kinds and
/// absence, so the enum, [`Field::ALL`], the names and the lookup cannot
/// drift.
macro_rules! fields {
    ($($variant:ident => $name:literal, $class:expr, $kinds:expr, $absent:literal;)+) => {
        /// A field a rule can name (RULES.md section 4), one variant per
        /// dotted name. `absent` in a variant's doc means the field can be
        /// absent on an event of its kinds.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum Field {
            $(
                #[doc = concat!("`", $name, "`.")]
                $variant,
            )+
        }

        impl Field {
            /// Every field, in the order of RULES.md section 4.
            pub const ALL: &'static [Field] = &[$(Field::$variant,)+];

            /// The dotted name.
            pub const fn name(self) -> &'static str {
                match self {
                    $(Field::$variant => $name,)+
                }
            }

            /// The value class.
            pub const fn class(self) -> ValueClass {
                match self {
                    $(Field::$variant => $class,)+
                }
            }

            /// The event kinds the field exists on; it is absent on every
            /// other kind.
            pub const fn kinds(self) -> KindSet {
                match self {
                    $(Field::$variant => $kinds,)+
                }
            }

            /// Whether the field can be absent on an event of its kinds.
            pub const fn can_be_absent(self) -> bool {
                match self {
                    $(Field::$variant => $absent,)+
                }
            }

            /// The field with this exact dotted name.
            pub fn from_name(name: &str) -> Option<Field> {
                match name {
                    $($name => Some(Field::$variant),)+
                    _ => None,
                }
            }
        }
    };
}

fields! {
    // 4.3 Envelope.
    EventKind => "event.kind", ValueClass::Enum(EnumDomain::EventKind), ALL, false;
    // 4.4 Acting process: snapshot.
    ProcessKey => "process.key", ValueClass::ProcKey, ALL, true;
    ProcessPid => "process.pid", U32, ALL, true;
    ProcessParentKey => "process.parent.key", ValueClass::ProcKey, ALL, true;
    ProcessName => "process.name", NAME, ALL, true;
    ProcessExe => "process.exe", ValueClass::Path, ALL, true;
    ProcessExeId => "process.exe_id", ValueClass::FileId, ALL, true;
    ProcessUid => "process.uid", ValueClass::Uid, ALL, true;
    ProcessEuid => "process.euid", ValueClass::Uid, ALL, true;
    ProcessSuid => "process.suid", ValueClass::Uid, ALL, true;
    ProcessFsuid => "process.fsuid", ValueClass::Uid, ALL, true;
    ProcessGid => "process.gid", ValueClass::Gid, ALL, true;
    ProcessEgid => "process.egid", ValueClass::Gid, ALL, true;
    ProcessSgid => "process.sgid", ValueClass::Gid, ALL, true;
    ProcessFsgid => "process.fsgid", ValueClass::Gid, ALL, true;
    ProcessSessionId => "process.session_id", U32, ALL, true;
    ProcessTty => "process.tty", NAME, ALL, true;
    ProcessLoginIp => "process.login_ip", ValueClass::Ip, ALL, true;
    ProcessCgroupId => "process.cgroup_id", U64, ALL, true;
    ProcessContainerId => "process.container.id", NAME, ALL, true;
    ProcessContainerRuntime => "process.container.runtime", NAME, ALL, true;
    // 4.5 Acting process: exec facts.
    ProcessArgs => "process.args", ValueClass::Args, ALL, true;
    ProcessCmdline => "process.cmdline", CMDLINE, ALL, true;
    ProcessCwd => "process.cwd", ValueClass::Path, ALL, true;
    ProcessRequestedPath => "process.requested_path", ValueClass::Path, EXEC, true;
    ProcessEnvLdPreload => "process.env.ld_preload", ENV, ALL, true;
    ProcessEnvLdLibraryPath => "process.env.ld_library_path", ENV, ALL, true;
    ProcessEnvPath => "process.env.path", ENV, ALL, true;
    ProcessStdin => "process.stdin", ValueClass::Enum(EnumDomain::StdioKind), ALL, true;
    ProcessStdout => "process.stdout", ValueClass::Enum(EnumDomain::StdioKind), ALL, true;
    ProcessStderr => "process.stderr", ValueClass::Enum(EnumDomain::StdioKind), ALL, true;
    ProcessFileless => "process.fileless", ValueClass::Enum(EnumDomain::Fileless), ALL, true;
    ProcessCapsEffective => "process.caps.effective", U64, ALL, true;
    ProcessCapsPermitted => "process.caps.permitted", U64, ALL, true;
    ProcessCapsInheritable => "process.caps.inheritable", U64, ALL, true;
    ProcessCapsAmbient => "process.caps.ambient", U64, ALL, true;
    ProcessFirstSeenExe => "process.first_seen.exe", ValueClass::Bool, EXEC, true;
    // 4.6 Lineage: the creator.
    ParentPid => "process.parent.pid", U32, ALL, true;
    ParentName => "process.parent.name", NAME, ALL, true;
    ParentExe => "process.parent.exe", ValueClass::Path, ALL, true;
    ParentExeId => "process.parent.exe_id", ValueClass::FileId, ALL, true;
    ParentUid => "process.parent.uid", ValueClass::Uid, ALL, true;
    ParentEuid => "process.parent.euid", ValueClass::Uid, ALL, true;
    ParentTty => "process.parent.tty", NAME, ALL, true;
    ParentArgs => "process.parent.args", ValueClass::Args, ALL, true;
    ParentCmdline => "process.parent.cmdline", CMDLINE, ALL, true;
    // 4.6 Lineage: any ancestor.
    AncestorsPid => "process.ancestors.pid", U32, ALL, true;
    AncestorsName => "process.ancestors.name", NAME, ALL, true;
    AncestorsExe => "process.ancestors.exe", ValueClass::Path, ALL, true;
    AncestorsExeId => "process.ancestors.exe_id", ValueClass::FileId, ALL, true;
    AncestorsUid => "process.ancestors.uid", ValueClass::Uid, ALL, true;
    AncestorsEuid => "process.ancestors.euid", ValueClass::Uid, ALL, true;
    AncestorsTty => "process.ancestors.tty", NAME, ALL, true;
    AncestorsArgs => "process.ancestors.args", ValueClass::Args, ALL, true;
    AncestorsCmdline => "process.ancestors.cmdline", CMDLINE, ALL, true;
    // 4.6 Lineage: the process acted on. `key` and `pid` come from the
    // payload, the rest from the tree.
    TargetKey => "target.key", ValueClass::ProcKey, TARGET, true;
    TargetPid => "target.pid", U32, TARGET, true;
    TargetName => "target.name", NAME, TARGET, true;
    TargetExe => "target.exe", ValueClass::Path, TARGET, true;
    TargetExeId => "target.exe_id", ValueClass::FileId, TARGET, true;
    TargetUid => "target.uid", ValueClass::Uid, TARGET, true;
    TargetEuid => "target.euid", ValueClass::Uid, TARGET, true;
    TargetTty => "target.tty", NAME, TARGET, true;
    TargetArgs => "target.args", ValueClass::Args, TARGET, true;
    TargetCmdline => "target.cmdline", CMDLINE, TARGET, true;
    // 4.7 Other process payloads.
    ExitCode => "exit.code", U32, EXIT, true;
    ExitSignal => "exit.signal", U32, EXIT, true;
    CredOldUid => "cred.old.uid", ValueClass::Uid, CRED, false;
    CredOldEuid => "cred.old.euid", ValueClass::Uid, CRED, false;
    CredOldSuid => "cred.old.suid", ValueClass::Uid, CRED, false;
    CredOldFsuid => "cred.old.fsuid", ValueClass::Uid, CRED, false;
    CredOldGid => "cred.old.gid", ValueClass::Gid, CRED, false;
    CredOldEgid => "cred.old.egid", ValueClass::Gid, CRED, false;
    CredOldSgid => "cred.old.sgid", ValueClass::Gid, CRED, false;
    CredOldFsgid => "cred.old.fsgid", ValueClass::Gid, CRED, false;
    CredNewUid => "cred.new.uid", ValueClass::Uid, CRED, false;
    CredNewEuid => "cred.new.euid", ValueClass::Uid, CRED, false;
    CredNewSuid => "cred.new.suid", ValueClass::Uid, CRED, false;
    CredNewFsuid => "cred.new.fsuid", ValueClass::Uid, CRED, false;
    CredNewGid => "cred.new.gid", ValueClass::Gid, CRED, false;
    CredNewEgid => "cred.new.egid", ValueClass::Gid, CRED, false;
    CredNewSgid => "cred.new.sgid", ValueClass::Gid, CRED, false;
    CredNewFsgid => "cred.new.fsgid", ValueClass::Gid, CRED, false;
    CredOldCapsEffective => "cred.old_caps.effective", U64, CRED, true;
    CredOldCapsPermitted => "cred.old_caps.permitted", U64, CRED, true;
    CredOldCapsInheritable => "cred.old_caps.inheritable", U64, CRED, true;
    CredOldCapsAmbient => "cred.old_caps.ambient", U64, CRED, true;
    CredNewCapsEffective => "cred.new_caps.effective", U64, CRED, true;
    CredNewCapsPermitted => "cred.new_caps.permitted", U64, CRED, true;
    CredNewCapsInheritable => "cred.new_caps.inheritable", U64, CRED, true;
    CredNewCapsAmbient => "cred.new_caps.ambient", U64, CRED, true;
    RenameOld => "rename.old", NAME, RENAME, true;
    RenameNew => "rename.new", NAME, RENAME, false;
    MemfdName => "memfd.name", NAME, MEMFD, false;
    MemfdId => "memfd.id", ValueClass::FileId, MEMFD, true;
    // 4.8 File payloads.
    FilePath => "file.path", ValueClass::Path, FILE_KINDS, false;
    FileId => "file.id", ValueClass::FileId, FILE_KINDS, true;
    FileFrom => "file.from", ValueClass::Path, RENAME_TO, false;
    FileMode => "file.mode", U32, FILE_META, true;
    FileOwner => "file.owner", ValueClass::Uid, FILE_META, true;
    FileGroup => "file.group", ValueClass::Gid, FILE_META, true;
    FileSize => "file.size", U64, FILE_META, true;
    // 4.9 Network payloads.
    NetProtocol => "net.protocol", ValueClass::Enum(EnumDomain::Protocol), CONN, false;
    NetDirection => "net.direction", ValueClass::Enum(EnumDomain::Direction), CONN, true;
    NetLocalIp => "net.local.ip", ValueClass::Ip, CONN, true;
    NetLocalPort => "net.local.port", ValueClass::Port, CONN, true;
    NetRemoteIp => "net.remote.ip", ValueClass::Ip, CONN, true;
    NetRemotePort => "net.remote.port", ValueClass::Port, CONN, true;
    NetRemoteIoc => "net.remote.ioc", ValueClass::Bool, CONN_START, true;
    NetRawFamily => "net.raw.family", ValueClass::Enum(EnumDomain::SocketFamily), RAW, false;
    NetRawProtocol => "net.raw.protocol", U16, RAW, false;
    NetPromiscInterface => "net.promisc.interface", NAME, PROMISC, false;
    NetPromiscEnabled => "net.promisc.enabled", ValueClass::Bool, PROMISC, false;
    // 4.10 Auth payloads.
    AuthService => "auth.service", ValueClass::Enum(EnumDomain::AuthService), AUTH, false;
    AuthOutcome => "auth.outcome", ValueClass::Enum(EnumDomain::Outcome), AUTH, false;
    AuthUserId => "auth.user.id", ValueClass::Uid, AUTH, true;
    AuthUserName => "auth.user.name", NAME, AUTH, true;
    AuthTargetUserId => "auth.target_user.id", ValueClass::Uid, AUTH, true;
    AuthTargetUserName => "auth.target_user.name", NAME, AUTH, true;
    AuthSource => "auth.source", ValueClass::Ip, AUTH, true;
    AuthSession => "auth.session", NAME, AUTH, true;
    AuthTty => "auth.tty", NAME, AUTH, true;
    // 4.11 Kernel payloads.
    KernelModuleName => "kernel.module.name", NAME, MODULE, false;
    KernelModulePath => "kernel.module.path", ValueClass::Path, MODULE, true;
    KernelModuleId => "kernel.module.id", ValueClass::FileId, MODULE, true;
    KernelBpfProgType => "kernel.bpf.prog_type", NAME, BPF, true;
    KernelBpfName => "kernel.bpf.name", NAME, BPF, true;
    KernelBpfProgId => "kernel.bpf.prog_id", U32, BPF, true;
    KernelKexecPath => "kernel.kexec.path", ValueClass::Path, KEXEC, true;
    KernelKexecId => "kernel.kexec.id", ValueClass::FileId, KEXEC, true;
    KernelMountSource => "kernel.mount.source", ENV, MOUNT, true;
    KernelMountTarget => "kernel.mount.target", ValueClass::Path, MOUNT, false;
    KernelMountFsType => "kernel.mount.fs_type", NAME, MOUNT, true;
}

/// The reserved fields of RULES.md 4.13 with the task each arrives with.
/// Until then a rule naming one is rejected (R019).
pub const RESERVED_FIELDS: &[(&str, &str)] = &[
    ("process.provenance", "P3.6.2"),
    ("process.parent.provenance", "P3.6.2"),
    ("process.ancestors.provenance", "P3.6.2"),
    ("target.provenance", "P3.6.2"),
    ("process.exe_sha256", "P3.3.1"),
    ("process.cmdline_signals", "P3.6.3"),
    ("process.first_seen.parent_child", "P3.6.1"),
    ("net.first_seen.remote", "P3.6.1"),
    ("auth.first_seen.source", "P3.6.1"),
    ("auth.first_seen.sudo", "P3.6.1"),
    ("process.login_user.id", "P2.4.2"),
    ("process.login_user.name", "P2.4.2"),
    ("process.pkg_transaction", "P3.4.3"),
    ("process.risk_score", "P6.6.1"),
    ("file.timestomp", "P3.4.1"),
    ("file.has_caps", "P3.5.3"),
    ("net.remote.domain", "P6.7.2"),
];

/// The task a reserved field arrives with, if `name` is one.
pub(crate) fn reserved(name: &str) -> Option<&'static str> {
    RESERVED_FIELDS
        .iter()
        .find(|(field, _)| *field == name)
        .map(|(_, task)| *task)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn names_are_unique_and_found() {
        let names: HashSet<_> = Field::ALL.iter().map(|f| f.name()).collect();
        assert_eq!(names.len(), Field::ALL.len());
        for &field in Field::ALL {
            assert_eq!(Field::from_name(field.name()), Some(field));
            assert!(!field.kinds().is_empty(), "{}", field.name());
            assert!(reserved(field.name()).is_none(), "{}", field.name());
        }
        assert_eq!(Field::from_name("process"), None);
        assert_eq!(Field::from_name("process.ancestors.key"), None);
        assert_eq!(reserved("file.timestomp"), Some("P3.4.1"));
    }

    #[test]
    fn rule_kinds_are_all_kinds_but_alerts() {
        assert_eq!(RULE_KINDS.len() + 1, EventKind::ALL.len());
        assert!(!RULE_KINDS.contains(EventKind::AlertRaise));
    }

    #[test]
    fn classes_follow_the_spec() {
        assert!(ValueClass::Text(256).by_allowed());
        assert!(!ValueClass::Text(257).by_allowed());
        assert!(!ValueClass::Path.by_allowed());
        assert!(ValueClass::Bool.by_allowed());
        assert!(!ValueClass::Bool.ref_allowed());
        assert!(ValueClass::Port.same_class(ValueClass::Int(IntWidth::U64)));
        assert!(!ValueClass::Uid.same_class(ValueClass::Gid));
        assert!(
            !ValueClass::Enum(EnumDomain::Direction)
                .same_class(ValueClass::Enum(EnumDomain::Outcome))
        );
    }
}
