//! Typed field reads for one stamped event (RULES.md 4–6).

use std::borrow::Cow;
use std::net::IpAddr;
use std::sync::Arc;

use syte_common::{
    Argv, Event, EventPayload as P, Exec, FileId, FileMeta, MonoTime, PathText, ProcessEvidence,
    ProcessKey, Text,
};

use super::fields::RULE_KINDS;
use super::{EnumValue, Field};
use crate::ioc::IocSet;
use crate::process_tree::{Process, ProcessTree};

/// One present field value. As for [`super::Values`], a field's class
/// distinguishes integer widths, ports and POSIX ids, and paths from text.
#[derive(Debug, PartialEq, Eq)]
pub enum FieldValue<'a> {
    /// Exact kept bytes. Only a joined command line needs its own buffer.
    Text {
        /// Not necessarily UTF-8.
        bytes: Cow<'a, [u8]>,
        /// The bytes are only a prefix of the original value.
        truncated: bool,
    },
    /// Even an empty list is present. Each argument and the list itself
    /// have separate truncation flags (RULES.md 5.8).
    Args(&'a Argv),
    /// An unsigned integer, port, uid or gid.
    Int(u64),
    /// A boolean.
    Bool(bool),
    /// A value in the field's enum domain.
    Enum(EnumValue),
    /// An address without a scope id, with mapped IPv4 normalized.
    Ip(IpAddr),
    /// Opaque file identity.
    FileId(FileId),
    /// Full process identity, not just the pid.
    ProcKey(ProcessKey),
}

use EnumValue as E;
use Field as F;
use FieldValue as V;

fn text<const N: usize>(value: &Text<N>) -> FieldValue<'_> {
    V::Text {
        bytes: Cow::Borrowed(value.as_bytes()),
        truncated: value.is_truncated(),
    }
}

pub(super) fn cmdline(argv: &Argv) -> FieldValue<'_> {
    let args = argv.args();
    // Argv's byte budget excludes separators. Keep all the bytes, even
    // when adding the spaces takes the result past that budget.
    let len = args.iter().map(Text::len).sum::<usize>() + args.len().saturating_sub(1);
    let mut bytes = Vec::with_capacity(len);
    for (i, arg) in args.iter().enumerate() {
        if i != 0 {
            bytes.push(b' ');
        }
        bytes.extend_from_slice(arg.as_bytes());
    }
    V::Text {
        bytes: Cow::Owned(bytes),
        truncated: argv.is_truncated(),
    }
}

/// A rule input borrowing the event and the tree after [`ProcessTree::observe`].
/// Only validated [`super::Field`]s are readable. Reserved names are parser
/// errors (R019), never absent values that could satisfy `exists: false`.
#[derive(Clone, Copy)]
pub struct EventFields<'a> {
    event: &'a Event,
    tree: &'a ProcessTree,
    remote_ioc: Option<bool>,
    first_seen_exe: Option<bool>,
}

impl<'a> EventFields<'a> {
    /// Reject non-rule events (`alert.raise`) before reading any fields.
    /// `net.remote.ioc` is absent: only [`super::CompiledRules`] has the
    /// IOC set of its generation. So is `process.first_seen.exe`, which its
    /// caller supplies.
    pub fn new(event: &'a Event, tree: &'a ProcessTree) -> Option<Self> {
        RULE_KINDS.contains(event.kind()).then_some(Self {
            event,
            tree,
            remote_ioc: None,
            first_seen_exe: None,
        })
    }

    /// Set `process.first_seen.exe`; `None` leaves it absent.
    pub(super) fn with_first_seen_exe(self, first_seen_exe: Option<bool>) -> Self {
        Self {
            first_seen_exe,
            ..self
        }
    }

    /// Bind a live peer check for this event only. A gap leaves it absent.
    pub(super) fn with_remote_ioc(self, remote_ioc: Option<bool>) -> Self {
        Self { remote_ioc, ..self }
    }

    /// Look the remote address up in `ioc` for `net.remote.ioc`. An
    /// unlisted address is false; without an address the field stays absent.
    /// Also report whether the lookup used a valid peer. This does not
    /// change the field value for a malformed endpoint.
    pub(super) fn with_ioc(mut self, ioc: &IocSet) -> (Self, bool) {
        let remote = match &self.event.payload {
            P::NetConnect(c) | P::NetAccept(c) => c.remote,
            _ => None,
        };
        let Some(addr) = remote else {
            return (self, false);
        };
        self.remote_ioc = Some(ioc.lookup_ip(addr.ip()).is_some());
        let ip = addr.ip().to_canonical();
        let valid = addr.port() != 0 && !ip.is_unspecified() && !ip.is_multicast();
        (self, valid)
    }

    /// One candidate per ancestor (nearest first), otherwise one candidate.
    /// `None` means absent, including missing data on an individual ancestor
    /// or an unknown chain. Test all operators of one entry on one candidate;
    /// start a fresh walk for each independent entry (RULES.md 6.3).
    pub fn values(self, field: Field) -> impl Iterator<Item = Option<FieldValue<'a>>> {
        let at = self.event.ts_mono_ns;
        let mut chain = self
            .event
            .proc
            .iter()
            .flat_map(move |p| self.tree.ancestors_at(p.key, at));
        let (first, rest) = match field {
            F::AncestorsPid
            | F::AncestorsName
            | F::AncestorsExe
            | F::AncestorsExeId
            | F::AncestorsUid
            | F::AncestorsEuid
            | F::AncestorsTty
            | F::AncestorsArgs
            | F::AncestorsCmdline => (chain.next(), Some(chain)),
            F::ProcessParentKey
            | F::ParentPid
            | F::ParentName
            | F::ParentExe
            | F::ParentExeId
            | F::ParentUid
            | F::ParentEuid
            | F::ParentTty
            | F::ParentArgs
            | F::ParentCmdline => (chain.next(), None),
            F::TargetName
            | F::TargetExe
            | F::TargetExeId
            | F::TargetUid
            | F::TargetEuid
            | F::TargetTty
            | F::TargetArgs
            | F::TargetCmdline => (
                self.target().and_then(|key| self.tree.get_at(key, at)),
                None,
            ),
            _ => (None, None),
        };
        std::iter::once(first)
            .chain(rest.into_iter().flatten().map(Some))
            .map(move |record| self.value(field, record))
    }

    fn actor_exec(self) -> Option<&'a Exec> {
        match &self.event.payload {
            P::ProcessExec(image) => Some(image),
            _ => self
                .tree
                .get_at(self.event.proc.as_ref()?.key, self.event.ts_mono_ns)?
                .exec_at(self.event.ts_mono_ns),
        }
    }

    /// Build once per matching event. Keep the tree's one extra ancestor
    /// so the alert builder can flag truncation after including the actor.
    pub(super) fn lineage(self) -> Vec<ProcessEvidence> {
        let Some(actor) = &self.event.proc else {
            return Vec::new();
        };
        let mut chain = vec![ProcessEvidence {
            key: actor.key,
            snapshot: actor.snapshot.clone(),
            argv: self.actor_exec().map(|image| image.argv.clone()),
            provenance: None,
        }];
        let session = actor.snapshot.as_ref().and_then(|s| s.session_id);
        if session != Some(actor.key.pid()) {
            let at = self.event.ts_mono_ns;
            for parent in self.tree.ancestors_at(actor.key, at) {
                chain.push(relative_evidence(parent, at));
                if session == Some(parent.key.pid()) {
                    break;
                }
            }
        }
        chain.reverse();
        chain
    }

    pub(super) fn target_evidence(self) -> Option<ProcessEvidence> {
        // Fork children are evidence, not a source for target.* conditions.
        let key = match &self.event.payload {
            P::ProcessFork(fork) => fork.child,
            _ => self.target()?,
        };
        let at = self.event.ts_mono_ns;
        // Without a retained image the builder still cites the payload key.
        self.tree.get_at(key, at).map(|p| relative_evidence(p, at))
    }

    fn target(self) -> Option<ProcessKey> {
        match &self.event.payload {
            P::ProcessPtrace(p) | P::ProcessVmWrite(p) => Some(p.target),
            P::FileSensitiveRead(f) => f.target,
            _ => None,
        }
    }

    fn file(self) -> Option<(&'a PathText, Option<FileId>, Option<&'a FileMeta>)> {
        match &self.event.payload {
            P::FileCreate(f) | P::FileWriteClose(f) | P::FileDelete(f) | P::FileAttrChange(f) => {
                Some((&f.path, f.id, f.meta.as_ref()))
            }
            P::FileRenameTo(f) => Some((&f.path, f.id, f.meta.as_ref())),
            P::FileSensitiveRead(f) => Some((&f.path, f.id, None)),
            _ => None,
        }
    }

    fn value(self, field: F, record: Option<&'a Process>) -> Option<FieldValue<'a>> {
        // A field on a different payload kind is absent. Keep the match
        // over Field itself exhaustive: a new field must get a source.
        macro_rules! payload {
            ($($kind:ident)|+) => {
                match &self.event.payload {
                    $(P::$kind(value))|+ => value,
                    _ => return None,
                }
            };
        }

        let actor = self.event.proc.as_ref();
        let snapshot = actor.and_then(|p| p.snapshot.as_deref());
        let exec = || self.actor_exec();
        let relative = record.and_then(|p| p.snapshot_at(self.event.ts_mono_ns));
        let image = record.and_then(|p| p.exec_at(self.event.ts_mono_ns));
        let connection = || match &self.event.payload {
            P::NetConnect(c) | P::NetAccept(c) | P::NetListen(c) | P::NetClose(c) => Some(c),
            _ => None,
        };
        let peer = || match &self.event.payload {
            P::NetConnect(c) | P::NetAccept(c) | P::NetClose(c) => Some(c),
            _ => None,
        };
        let auth = || match &self.event.payload {
            P::AuthLogin(a) | P::AuthSudo(a) | P::AuthSu(a) => Some(a),
            _ => None,
        };
        let target_user = || match &self.event.payload {
            P::AuthSudo(a) | P::AuthSu(a) => a.target_user.as_ref(),
            _ => None,
        };
        let change = || match &self.event.payload {
            P::ProcessCredChange(c) => Some(c),
            _ => None,
        };

        Some(match field {
            F::EventKind => V::Enum(E::Kind(self.event.kind())),
            F::ProcessKey => V::ProcKey(actor?.key),
            F::ProcessPid => V::Int(actor?.key.pid().into()),
            F::ProcessName => text(snapshot?.name.as_ref()?),
            F::ProcessExe => text(snapshot?.exe.as_ref()?),
            F::ProcessExeId => V::FileId(snapshot?.exe_id?),
            F::ProcessUid => V::Int(snapshot?.creds?.uid.uid()?.into()),
            F::ProcessEuid => V::Int(snapshot?.creds?.euid.uid()?.into()),
            F::ProcessSuid => V::Int(snapshot?.creds?.suid.uid()?.into()),
            F::ProcessFsuid => V::Int(snapshot?.creds?.fsuid.uid()?.into()),
            F::ProcessGid => V::Int(snapshot?.creds?.gid.gid()?.into()),
            F::ProcessEgid => V::Int(snapshot?.creds?.egid.gid()?.into()),
            F::ProcessSgid => V::Int(snapshot?.creds?.sgid.gid()?.into()),
            F::ProcessFsgid => V::Int(snapshot?.creds?.fsgid.gid()?.into()),
            F::ProcessSessionId => V::Int(snapshot?.session_id?.into()),
            F::ProcessTty => text(snapshot?.tty.as_ref()?),
            F::ProcessLoginIp => V::Ip(snapshot?.login_ip?.to_canonical()),
            F::ProcessCgroupId => V::Int(snapshot?.cgroup_id?),
            F::ProcessContainerId => text(&snapshot?.container.as_ref()?.id),
            F::ProcessContainerRuntime => text(snapshot?.container.as_ref()?.runtime.as_ref()?),

            F::ProcessArgs => V::Args(&exec()?.argv),
            F::ProcessCmdline => cmdline(&exec()?.argv),
            F::ProcessCwd => text(exec()?.cwd.as_ref()?),
            F::ProcessRequestedPath => text(payload!(ProcessExec).requested_path.as_ref()?),
            F::ProcessEnvLdPreload => text(exec()?.env.as_ref()?.ld_preload.as_ref()?),
            F::ProcessEnvLdLibraryPath => text(exec()?.env.as_ref()?.ld_library_path.as_ref()?),
            F::ProcessEnvPath => text(exec()?.env.as_ref()?.path.as_ref()?),
            F::ProcessStdin => V::Enum(E::Stdio(exec()?.stdio?.stdin)),
            F::ProcessStdout => V::Enum(E::Stdio(exec()?.stdio?.stdout)),
            F::ProcessStderr => V::Enum(E::Stdio(exec()?.stdio?.stderr)),
            F::ProcessFileless => V::Enum(E::Fileless(exec()?.fileless?)),
            F::ProcessCapsEffective => V::Int(exec()?.caps?.effective),
            F::ProcessCapsPermitted => V::Int(exec()?.caps?.permitted),
            F::ProcessCapsInheritable => V::Int(exec()?.caps?.inheritable),
            F::ProcessCapsAmbient => V::Int(exec()?.caps?.ambient),

            F::ProcessFirstSeenExe => {
                payload!(ProcessExec);
                V::Bool(self.first_seen_exe?)
            }

            // The tree binds links to lifetimes. Never retry a missing
            // creator by key: it could now name a reaper or a reused pid.
            F::ProcessParentKey => V::ProcKey(record?.key),
            F::ParentPid | F::AncestorsPid => V::Int(record?.key.pid().into()),
            F::TargetKey => V::ProcKey(self.target()?),
            F::TargetPid => V::Int(self.target()?.pid().into()),
            F::ParentName | F::AncestorsName | F::TargetName => text(relative?.name.as_ref()?),
            F::ParentExe | F::AncestorsExe | F::TargetExe => text(relative?.exe.as_ref()?),
            F::ParentExeId | F::AncestorsExeId | F::TargetExeId => V::FileId(relative?.exe_id?),
            F::ParentUid | F::AncestorsUid | F::TargetUid => {
                V::Int(relative?.creds?.uid.uid()?.into())
            }
            F::ParentEuid | F::AncestorsEuid | F::TargetEuid => {
                V::Int(relative?.creds?.euid.uid()?.into())
            }
            F::ParentTty | F::AncestorsTty | F::TargetTty => text(relative?.tty.as_ref()?),
            F::ParentArgs | F::AncestorsArgs | F::TargetArgs => V::Args(&image?.argv),
            F::ParentCmdline | F::AncestorsCmdline | F::TargetCmdline => cmdline(&image?.argv),

            F::ExitCode => V::Int(payload!(ProcessExit).code?.into()),
            F::ExitSignal => V::Int(payload!(ProcessExit).signal?.into()),
            F::CredOldUid => V::Int(change()?.old.uid.uid()?.into()),
            F::CredOldEuid => V::Int(change()?.old.euid.uid()?.into()),
            F::CredOldSuid => V::Int(change()?.old.suid.uid()?.into()),
            F::CredOldFsuid => V::Int(change()?.old.fsuid.uid()?.into()),
            F::CredOldGid => V::Int(change()?.old.gid.gid()?.into()),
            F::CredOldEgid => V::Int(change()?.old.egid.gid()?.into()),
            F::CredOldSgid => V::Int(change()?.old.sgid.gid()?.into()),
            F::CredOldFsgid => V::Int(change()?.old.fsgid.gid()?.into()),
            F::CredNewUid => V::Int(change()?.new.uid.uid()?.into()),
            F::CredNewEuid => V::Int(change()?.new.euid.uid()?.into()),
            F::CredNewSuid => V::Int(change()?.new.suid.uid()?.into()),
            F::CredNewFsuid => V::Int(change()?.new.fsuid.uid()?.into()),
            F::CredNewGid => V::Int(change()?.new.gid.gid()?.into()),
            F::CredNewEgid => V::Int(change()?.new.egid.gid()?.into()),
            F::CredNewSgid => V::Int(change()?.new.sgid.gid()?.into()),
            F::CredNewFsgid => V::Int(change()?.new.fsgid.gid()?.into()),
            F::CredOldCapsEffective => V::Int(change()?.old_caps?.effective),
            F::CredOldCapsPermitted => V::Int(change()?.old_caps?.permitted),
            F::CredOldCapsInheritable => V::Int(change()?.old_caps?.inheritable),
            F::CredOldCapsAmbient => V::Int(change()?.old_caps?.ambient),
            F::CredNewCapsEffective => V::Int(change()?.new_caps?.effective),
            F::CredNewCapsPermitted => V::Int(change()?.new_caps?.permitted),
            F::CredNewCapsInheritable => V::Int(change()?.new_caps?.inheritable),
            F::CredNewCapsAmbient => V::Int(change()?.new_caps?.ambient),
            F::RenameOld => text(payload!(ProcessRename).old.as_ref()?),
            F::RenameNew => text(&payload!(ProcessRename).new),
            F::MemfdName => text(&payload!(ProcessMemfdCreate).name),
            F::MemfdId => V::FileId(payload!(ProcessMemfdCreate).id?),

            F::FilePath => text(self.file()?.0),
            F::FileId => V::FileId(self.file()?.1?),
            F::FileFrom => text(&payload!(FileRenameTo).from),
            F::FileMode => V::Int(self.file()?.2?.mode?.into()),
            F::FileOwner => V::Int(self.file()?.2?.owner?.uid()?.into()),
            F::FileGroup => V::Int(self.file()?.2?.group?.gid()?.into()),
            F::FileSize => V::Int(self.file()?.2?.size),

            F::NetProtocol => V::Enum(E::Protocol(connection()?.protocol.clone())),
            F::NetDirection => V::Enum(E::Direction(peer()?.direction?)),
            F::NetLocalIp => V::Ip(connection()?.local?.ip().to_canonical()),
            F::NetLocalPort => V::Int(connection()?.local?.port().into()),
            F::NetRemoteIp => V::Ip(peer()?.remote?.ip().to_canonical()),
            F::NetRemotePort => V::Int(peer()?.remote?.port().into()),
            F::NetRemoteIoc => V::Bool(self.remote_ioc?),
            F::NetRawFamily => V::Enum(E::Family(payload!(NetRawSocket).family)),
            F::NetRawProtocol => V::Int(payload!(NetRawSocket).protocol.into()),
            F::NetPromiscInterface => text(&payload!(NetPromisc).interface),
            F::NetPromiscEnabled => V::Bool(payload!(NetPromisc).enabled),

            F::AuthService => V::Enum(E::Service(auth()?.service.clone())),
            F::AuthOutcome => V::Enum(E::Outcome(auth()?.outcome)),
            F::AuthUserId => V::Int(auth()?.user.as_ref()?.id?.uid()?.into()),
            F::AuthUserName => text(auth()?.user.as_ref()?.name.as_ref()?),
            F::AuthTargetUserId => V::Int(target_user()?.id?.uid()?.into()),
            F::AuthTargetUserName => text(target_user()?.name.as_ref()?),
            F::AuthSource => V::Ip(auth()?.source?.to_canonical()),
            F::AuthSession => text(auth()?.session.as_ref()?),
            F::AuthTty => text(auth()?.tty.as_ref()?),

            F::KernelModuleName => text(&payload!(KernelModuleLoad | KernelModuleUnload).name),
            F::KernelModulePath => text(
                payload!(KernelModuleLoad | KernelModuleUnload)
                    .path
                    .as_ref()?,
            ),
            F::KernelModuleId => V::FileId(payload!(KernelModuleLoad | KernelModuleUnload).id?),
            F::KernelBpfProgType => text(payload!(KernelBpfLoad).prog_type.as_ref()?),
            F::KernelBpfName => text(payload!(KernelBpfLoad).name.as_ref()?),
            F::KernelBpfProgId => V::Int(payload!(KernelBpfLoad).prog_id?.into()),
            F::KernelKexecPath => text(payload!(KernelKexecLoad).path.as_ref()?),
            F::KernelKexecId => V::FileId(payload!(KernelKexecLoad).id?),
            F::KernelMountSource => text(payload!(KernelMount).source.as_ref()?),
            F::KernelMountTarget => text(&payload!(KernelMount).target),
            F::KernelMountFsType => text(payload!(KernelMount).fs_type.as_ref()?),
        })
    }
}

fn relative_evidence(process: &Process, at: MonoTime) -> ProcessEvidence {
    ProcessEvidence {
        key: process.key,
        snapshot: process.snapshot_at(at).cloned().map(Arc::new),
        argv: process.exec_at(at).map(|image| image.argv.clone()),
        provenance: None,
    }
}

#[cfg(test)]
mod tests;
