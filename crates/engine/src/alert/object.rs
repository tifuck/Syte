//! The dedupe object of an event (RULES.md 8.3).

use std::fmt::Display;

use antimalware_common::limits::ALERT_KEY_PARTS_MAX;
use antimalware_common::{
    Event, EventPayload, FileId, Ident, KeyPart, List, PathText, ProcessRef, Text,
};

/// A dedupe object part: `field` (a RULES.md section 4 name) with `value`
/// in the canonical text form [`KeyPart`] describes. `None` if `field` is
/// not a valid name (1 to 64 bytes of lowercase ASCII letters, digits, `.`,
/// `_` and `-`).
///
/// The evaluator (P3.1.4) builds a threshold rule's `by` values with it.
pub fn key_part(field: &str, value: &[u8]) -> Option<KeyPart> {
    Some(KeyPart {
        field: Ident::new(field).ok()?,
        value: PathText::from_bytes(value),
    })
}

/// A part from a field name of this module and a value already in text
/// form. The names here are constants a test checks against the field
/// table, so `None` does not happen.
fn part(field: &str, value: PathText) -> Option<KeyPart> {
    Some(KeyPart {
        field: Ident::new(field).ok()?,
        value,
    })
}

/// A part whose value is the `Display` form of a typed value (ids,
/// numbers, addresses, enum names).
fn shown(field: &str, value: impl Display) -> Option<KeyPart> {
    part(field, PathText::from(value.to_string().as_str()))
}

/// A part whose value is a text field, keeping its truncation flag: two
/// values cut at the same bytes compare equal only if both were cut.
fn text<const MAX: usize>(field: &str, value: &Text<MAX>) -> Option<KeyPart> {
    let value = if value.is_truncated() {
        PathText::from_partial_bytes(value.as_bytes())
    } else {
        PathText::from_bytes(value.as_bytes())
    };
    part(field, value)
}

/// `file.id`, else `file.path`.
fn file(id: Option<FileId>, path: &PathText) -> Option<KeyPart> {
    match id {
        Some(id) => shown("file.id", id),
        None => text("file.path", path),
    }
}

/// `process.exe_id`, else `process.exe`, from the snapshot.
fn exe(proc: Option<&ProcessRef>) -> Option<KeyPart> {
    let snapshot = proc?.snapshot.as_deref()?;
    match (snapshot.exe_id, &snapshot.exe) {
        (Some(id), _) => shown("process.exe_id", id),
        (None, Some(path)) => text("process.exe", path),
        (None, None) => None,
    }
}

/// The object RULES.md 8.3 names for the event's kind; an absent part is
/// left out. IP addresses are in canonical form (an IPv4-mapped IPv6
/// address as IPv4, RULES.md 5.7).
pub(crate) fn object_of(event: &Event) -> List<KeyPart, ALERT_KEY_PARTS_MAX> {
    let parts: [Option<KeyPart>; 2] = match &event.payload {
        EventPayload::ProcessExec(_) => [exe(event.proc.as_ref()), None],
        EventPayload::ProcessPtrace(access) | EventPayload::ProcessVmWrite(access) => {
            [shown("target.key", access.target), None]
        }
        EventPayload::ProcessCredChange(change) => [shown("cred.new.euid", change.new.euid), None],
        EventPayload::ProcessRename(rename) => [text("rename.new", &rename.new), None],
        EventPayload::ProcessMemfdCreate(memfd) => [text("memfd.name", &memfd.name), None],
        EventPayload::ProcessFork(_)
        | EventPayload::ProcessExit(_)
        | EventPayload::AlertRaise(_) => [None, None],
        EventPayload::FileCreate(f)
        | EventPayload::FileWriteClose(f)
        | EventPayload::FileDelete(f)
        | EventPayload::FileAttrChange(f) => [file(f.id, &f.path), None],
        EventPayload::FileRenameTo(f) => [file(f.id, &f.path), None],
        EventPayload::FileSensitiveRead(f) => [file(f.id, &f.path), None],
        EventPayload::NetConnect(c) | EventPayload::NetAccept(c) | EventPayload::NetClose(c) => {
            match c.remote {
                Some(remote) => [
                    shown("net.remote.ip", remote.ip().to_canonical()),
                    shown("net.remote.port", remote.port()),
                ],
                None => [None, None],
            }
        }
        EventPayload::NetListen(c) => [
            c.local
                .and_then(|local| shown("net.local.port", local.port())),
            None,
        ],
        EventPayload::NetRawSocket(raw) => [
            shown("net.raw.family", raw.family),
            shown("net.raw.protocol", raw.protocol),
        ],
        EventPayload::NetPromisc(promisc) => {
            [text("net.promisc.interface", &promisc.interface), None]
        }
        EventPayload::AuthLogin(auth)
        | EventPayload::AuthSudo(auth)
        | EventPayload::AuthSu(auth) => [
            auth.source
                .and_then(|source| shown("auth.source", source.to_canonical())),
            auth.user
                .as_ref()
                .and_then(|user| user.name.as_ref())
                .and_then(|name| text("auth.user.name", name)),
        ],
        EventPayload::KernelModuleLoad(module) | EventPayload::KernelModuleUnload(module) => {
            [text("kernel.module.name", &module.name), None]
        }
        EventPayload::KernelBpfLoad(bpf) => [
            match (&bpf.name, &bpf.prog_type) {
                (Some(name), _) => text("kernel.bpf.name", name),
                (None, Some(prog_type)) => text("kernel.bpf.prog_type", prog_type),
                (None, None) => None,
            },
            None,
        ],
        EventPayload::KernelKexecLoad(kexec) => [
            match (kexec.id, &kexec.path) {
                (Some(id), _) => shown("kernel.kexec.id", id),
                (None, Some(path)) => text("kernel.kexec.path", path),
                (None, None) => None,
            },
            None,
        ],
        EventPayload::KernelMount(mount) => [text("kernel.mount.target", &mount.target), None],
    };
    List::from_items(parts.into_iter().flatten())
}

/// The object of a scanned file: `file.id`, else `file.path`.
pub(crate) fn file_object(
    id: Option<FileId>,
    path: &PathText,
) -> List<KeyPart, ALERT_KEY_PARTS_MAX> {
    List::from_items(file(id, path))
}
