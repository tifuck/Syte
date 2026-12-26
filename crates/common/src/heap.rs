//! Size estimates of events in memory, for byte bounds on queues.
//!
//! [`SensorEvent::size_estimate`](crate::SensorEvent::size_estimate) (and
//! `Event::size_estimate` for a stamped event) is the inline size of the
//! event plus the heap it owns, summed by [`HeapSize`]
//! over its fields. The rules:
//!
//! - A [`Text`](crate::Text) owns exactly its bytes (a boxed `str` or byte
//!   slice of its length; none when empty).
//! - A [`List`](crate::List) or [`Argv`](crate::Argv) owns its vector's
//!   capacity times the item size, plus what each item owns.
//! - An `Option` owns what its value owns. A `Copy` type owns nothing: it
//!   cannot hold a `Box` or a `Vec` (`copy_types!` checks that it is
//!   `Copy`).
//! - A `Box` owns its value's inline size plus what the value owns.
//! - An `Arc` is counted in full at every place that holds it: the
//!   allocation (two reference counts and the value) plus what the value
//!   owns. A process snapshot is shared by many events of one process, so
//!   this overestimates under normal load, by up to the snapshot's size
//!   per event; counting it once would underestimate when a hostile
//!   process makes every event carry a snapshot of its own.
//! - Allocator overhead (headers, size classes, free memory the allocator
//!   keeps) is not included. It is largest for many tiny allocations: an
//!   argument of one byte is estimated at its 32-byte slot plus 1 byte,
//!   and glibc's smallest chunk is 32 bytes, so a command line of 256
//!   one-byte arguments takes about twice its estimate.
//!
//! The estimate allocates nothing, visits each field and list item once
//! (the limits bound how many there are) and saturates instead of
//! overflowing.
//!
//! Every struct is summed through an exhaustive destructuring pattern
//! (`let Self { a, b: _ } = self;`), so a field added to a payload does not
//! compile until its impl says what the field owns. A field bound to `_`
//! is one whose type owns no heap; changing that field's type needs the
//! impl to be read again.

use std::sync::Arc;

use crate::{
    Alert, AuthEvent, BinaryProvenance, BpfLoad, Connection, Container, CredChange, DedupeKey,
    Event, EventKey, Evidence, Exec, ExecEnv, Exit, FileEvent, FileEvidence, FileRename, Fork,
    Ident, KernelModule, KexecLoad, KeyPart, MemfdCreate, Mount, ProcessAccess, ProcessEvidence,
    ProcessRef, ProcessSnapshot, Promisc, RawSocket, Rename, SensitiveRead, SensorEvent,
    TechniqueId, User,
};

/// The heap memory a value owns, in bytes, by the rules in the module
/// docs. Its inline size is not included: the owner counts that.
pub(crate) trait HeapSize {
    /// The bytes this value keeps allocated on the heap.
    fn heap_size(&self) -> usize;
}

/// The sum of `parts`, saturating at `usize::MAX`.
pub(crate) fn total<const N: usize>(parts: [usize; N]) -> usize {
    parts.into_iter().fold(0, usize::saturating_add)
}

impl<T: HeapSize> HeapSize for Option<T> {
    fn heap_size(&self) -> usize {
        self.as_ref().map_or(0, HeapSize::heap_size)
    }
}

impl<T: HeapSize> HeapSize for Box<T> {
    fn heap_size(&self) -> usize {
        size_of::<T>().saturating_add(T::heap_size(self))
    }
}

impl<T: HeapSize> HeapSize for Arc<T> {
    fn heap_size(&self) -> usize {
        // The allocation holds the strong and weak counts and the value.
        let allocation = 2 * size_of::<usize>() + size_of::<T>();
        allocation.saturating_add(T::heap_size(self))
    }
}

/// Implements [`HeapSize`] as zero for types that are `Copy`, which a
/// compile-time check enforces: a `Copy` type cannot own heap memory.
macro_rules! copy_types {
    ($($ty:ty),+ $(,)?) => {
        $(
            const _: () = {
                const fn is_copy<T: Copy>() {}
                is_copy::<$ty>();
            };

            impl HeapSize for $ty {
                fn heap_size(&self) -> usize {
                    0
                }
            }
        )+
    };
}

copy_types!(
    Fork,
    Exit,
    CredChange,
    ProcessAccess,
    RawSocket,
    TechniqueId,
    EventKey
);

impl HeapSize for SensorEvent {
    fn heap_size(&self) -> usize {
        let Self {
            ts_mono_ns: _,
            ts_wall: _,
            proc,
            payload,
        } = self;
        total([proc.heap_size(), payload.heap_size()])
    }
}

impl HeapSize for Event {
    fn heap_size(&self) -> usize {
        let Self {
            event_id: _,
            boot_id: _,
            host_id: _,
            ts_mono_ns: _,
            ts_wall: _,
            proc,
            payload,
        } = self;
        total([proc.heap_size(), payload.heap_size()])
    }
}

impl HeapSize for ProcessRef {
    fn heap_size(&self) -> usize {
        let Self { key: _, snapshot } = self;
        snapshot.heap_size()
    }
}

impl HeapSize for ProcessSnapshot {
    fn heap_size(&self) -> usize {
        let Self {
            parent: _,
            name,
            exe,
            exe_id: _,
            creds: _,
            session_id: _,
            tty,
            has_tty: _,
            login_ip: _,
            cgroup_id: _,
            container,
        } = self;
        total([
            name.heap_size(),
            exe.heap_size(),
            tty.heap_size(),
            container.heap_size(),
        ])
    }
}

impl HeapSize for Container {
    fn heap_size(&self) -> usize {
        let Self { id, runtime } = self;
        total([id.heap_size(), runtime.heap_size()])
    }
}

impl HeapSize for Exec {
    fn heap_size(&self) -> usize {
        let Self {
            argv,
            requested_path,
            cwd,
            env,
            stdio: _,
            fileless: _,
            caps: _,
        } = self;
        total([
            argv.heap_size(),
            requested_path.heap_size(),
            cwd.heap_size(),
            env.heap_size(),
        ])
    }
}

impl HeapSize for ExecEnv {
    fn heap_size(&self) -> usize {
        let Self {
            ld_preload,
            ld_library_path,
            path,
        } = self;
        total([
            ld_preload.heap_size(),
            ld_library_path.heap_size(),
            path.heap_size(),
        ])
    }
}

impl HeapSize for Rename {
    fn heap_size(&self) -> usize {
        let Self { old, new } = self;
        total([old.heap_size(), new.heap_size()])
    }
}

impl HeapSize for MemfdCreate {
    fn heap_size(&self) -> usize {
        let Self { name, id: _ } = self;
        name.heap_size()
    }
}

impl HeapSize for FileEvent {
    fn heap_size(&self) -> usize {
        let Self {
            path,
            id: _,
            meta: _,
        } = self;
        path.heap_size()
    }
}

impl HeapSize for FileRename {
    fn heap_size(&self) -> usize {
        let Self {
            path,
            id: _,
            from,
            meta: _,
        } = self;
        total([path.heap_size(), from.heap_size()])
    }
}

impl HeapSize for SensitiveRead {
    fn heap_size(&self) -> usize {
        let Self {
            path,
            id: _,
            target: _,
        } = self;
        path.heap_size()
    }
}

impl HeapSize for Connection {
    fn heap_size(&self) -> usize {
        let Self {
            protocol,
            direction: _,
            local: _,
            remote: _,
        } = self;
        protocol.heap_size()
    }
}

impl HeapSize for Promisc {
    fn heap_size(&self) -> usize {
        let Self {
            interface,
            enabled: _,
        } = self;
        interface.heap_size()
    }
}

impl HeapSize for AuthEvent {
    fn heap_size(&self) -> usize {
        let Self {
            service,
            outcome: _,
            user,
            target_user,
            source: _,
            session,
            tty,
        } = self;
        total([
            service.heap_size(),
            user.heap_size(),
            target_user.heap_size(),
            session.heap_size(),
            tty.heap_size(),
        ])
    }
}

impl HeapSize for User {
    fn heap_size(&self) -> usize {
        let Self { id: _, name } = self;
        name.heap_size()
    }
}

impl HeapSize for KernelModule {
    fn heap_size(&self) -> usize {
        let Self { name, path, id: _ } = self;
        total([name.heap_size(), path.heap_size()])
    }
}

impl HeapSize for BpfLoad {
    fn heap_size(&self) -> usize {
        let Self {
            prog_type,
            name,
            prog_id: _,
        } = self;
        total([prog_type.heap_size(), name.heap_size()])
    }
}

impl HeapSize for KexecLoad {
    fn heap_size(&self) -> usize {
        let Self { path, id: _ } = self;
        path.heap_size()
    }
}

impl HeapSize for Mount {
    fn heap_size(&self) -> usize {
        let Self {
            source,
            target,
            fs_type,
        } = self;
        total([source.heap_size(), target.heap_size(), fs_type.heap_size()])
    }
}

impl HeapSize for Alert {
    fn heap_size(&self) -> usize {
        let Self {
            rule_id,
            title,
            category: _,
            severity: _,
            confidence: _,
            attack,
            count: _,
            evidence,
        } = self;
        total([
            rule_id.heap_size(),
            title.heap_size(),
            attack.heap_size(),
            evidence.heap_size(),
        ])
    }
}

impl HeapSize for Evidence {
    fn heap_size(&self) -> usize {
        let Self {
            events,
            processes,
            user,
            login_ip: _,
            files,
            connections,
            target,
            first_seen: _,
            last_seen: _,
            dedupe,
        } = self;
        total([
            events.heap_size(),
            processes.heap_size(),
            user.heap_size(),
            files.heap_size(),
            connections.heap_size(),
            target.heap_size(),
            dedupe.heap_size(),
        ])
    }
}

impl HeapSize for DedupeKey {
    fn heap_size(&self) -> usize {
        let Self { process: _, object } = self;
        object.heap_size()
    }
}

impl HeapSize for KeyPart {
    fn heap_size(&self) -> usize {
        let Self { field, value } = self;
        total([field.heap_size(), value.heap_size()])
    }
}

impl HeapSize for Ident {
    fn heap_size(&self) -> usize {
        // A boxed `str` of exactly the name.
        self.as_str().len()
    }
}

impl HeapSize for ProcessEvidence {
    fn heap_size(&self) -> usize {
        let Self {
            key: _,
            snapshot,
            argv,
            provenance,
        } = self;
        total([
            snapshot.heap_size(),
            argv.heap_size(),
            provenance.heap_size(),
        ])
    }
}

impl HeapSize for BinaryProvenance {
    fn heap_size(&self) -> usize {
        let Self { label: _, package } = self;
        package.heap_size()
    }
}

impl HeapSize for FileEvidence {
    fn heap_size(&self) -> usize {
        let Self {
            path,
            id: _,
            sha256: _,
        } = self;
        path.heap_size()
    }
}

// `EventPayload` (one arm per kind, from the `payloads!` table), the open
// enums (`open_enum!`) and `OtherName` are implemented in
// `payload/mod.rs`; `Text`, `List` and `Argv` in `bounded.rs`.

#[cfg(test)]
mod tests;
