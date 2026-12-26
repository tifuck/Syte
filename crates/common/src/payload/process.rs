//! Process payloads and the process snapshot every event carries.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::{Argv, EnvText, FileId, GroupId, NameText, PathText, ProcessKey, UserId, wire};

/// The state of a process that every event about it carries, on
/// [`ProcessRef::snapshot`](crate::ProcessRef::snapshot): the per-process
/// fields that are small and that rules on any event need (`process.name`,
/// `process.exe_id`, the user, the login origin, the container).
///
/// The process tree (P1.3.4) keeps more per process: argv, cwd, the exe
/// hash, provenance, capabilities and exit time. Those reach the tree
/// through [`Exec`] and the other process payloads, not through every event,
/// because the variable-size ones (argv up to
/// [`ARGV_MAX_BYTES`](crate::limits::ARGV_MAX_BYTES)) would dominate the
/// size of every file and network event. The start time is in the key.
///
/// A sensor builds one snapshot per process state and shares it between
/// events through an `Arc`, so attaching it costs no copy. For
/// `process.exec` the snapshot shows the process after the exec (the new
/// program); for other kinds, the state when the event happened as far as
/// the sensor knows it.
///
/// Every field is optional: absent means not known. Construct with
/// `ProcessSnapshot { exe: Some(..), ..Default::default() }`.
///
/// Wire form: an object with the fields below; absent fields are omitted,
/// and decoding treats a missing field and `null` alike. Unknown fields are
/// ignored.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessSnapshot {
    /// The parent process.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<ProcessKey>,
    /// The kernel's process name (`comm` on Linux, at most 15 bytes there).
    /// A process can change it (`process.rename`), so it need not match
    /// `exe`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<NameText>,
    /// The path of the executable file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe: Option<PathText>,
    /// The identity of the executable file (`process.exe_id` in rules).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe_id: Option<FileId>,
    /// The POSIX credential set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub creds: Option<Credentials>,
    /// The kernel session id (the session leader's pid on Linux). Not the
    /// login session id of auth events. POSIX-scoped: other platforms leave
    /// it empty.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<u32>,
    /// The controlling terminal name, for example `pts/0`. POSIX-scoped:
    /// other platforms leave it empty.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tty: Option<NameText>,
    /// Whether the process has a controlling terminal; absent when not
    /// known. `tty` alone cannot say this: it is also absent for a
    /// terminal without a known name. POSIX-scoped: other platforms leave
    /// it empty.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_tty: Option<bool>,
    /// The remote address of the login session the process descends from,
    /// for example the SSH client (P2.4.2).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub login_ip: Option<IpAddr>,
    /// The Linux cgroup id (cgroup v2 inode number). Linux-only: other
    /// platforms leave it empty. Wire form: a decimal string.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "wire::opt_decimal_u64"
    )]
    pub cgroup_id: Option<u64>,
    /// The container the process runs in (P2.5.2).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container: Option<Container>,
}

impl ProcessSnapshot {
    /// The account the process acts as, for rules and the response side,
    /// which must not read platform credentials: the effective uid of
    /// [`creds`](ProcessSnapshot::creds) on Linux (and macOS, P9). A
    /// platform without POSIX credentials (Windows, P8, the token user)
    /// adds an optional field and this method reads it; callers do not
    /// change.
    pub fn effective_user(&self) -> Option<UserId> {
        self.creds.map(|creds| creds.euid)
    }
}

/// A POSIX credential set: real, effective, saved and file-system ids.
///
/// POSIX-specific (the file-system ids are Linux-only); platforms without
/// it leave [`ProcessSnapshot::creds`] empty. Read the process user through
/// [`ProcessSnapshot::effective_user`].
///
/// Wire form: `{"uid":..,"euid":..,"suid":..,"fsuid":..,"gid":..,"egid":..,
/// "sgid":..,"fsgid":..}`, each a [`UserId`] or [`GroupId`] string; all
/// fields required.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Credentials {
    /// Real user id.
    pub uid: UserId,
    /// Effective user id: the one permission checks use.
    pub euid: UserId,
    /// Saved user id.
    pub suid: UserId,
    /// File-system user id.
    pub fsuid: UserId,
    /// Real group id.
    pub gid: GroupId,
    /// Effective group id.
    pub egid: GroupId,
    /// Saved group id.
    pub sgid: GroupId,
    /// File-system group id.
    pub fsgid: GroupId,
}

/// Linux capability sets of a process, as bit masks (bit n is capability
/// number n, as in `/proc/<pid>/status`).
///
/// Linux-specific. Wire form: `{"effective":..,"permitted":..,
/// "inheritable":..,"ambient":..}`, each a decimal string (they are `u64`);
/// all fields required.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Capabilities {
    /// Effective set.
    #[serde(with = "wire::decimal_u64")]
    pub effective: u64,
    /// Permitted set.
    #[serde(with = "wire::decimal_u64")]
    pub permitted: u64,
    /// Inheritable set.
    #[serde(with = "wire::decimal_u64")]
    pub inheritable: u64,
    /// Ambient set.
    #[serde(with = "wire::decimal_u64")]
    pub ambient: u64,
}

/// The container a process runs in.
///
/// Wire form: `{"id":<Text>,"runtime":<Text>}`; `runtime` omitted when not
/// known.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Container {
    /// The container id as the runtime reports it.
    pub id: NameText,
    /// The runtime, for example `docker`, `podman` or `containerd`. Free
    /// text: the set of runtimes is open.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime: Option<NameText>,
}

/// Payload of `process.exec`: the exec-only facts. The new program's path,
/// file id, name, parent and credentials are in the event's process
/// snapshot, which shows the process after the exec.
///
/// Wire form: `{"argv":<Argv>,"requested_path":<Text>,"cwd":..,"env":..,
/// "stdio":..,"fileless":..,"caps":..}`; `argv` required, the others
/// omitted when not known.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exec {
    /// The command line, bounded.
    pub argv: Argv,
    /// Unverified filename captured at exec when [`ProcessSnapshot::exe`]
    /// is unavailable. May be relative, a symlink or a script. Never use
    /// this hint to open a file or establish the executable's identity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_path: Option<PathText>,
    /// The working directory.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwd: Option<PathText>,
    /// Selected environment variables; absent when the sensor did not read
    /// the environment.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env: Option<ExecEnv>,
    /// What the standard streams are connected to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdio: Option<Stdio>,
    /// Set when the executable is not a regular file on disk. Fileless
    /// execution is a flag on `process.exec`, not a kind of its own, because
    /// it is an exec with every other exec field and rules on exec must see
    /// it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fileless: Option<Fileless>,
    /// Capability sets after the exec (Linux).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caps: Option<Capabilities>,
}

/// The environment variables of an exec that rules check (library
/// preloading and `PATH` hijacking). Each is absent when not set.
///
/// Linux-scoped: the `LD_` variables are the ELF loader's. Other platforms'
/// loader variables would be new optional fields.
///
/// Wire form: `{"ld_preload":<Text>,"ld_library_path":<Text>,"path":<Text>}`
/// with unset variables omitted (`{}` when none is set).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecEnv {
    /// `LD_PRELOAD`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ld_preload: Option<EnvText>,
    /// `LD_LIBRARY_PATH`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ld_library_path: Option<EnvText>,
    /// `PATH`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<EnvText>,
}

/// What the standard streams of a process are connected to (a shell whose
/// stdin and stdout are network sockets is a reverse shell).
///
/// Wire form: `{"stdin":<kind>,"stdout":<kind>,"stderr":<kind>}`, all
/// required.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Stdio {
    /// File descriptor 0.
    pub stdin: StdioKind,
    /// File descriptor 1.
    pub stdout: StdioKind,
    /// File descriptor 2.
    pub stderr: StdioKind,
}

closed_enum! {
    /// What one standard stream is connected to.
    ///
    /// A socket has three values. A sensor reports `net_socket` or
    /// `unix_socket` only when it knows the socket's address family, and
    /// `socket` otherwise: it never guesses. So `socket` makes no claim
    /// about the family, and a network socket can show as `socket` (in the
    /// startup snapshot, one of another network namespace). A check for any
    /// network socket tests `net_socket` or `socket`.
    ///
    /// Wire form: the lowercase name. Closed set: an unknown name is a
    /// decode error (the set covers every kind of file descriptor through
    /// `other`). [`StdioKind::ALL`] is in declaration order; new values
    /// are added at the end. `net_socket` and `unix_socket` were added
    /// after `socket` (P1.2.5): new values of a closed enum, which readers
    /// built without them skip and count; `socket` keeps its meaning (a
    /// socket), only no longer the most precise value a sensor can give.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    StdioKind {
        /// Not open.
        Closed => "closed",
        /// A terminal.
        Tty => "tty",
        /// A pipe or FIFO.
        Pipe => "pipe",
        /// A socket whose address family the sensor does not report: not
        /// known, or another family than the two below (netlink, packet).
        Socket => "socket",
        /// A regular file.
        File => "file",
        /// Anything else (a device other than a terminal, an anonymous
        /// inode).
        Other => "other",
        /// A network socket: IPv4 or IPv6 (`AF_INET`, `AF_INET6`), the
        /// standard streams of a reverse shell.
        NetSocket => "net_socket",
        /// A unix domain socket (`AF_UNIX`): local IPC, such as a
        /// terminal multiplexer, a container runtime or a service manager.
        UnixSocket => "unix_socket",
    }
}

closed_enum! {
    /// How an executable that is not a regular file on disk was run.
    ///
    /// The values name Linux mechanisms; another platform's mechanism would
    /// be a new value. Wire form: the lowercase name. Closed set: an unknown
    /// name is a decode error.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    Fileless {
        /// The executable is a memory file (`memfd_create`, then
        /// `execveat` or exec of `/proc/self/fd/<n>`).
        Memfd => "memfd",
        /// The executable file was deleted (it has no name left on disk).
        Deleted => "deleted",
    }
}

/// Payload of `process.fork`: the event's process created `child`.
///
/// Wire form: `{"child":<ProcessKey>}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Fork {
    /// The new process.
    pub child: ProcessKey,
}

/// Payload of `process.exit`: how the event's process ended. The exit time
/// is the event's timestamp.
///
/// Wire form: `{"code":<number>}` for a normal exit, `{"signal":<number>}`
/// for a process killed by a signal; a field not known is omitted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Exit {
    /// The exit code of a process that exited on its own.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<u32>,
    /// The signal number that ended the process. POSIX-only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signal: Option<u32>,
}

/// Payload of `process.cred_change`: the event's process changed its
/// credentials or capabilities (`setuid` family, `commit_creds`).
///
/// Wire form: `{"old":<Credentials>,"new":<Credentials>,"old_caps":..,
/// "new_caps":..}`; the capability fields are omitted when not known.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CredChange {
    /// Credentials before the change.
    pub old: Credentials,
    /// Credentials after the change.
    pub new: Credentials,
    /// Capability sets before the change.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_caps: Option<Capabilities>,
    /// Capability sets after the change.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_caps: Option<Capabilities>,
}

/// Payload of `process.rename`: the event's process got a new process name
/// (`prctl(PR_SET_NAME)` or a write to `/proc/<pid>/comm`).
///
/// Wire form: `{"old":<Text>,"new":<Text>}`; `old` omitted when not known.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Rename {
    /// The name before.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old: Option<NameText>,
    /// The name after.
    pub new: NameText,
}

/// Payload of `process.ptrace` and `process.vm_write`: the event's process
/// acted on the memory or execution of `target`.
///
/// Wire form: `{"target":<ProcessKey>}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProcessAccess {
    /// The process acted on.
    pub target: ProcessKey,
}

/// Payload of `process.memfd_create`: the event's process created a memory
/// file.
///
/// Wire form: `{"name":<Text>,"id":<FileId>}`; `id` omitted when not known.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MemfdCreate {
    /// The name given to `memfd_create` (shown as `/memfd:<name>`).
    pub name: NameText,
    /// The memory file's identity; a later exec of it has the same
    /// [`ProcessSnapshot::exe_id`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<FileId>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn creds(uid: u32) -> Credentials {
        Credentials {
            uid: UserId::from_uid(uid),
            euid: UserId::from_uid(uid),
            suid: UserId::from_uid(uid),
            fsuid: UserId::from_uid(uid),
            gid: GroupId::from_gid(uid),
            egid: GroupId::from_gid(uid),
            sgid: GroupId::from_gid(uid),
            fsgid: GroupId::from_gid(uid),
        }
    }

    const CREDS_1000: &str = concat!(
        r#"{"uid":"1000","euid":"1000","suid":"1000","fsuid":"1000","#,
        r#""gid":"1000","egid":"1000","sgid":"1000","fsgid":"1000"}"#
    );

    fn check<T>(value: &T, json: &str)
    where
        T: Serialize + for<'de> Deserialize<'de> + PartialEq + std::fmt::Debug,
    {
        assert_eq!(serde_json::to_string(value).unwrap(), json);
        assert_eq!(&serde_json::from_str::<T>(json).unwrap(), value);
    }

    #[test]
    fn full_snapshot_has_the_pinned_wire_form() {
        let snapshot = ProcessSnapshot {
            parent: Some(ProcessKey::new(1, 5)),
            name: Some(NameText::from("bash")),
            exe: Some(PathText::from("/usr/bin/bash")),
            exe_id: Some(FileId::new(2049, 77)),
            creds: Some(creds(1000)),
            session_id: Some(4000),
            tty: Some(NameText::from("pts/0")),
            has_tty: Some(true),
            login_ip: Some("192.0.2.10".parse().unwrap()),
            cgroup_id: Some(u64::MAX),
            container: Some(Container {
                id: NameText::from("c0ffee"),
                runtime: Some(NameText::from("podman")),
            }),
        };
        let json = [
            r#"{"parent":{"pid":1,"start_ns":"5"},"name":"bash","#,
            r#""exe":"/usr/bin/bash","exe_id":"2049:77","creds":"#,
            CREDS_1000,
            r#","session_id":4000,"tty":"pts/0","has_tty":true,"#,
            r#""login_ip":"192.0.2.10","#,
            r#""cgroup_id":"18446744073709551615","#,
            r#""container":{"id":"c0ffee","runtime":"podman"}}"#,
        ]
        .concat();
        check(&snapshot, &json);
    }

    #[test]
    fn has_tty_keeps_unknown_apart_from_false() {
        let none = ProcessSnapshot {
            has_tty: Some(false),
            ..ProcessSnapshot::default()
        };
        check(&none, r#"{"has_tty":false}"#);
        // A snapshot from a sender without the field: not known.
        let old: ProcessSnapshot = serde_json::from_str(r#"{"tty":"pts/0"}"#).unwrap();
        assert_eq!(old.has_tty, None);
    }

    #[test]
    fn effective_user_is_the_effective_uid() {
        assert_eq!(ProcessSnapshot::default().effective_user(), None);
        let mut ids = creds(1000);
        ids.euid = UserId::from_uid(0);
        let snapshot = ProcessSnapshot {
            creds: Some(ids),
            ..ProcessSnapshot::default()
        };
        assert_eq!(snapshot.effective_user(), Some(UserId::from_uid(0)));
        assert!(snapshot.effective_user().is_some_and(UserId::is_superuser));
    }

    #[test]
    fn empty_snapshot_omits_every_field() {
        check(&ProcessSnapshot::default(), "{}");
        let nulls = concat!(
            r#"{"parent":null,"name":null,"exe":null,"exe_id":null,"creds":null,"#,
            r#""session_id":null,"tty":null,"has_tty":null,"login_ip":null,"cgroup_id":null,"#,
            r#""container":null,"future":1}"#
        );
        assert_eq!(
            serde_json::from_str::<ProcessSnapshot>(nulls).unwrap(),
            ProcessSnapshot::default()
        );
    }

    #[test]
    fn requested_path_is_bounded_on_input() {
        let path = "x".repeat(crate::limits::PATH_MAX_BYTES + 1);
        let exec: Exec = serde_json::from_value(serde_json::json!({
            "argv": [], "requested_path": path
        }))
        .unwrap();
        let hint = exec.requested_path.unwrap();
        assert_eq!(hint.len(), crate::limits::PATH_MAX_BYTES);
        assert!(hint.is_truncated());
    }

    #[test]
    fn process_payloads_have_the_pinned_wire_form() {
        check(
            &Exec {
                argv: Argv::from_args(["ls"]),
                requested_path: None,
                cwd: None,
                env: None,
                stdio: None,
                fileless: None,
                caps: None,
            },
            r#"{"argv":["ls"]}"#,
        );
        check(
            &Exec {
                argv: Argv::from_args(["/proc/self/fd/3", "-x"]),
                requested_path: Some(PathText::from_partial_bytes(b"./x")),
                cwd: Some(PathText::from("/tmp")),
                env: Some(ExecEnv {
                    ld_preload: Some(EnvText::from("/tmp/x.so")),
                    ld_library_path: None,
                    path: Some(EnvText::from("/usr/bin")),
                }),
                stdio: Some(Stdio {
                    stdin: StdioKind::NetSocket,
                    stdout: StdioKind::Socket,
                    stderr: StdioKind::Closed,
                }),
                fileless: Some(Fileless::Memfd),
                caps: Some(Capabilities {
                    effective: 0,
                    permitted: 1 << 21,
                    inheritable: 0,
                    ambient: 0,
                }),
            },
            concat!(
                r#"{"argv":["/proc/self/fd/3","-x"],"#,
                r#""requested_path":{"str":"./x","truncated":true},"cwd":"/tmp","#,
                r#""env":{"ld_preload":"/tmp/x.so","path":"/usr/bin"},"#,
                r#""stdio":{"stdin":"net_socket","stdout":"socket","stderr":"closed"},"#,
                r#""fileless":"memfd","caps":{"effective":"0","permitted":"2097152","#,
                r#""inheritable":"0","ambient":"0"}}"#
            ),
        );
        check(
            &Fork {
                child: ProcessKey::new(9, 10),
            },
            r#"{"child":{"pid":9,"start_ns":"10"}}"#,
        );
        check(
            &Exit {
                code: Some(0),
                signal: None,
            },
            r#"{"code":0}"#,
        );
        check(
            &Exit {
                code: None,
                signal: Some(9),
            },
            r#"{"signal":9}"#,
        );
        check(
            &CredChange {
                old: creds(1000),
                new: creds(0),
                old_caps: None,
                new_caps: None,
            },
            &format!(
                r#"{{"old":{CREDS_1000},"new":{}}}"#,
                CREDS_1000.replace("1000", "0")
            ),
        );
        check(
            &Rename {
                old: Some(NameText::from("python3")),
                new: NameText::from("[kworker/0:1]"),
            },
            r#"{"old":"python3","new":"[kworker/0:1]"}"#,
        );
        check(
            &ProcessAccess {
                target: ProcessKey::new(7, 8),
            },
            r#"{"target":{"pid":7,"start_ns":"8"}}"#,
        );
        check(
            &MemfdCreate {
                name: NameText::from("x"),
                id: Some(FileId::new(1, 2)),
            },
            r#"{"name":"x","id":"1:2"}"#,
        );
    }

    #[test]
    fn rejects_malformed_process_payloads() {
        for bad in [
            "{}",
            r#"{"argv":"ls"}"#,
            r#"{"argv":["ls"],"fileless":"tmpfs"}"#,
            r#"{"argv":["ls"],"fileless":"Memfd"}"#,
            r#"{"argv":["ls"],"stdio":{"stdin":"socket","stdout":"pipe"}}"#,
            r#"{"argv":["ls"],"stdio":{"stdin":"socket","stdout":"pipe","stderr":"usb"}}"#,
            r#"{"argv":["ls"],"stdio":{"stdin":"inet","stdout":"pipe","stderr":"pipe"}}"#,
            r#"{"argv":["ls"],"stdio":{"stdin":"net-socket","stdout":"pipe","stderr":"pipe"}}"#,
            r#"{"argv":["ls"],"caps":{"effective":0,"permitted":"0","inheritable":"0","ambient":"0"}}"#,
            r#"{"argv":["ls"],"cwd":7}"#,
        ] {
            assert!(serde_json::from_str::<Exec>(bad).is_err(), "{bad}");
        }
        for bad in [
            r#"{"parent":{"pid":1}}"#,
            r#"{"session_id":-1}"#,
            r#"{"session_id":"1"}"#,
            r#"{"has_tty":"true"}"#,
            r#"{"has_tty":1}"#,
            r#"{"cgroup_id":1}"#,
            r#"{"login_ip":"192.0.2.300"}"#,
            r#"{"exe_id":"1"}"#,
            r#"{"creds":{"uid":"0"}}"#,
            r#"{"container":{"runtime":"docker"}}"#,
            "[]",
            "null",
        ] {
            assert!(
                serde_json::from_str::<ProcessSnapshot>(bad).is_err(),
                "{bad}"
            );
        }
        for bad in [r#"{"code":-1}"#, r#"{"signal":"9"}"#, "[]"] {
            assert!(serde_json::from_str::<Exit>(bad).is_err(), "{bad}");
        }
        assert!(serde_json::from_str::<Fork>("{}").is_err());
        assert!(serde_json::from_str::<Rename>(r#"{"old":"a"}"#).is_err());
        assert!(serde_json::from_str::<CredChange>(r#"{"old":{}}"#).is_err());
        assert!(serde_json::from_str::<ProcessAccess>(r#"{"target":1}"#).is_err());
        assert!(serde_json::from_str::<MemfdCreate>(r#"{"id":"1:2"}"#).is_err());
    }
}
