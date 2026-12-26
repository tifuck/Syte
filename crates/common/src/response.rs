//! The response boundary (RESPONSE.md): the response mode, the actions and
//! their targets, the request and outcome the policy and an executor
//! exchange, and the executor trait a platform implements.
//!
//! No policy lives here. The six conditions, guards, rate limits and
//! allowlists are crates/response (P4.1.x); executors are per platform
//! (Linux in crates/response, P4.2.x and P4.3.1).
//!
//! # Only approved actions reach an executor
//!
//! [`ActionExecutor::execute`] takes the executor's
//! [`Approval`](ActionExecutor::Approval) type, not a bare
//! [`ActionRequest`]. That type belongs to the policy crate: a struct with
//! a private field and no public constructor, built only where the policy
//! decides (P4.1.x). An executor names it as its `Approval`, so no other
//! code can call that executor. The type cannot live here, because Rust
//! has no constructor that is public to one other crate only; a
//! constructor here would be callable from everywhere.
//!
//! ```
//! use syte_common::{ActionExecutor, ActionKind, ActionOutcome, ActionRequest, Approval};
//!
//! mod policy {
//!     use syte_common::{ActionRequest, Approval};
//!
//!     /// Built only by `decide`, after every check passed.
//!     pub struct Approved(ActionRequest);
//!
//!     pub fn decide(request: ActionRequest) -> Option<Approved> {
//!         Some(Approved(request))
//!     }
//!
//!     impl Approval for Approved {
//!         fn request(&self) -> &ActionRequest {
//!             &self.0
//!         }
//!     }
//! }
//!
//! struct Executor;
//!
//! impl ActionExecutor for Executor {
//!     type Approval = policy::Approved;
//!
//!     fn actions(&self) -> &[ActionKind] {
//!         ActionKind::ALL
//!     }
//!
//!     fn execute(&mut self, approved: policy::Approved) -> ActionOutcome {
//!         if approved.request().dry_run {
//!             ActionOutcome::Simulated
//!         } else {
//!             ActionOutcome::Done
//!         }
//!     }
//! }
//! ```
//!
//! Outside the policy module the approval cannot be forged:
//!
//! ```compile_fail,E0603
//! mod policy {
//!     pub struct Approved(syte_common::ActionRequest);
//! }
//!
//! fn forge(request: syte_common::ActionRequest) -> policy::Approved {
//!     policy::Approved(request)
//! }
//! ```

use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Deserializer, Serialize, de};

use crate::payload::{closed_enum, open_enum};
use crate::{
    BootId, EventKey, FileId, List, MessageText, NameText, PathText, ProcessKey, Sha256, User,
    WallTime,
};

closed_enum! {
    /// The response mode (RESPONSE.md, modes; ADR-0006), global or per
    /// rule. The CLI, the configuration and the desktop app use these names
    /// (ADR-0015).
    ///
    /// Wire form: the lowercase name. Closed set. The default is `audit`.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
    Mode {
        /// The rule or feature is disabled.
        Off => "off",
        /// Detect and alert only.
        #[default]
        Audit => "audit",
        /// Detect, alert and run the rule's response actions.
        Protect => "protect",
    }
}

closed_enum! {
    /// The name of a response action, as rules list them under `response`
    /// and the action audit records them (RESPONSE.md, actions).
    ///
    /// Wire form: the lowercase name. Closed set: a rule naming another
    /// action is rejected. Host isolation (v1, P6.7.4) is added as a value
    /// when it comes; a BPF LSM deny (P7.3.5) is a mechanism of
    /// `block_exec`, not an action of its own.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    ActionKind {
        /// Kill a process or its tree (`SIGKILL` on Linux; P4.2.1).
        Kill => "kill",
        /// Suspend a process or its tree (`SIGSTOP` or a cgroup freeze on
        /// Linux; P4.2.1).
        Suspend => "suspend",
        /// Move a file into the quarantine vault (P4.2.2).
        Quarantine => "quarantine",
        /// Deny execution of a file (fanotify on Linux; P4.2.3).
        BlockExec => "block_exec",
        /// Block traffic to and from an IP address until an expiry (nftables
        /// on Linux; P4.3.1).
        BlockIp => "block_ip",
    }
}

closed_enum! {
    /// A local operator's choice for `respond`. Separate from [`ActionKind`]:
    /// these names do not extend the rule language.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    ManualAction {
        /// Kill the subject process.
        Kill => "kill",
        /// Kill the reviewed process tree.
        KillTree => "kill_tree",
        /// Suspend the subject process.
        Suspend => "suspend",
        /// Suspend the reviewed process tree.
        SuspendTree => "suspend_tree",
        /// Resume processes from a suspension receipt.
        Resume => "resume",
        /// Quarantine the evidenced file.
        Quarantine => "quarantine",
        /// Restore a file from a quarantine receipt.
        Restore => "restore",
        /// Block the evidenced address.
        BlockIp => "block_ip",
        /// Remove a block from its receipt.
        Unblock => "unblock",
    }
}

impl ManualAction {
    /// Whether an original effect receipt is required, even for a preview.
    pub const fn is_recovery(self) -> bool {
        matches!(self, Self::Resume | Self::Restore | Self::Unblock)
    }
}

/// Identity of one process and its executable at review time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManualProcess {
    /// Process id and start time.
    pub key: ProcessKey,
    /// Identity of the executable, not just its name.
    pub exe_id: FileId,
}

/// Private store evidence. Never a client-supplied selector or a public audit row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ManualTarget {
    /// The exact processes reviewed, not a tree to expand later.
    Processes {
        /// OS boot, distinct from the agent boot of a preview token.
        boot: BootId,
        /// Subject first, followed by any reviewed descendants.
        #[serde(deserialize_with = "complete_members")]
        members: List<ManualProcess, 32>,
    },
    /// File identity and contents at review time.
    File {
        /// Complete original absolute path.
        #[serde(deserialize_with = "complete_path")]
        path: PathText,
        /// Original file identity.
        id: FileId,
        /// Digest of the reviewed contents.
        sha256: Sha256,
        /// Original mode.
        mode: u32,
    },
    /// A single remote address.
    Address {
        /// Address from alert evidence.
        ip: IpAddr,
    },
}

// Bounded evidence normally keeps a prefix. A prefix cannot identify a target.
fn complete_members<'de, D: Deserializer<'de>>(d: D) -> Result<List<ManualProcess, 32>, D::Error> {
    let members = List::<ManualProcess, 32>::deserialize(d)?;
    if members.is_truncated() || members.items().is_empty() {
        return Err(de::Error::custom("incomplete process target"));
    }
    Ok(members)
}

fn complete_path<'de, D: Deserializer<'de>>(d: D) -> Result<PathText, D::Error> {
    let path = PathText::deserialize(d)?;
    if path.is_truncated() || !path.as_bytes().starts_with(b"/") || path.as_bytes().contains(&0) {
        return Err(de::Error::custom("invalid file target path"));
    }
    Ok(path)
}

/// A stored effect and the evidence needed to check a recovery request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManualReceipt {
    /// Original effect audit sequence.
    pub seq: u64,
    /// Alert that prompted the effect.
    pub alert: EventKey,
    /// Original action, not the recovery action.
    pub action: ManualAction,
    /// Exact subject of the effect.
    pub target: ManualTarget,
}

/// The process an action acts on.
///
/// Wire form: `{"key":<ProcessKey>,"tree":<bool>}`, both required.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProcessTarget {
    /// The process. A key, not a pid, so a reused pid is never hit.
    pub key: ProcessKey,
    /// Whether its descendants are included.
    pub tree: bool,
}

/// The file an action acts on: its path and its identity. The executor
/// acts only if the path still names the file with this id (RESPONSE.md,
/// quarantine vault).
///
/// Wire form: `{"path":<Text>,"id":<FileId>}`, both required.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FileTarget {
    /// The file's path.
    pub path: PathText,
    /// The file's identity.
    pub id: FileId,
}

/// The address an IP block acts on, and when the block ends.
///
/// Wire form: `{"ip":"<address>","expires":"<decimal>"}`, both required;
/// `expires` is wall clock nanoseconds since the Unix epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IpTarget {
    /// The remote address.
    pub ip: IpAddr,
    /// When the block is lifted.
    pub expires: WallTime,
}

/// One response action with its target.
///
/// Wire form: `{"action":"<name>","target":<target>}`, the name from
/// [`ActionKind`]. The action audit (P4.1.3) stores the name in its
/// `action` column and the target's JSON in its `target` column.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "action", content = "target", rename_all = "snake_case")]
pub enum Action {
    /// `kill`.
    Kill(ProcessTarget),
    /// `suspend`.
    Suspend(ProcessTarget),
    /// `quarantine`.
    Quarantine(FileTarget),
    /// `block_exec`.
    BlockExec(FileTarget),
    /// `block_ip`.
    BlockIp(IpTarget),
}

impl Action {
    /// The action's name.
    pub const fn kind(&self) -> ActionKind {
        match self {
            Self::Kill(_) => ActionKind::Kill,
            Self::Suspend(_) => ActionKind::Suspend,
            Self::Quarantine(_) => ActionKind::Quarantine,
            Self::BlockExec(_) => ActionKind::BlockExec,
            Self::BlockIp(_) => ActionKind::BlockIp,
        }
    }
}

/// Who asked for an action, as the action audit records it (`actor_kind`
/// and its columns).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Actor {
    /// Automatic response: the rule whose alert caused it.
    Rule(NameText),
    /// A local operator, through the control socket.
    Operator(User),
    /// The agent itself (for example re-applying a block after a restart).
    Agent,
}

impl Actor {
    /// The actor kind as the audit stores it: `rule`, `operator` or
    /// `agent`.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Rule(_) => "rule",
            Self::Operator(_) => "operator",
            Self::Agent => "agent",
        }
    }
}

/// An action someone asked for, before the policy decides on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionRequest {
    /// What to do, to what.
    pub action: Action,
    /// The alert that caused it, by its `alert.raise` event key; `None` for
    /// an action no alert caused.
    pub alert: Option<EventKey>,
    /// Who asked.
    pub actor: Actor,
    /// Simulate only: the executor checks what it can and acts on nothing
    /// (RESPONSE.md, safety).
    pub dry_run: bool,
}

open_enum! {
    /// A check that refused an action (RESPONSE.md: allowlist,
    /// critical-process guard, rate limit; package-owned files). The policy
    /// (P4.1.2) refuses before execution; an executor may refuse again at
    /// execution time.
    ///
    /// Wire form: the lowercase name. Open set: P4.1.2 adds guards, and a
    /// reader that does not know one keeps it in [`Guard::Other`].
    Guard {
        /// An allowlist entry matches.
        Allowlist => "allowlist",
        /// The target is a critical process (PID 1, kernel threads, the
        /// agent, the operator's session, the configured guard list).
        CriticalProcess => "critical_process",
        /// The file is owned by an installed package.
        PackageFile => "package_file",
        /// The action rate limit is exceeded.
        RateLimit => "rate_limit",
    }
}

/// What came of an action.
///
/// Wire form: `{"outcome":"done"}`, `{"outcome":"simulated"}`,
/// `{"outcome":"refused","guard":"<guard>"}` or
/// `{"outcome":"failed","reason":<Text>}`. The action audit stores the
/// name ([`as_str`](ActionOutcome::as_str)) in its `outcome` column.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ActionOutcome {
    /// The action was carried out.
    Done,
    /// Dry run: the action would have been carried out.
    Simulated,
    /// A guard refused the action.
    Refused {
        /// Which guard.
        guard: Guard,
    },
    /// The action was attempted and failed.
    Failed {
        /// Why, for people (bounded; it may quote a system error).
        reason: MessageText,
    },
}

impl ActionOutcome {
    /// The outcome's name: `done`, `simulated`, `refused` or `failed`.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Done => "done",
            Self::Simulated => "simulated",
            Self::Refused { .. } => "refused",
            Self::Failed { .. } => "failed",
        }
    }
}

impl fmt::Display for ActionOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A request the policy approved. Implemented by the policy crate's own
/// approval type, which only the policy can construct (module docs).
pub trait Approval {
    /// The approved request.
    fn request(&self) -> &ActionRequest;
}

/// Carries out approved actions on one platform (Linux: crates/response,
/// P4.2.x and P4.3.1).
///
/// Object safe with its approval type named:
/// `Box<dyn ActionExecutor<Approval = Approved>>`. `Send` so the agent can
/// run it on its response thread; `&mut self` because executors keep state
/// (open handles, tables).
pub trait ActionExecutor: Send {
    /// The policy crate's approval type; only the policy can make one.
    type Approval: Approval;

    /// The actions this executor supports on this host. The policy approves
    /// no other.
    fn actions(&self) -> &[ActionKind];

    /// Carries out the approved action, consuming the approval so it is
    /// used once. With `dry_run` it changes nothing and answers
    /// [`ActionOutcome::Simulated`] if it would have acted. It may refuse
    /// at execution time (for example a target that turned out to be a
    /// critical process) and returns [`ActionOutcome::Failed`] with a
    /// bounded reason when the platform call fails. Never panics.
    fn execute(&mut self, approved: Self::Approval) -> ActionOutcome;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EventId, ParseError};

    fn check<T>(value: &T, json: &str)
    where
        T: Serialize + for<'de> Deserialize<'de> + PartialEq + fmt::Debug,
    {
        assert_eq!(serde_json::to_string(value).unwrap(), json);
        assert_eq!(&serde_json::from_str::<T>(json).unwrap(), value);
    }

    #[test]
    fn modes_have_the_documented_names() {
        let names: Vec<_> = Mode::ALL.iter().map(|m| m.as_str()).collect();
        assert_eq!(names, ["off", "audit", "protect"]);
        assert_eq!(Mode::default(), Mode::Audit);
        for &mode in Mode::ALL {
            check(&mode, &format!("\"{mode}\""));
            assert_eq!(Mode::from_name(mode.as_str()), Ok(mode));
        }
        for bad in ["", "Audit", "enforce", "detect", "protect "] {
            assert_eq!(
                Mode::from_name(bad),
                Err(ParseError::UnknownName),
                "{bad:?}"
            );
        }
        assert!(serde_json::from_str::<Mode>("1").is_err());
    }

    #[test]
    fn manual_actions_are_separate_from_rule_actions() {
        let names = [
            "kill",
            "kill_tree",
            "suspend",
            "suspend_tree",
            "resume",
            "quarantine",
            "restore",
            "block_ip",
            "unblock",
        ];
        assert_eq!(ManualAction::ALL.len(), names.len());
        for (&action, name) in ManualAction::ALL.iter().zip(names) {
            check(&action, &format!("\"{name}\""));
            assert_eq!(ManualAction::from_name(name), Ok(action));
            assert_eq!(
                action.is_recovery(),
                matches!(name, "resume" | "restore" | "unblock")
            );
            if action.is_recovery() || name.ends_with("_tree") {
                assert!(ActionKind::from_name(name).is_err());
            }
        }
        assert!(ManualAction::from_name("block_exec").is_err());
    }

    #[test]
    fn stored_targets_round_trip_without_accepting_partial_evidence() {
        let boot = BootId::from_bytes([1; 16]);
        let processes = |count: u32| ManualTarget::Processes {
            boot,
            members: List::from_items((2..2 + count).map(|pid| ManualProcess {
                key: ProcessKey::new(pid, u64::MAX),
                exe_id: FileId::new(1, 2),
            })),
        };
        let file = |path| ManualTarget::File {
            path,
            id: FileId::new(1, 3),
            sha256: Sha256::from_bytes([1; 32]),
            mode: 0o700,
        };
        for target in [
            processes(32),
            file(PathText::from("/bin/example")),
            ManualTarget::Address {
                ip: "192.0.2.1".parse().unwrap(),
            },
        ] {
            let json = serde_json::to_string(&target).unwrap();
            assert_eq!(serde_json::from_str::<ManualTarget>(&json).unwrap(), target);
        }
        for target in [
            processes(0),
            processes(33),
            file(PathText::from_partial_bytes(b"/bin/ex")),
            file(PathText::from("/bin/ex\0ample")),
            file(PathText::from("relative")),
        ] {
            let json = serde_json::to_string(&target).unwrap();
            assert!(serde_json::from_str::<ManualTarget>(&json).is_err());
        }
    }

    fn samples() -> Vec<(Action, String)> {
        let process = ProcessTarget {
            key: ProcessKey::new(4242, 7),
            tree: true,
        };
        let file = FileTarget {
            path: PathText::from("/tmp/x"),
            id: FileId::new(2049, 12),
        };
        vec![
            (
                Action::Kill(process),
                r#"{"action":"kill","target":{"key":{"pid":4242,"start_ns":"7"},"tree":true}}"#
                    .to_owned(),
            ),
            (
                Action::Suspend(ProcessTarget {
                    tree: false,
                    ..process
                }),
                r#"{"action":"suspend","target":{"key":{"pid":4242,"start_ns":"7"},"tree":false}}"#
                    .to_owned(),
            ),
            (
                Action::Quarantine(file.clone()),
                r#"{"action":"quarantine","target":{"path":"/tmp/x","id":"2049:12"}}"#.to_owned(),
            ),
            (
                Action::BlockExec(file),
                r#"{"action":"block_exec","target":{"path":"/tmp/x","id":"2049:12"}}"#.to_owned(),
            ),
            (
                Action::BlockIp(IpTarget {
                    ip: "203.0.113.7".parse().unwrap(),
                    expires: WallTime::from_unix_nanos(u64::MAX),
                }),
                concat!(
                    r#"{"action":"block_ip","target":{"ip":"203.0.113.7","#,
                    r#""expires":"18446744073709551615"}}"#
                )
                .to_owned(),
            ),
        ]
    }

    #[test]
    fn every_action_has_a_pinned_wire_form_named_by_its_kind() {
        let samples = samples();
        assert_eq!(samples.len(), ActionKind::ALL.len());
        for ((action, json), &kind) in samples.iter().zip(ActionKind::ALL) {
            assert_eq!(action.kind(), kind);
            check(action, json);
            let tag = format!(r#"{{"action":"{kind}","#);
            assert!(json.starts_with(&tag), "{json}");
            assert_eq!(ActionKind::from_name(kind.as_str()), Ok(kind));
            check(&kind, &format!("\"{kind}\""));
        }
        let names: Vec<_> = ActionKind::ALL.iter().map(|k| k.as_str()).collect();
        assert_eq!(
            names,
            ["kill", "suspend", "quarantine", "block_exec", "block_ip"]
        );
    }

    #[test]
    fn rejects_malformed_actions() {
        for bad in [
            r#"{"action":"isolate","target":{}}"#,
            r#"{"action":"Kill","target":{"key":{"pid":1,"start_ns":"1"},"tree":true}}"#,
            r#"{"action":"kill","target":{"key":{"pid":1,"start_ns":"1"}}}"#,
            r#"{"action":"kill","target":{"path":"/x","id":"1:2"}}"#,
            r#"{"action":"kill"}"#,
            r#"{"action":"quarantine","target":{"path":"/x"}}"#,
            r#"{"action":"quarantine","target":{"path":"/x","id":"12"}}"#,
            r#"{"action":"block_ip","target":{"ip":"203.0.113.7:80","expires":"1"}}"#,
            r#"{"action":"block_ip","target":{"ip":"203.0.113.7","expires":1}}"#,
            r#"{"target":{"ip":"203.0.113.7","expires":"1"}}"#,
            r#""kill""#,
            "null",
        ] {
            assert!(serde_json::from_str::<Action>(bad).is_err(), "{bad}");
        }
        for bad in [r#""isolate""#, r#""block-ip""#, "0"] {
            assert!(serde_json::from_str::<ActionKind>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn outcomes_have_the_pinned_wire_form() {
        let outcomes = [
            (ActionOutcome::Done, r#"{"outcome":"done"}"#),
            (ActionOutcome::Simulated, r#"{"outcome":"simulated"}"#),
            (
                ActionOutcome::Refused {
                    guard: Guard::CriticalProcess,
                },
                r#"{"outcome":"refused","guard":"critical_process"}"#,
            ),
            (
                ActionOutcome::Failed {
                    reason: MessageText::from("ESRCH"),
                },
                r#"{"outcome":"failed","reason":"ESRCH"}"#,
            ),
        ];
        for (outcome, json) in &outcomes {
            check(outcome, json);
            assert!(
                json.starts_with(&format!(r#"{{"outcome":"{}""#, outcome.as_str())),
                "{json}"
            );
            assert_eq!(outcome.to_string(), outcome.as_str());
        }
        let future = Guard::from_name("quiet_hours").unwrap();
        check(
            &ActionOutcome::Refused { guard: future },
            r#"{"outcome":"refused","guard":"quiet_hours"}"#,
        );
        for (guard, name) in [
            (Guard::Allowlist, "allowlist"),
            (Guard::CriticalProcess, "critical_process"),
            (Guard::PackageFile, "package_file"),
            (Guard::RateLimit, "rate_limit"),
        ] {
            check(&guard, &format!("\"{name}\""));
        }
        for bad in [
            r#"{"outcome":"ok"}"#,
            r#"{"outcome":"refused"}"#,
            r#"{"outcome":"refused","guard":"Allowlist"}"#,
            r#"{"outcome":"failed"}"#,
            r#"{"guard":"allowlist"}"#,
            r#""done""#,
        ] {
            assert!(serde_json::from_str::<ActionOutcome>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn actors_have_the_audit_names() {
        let request = ActionRequest {
            action: samples().remove(0).0,
            alert: Some(EventKey {
                boot_id: BootId::from_bytes([1; 16]),
                event_id: EventId::new(9),
            }),
            actor: Actor::Rule(NameText::from("LNX-TEST-0001")),
            dry_run: true,
        };
        assert_eq!(request.actor.as_str(), "rule");
        let operator = Actor::Operator(User {
            id: None,
            name: Some(NameText::from("admin")),
        });
        assert_eq!(operator.as_str(), "operator");
        assert_eq!(Actor::Agent.as_str(), "agent");
    }

    /// A stand-in for the policy crate: only `decide` builds an approval.
    mod policy {
        use super::*;

        #[derive(Debug)]
        pub struct Approved(ActionRequest);

        /// Approves everything except an action on pid 1.
        pub fn decide(request: ActionRequest) -> Result<Approved, ActionOutcome> {
            let pid_1 = match &request.action {
                Action::Kill(target) | Action::Suspend(target) => target.key.pid() == 1,
                _ => false,
            };
            if pid_1 {
                Err(ActionOutcome::Refused {
                    guard: Guard::CriticalProcess,
                })
            } else {
                Ok(Approved(request))
            }
        }

        impl Approval for Approved {
            fn request(&self) -> &ActionRequest {
                &self.0
            }
        }
    }

    /// Records what it is given; fails quarantines, refuses package files
    /// at execution time.
    #[derive(Default)]
    struct MockExecutor {
        received: Vec<ActionRequest>,
    }

    impl ActionExecutor for MockExecutor {
        type Approval = policy::Approved;

        fn actions(&self) -> &[ActionKind] {
            ActionKind::ALL
        }

        fn execute(&mut self, approved: policy::Approved) -> ActionOutcome {
            let request = approved.request().clone();
            let outcome = match (&request.action, request.dry_run) {
                (_, true) => ActionOutcome::Simulated,
                (Action::Quarantine(_), false) => ActionOutcome::Failed {
                    reason: MessageText::from("EXDEV"),
                },
                (Action::BlockExec(_), false) => ActionOutcome::Refused {
                    guard: Guard::PackageFile,
                },
                _ => ActionOutcome::Done,
            };
            self.received.push(request);
            outcome
        }
    }

    #[test]
    fn an_executor_gets_only_approved_actions_and_reports_each_outcome() {
        let request = |action: Action, dry_run| ActionRequest {
            action,
            alert: None,
            actor: Actor::Agent,
            dry_run,
        };
        let pid_1 = Action::Kill(ProcessTarget {
            key: ProcessKey::new(1, 1),
            tree: false,
        });
        let actions = samples().into_iter().map(|(action, _)| action);
        let mut requests: Vec<_> = actions.map(|action| request(action, false)).collect();
        requests.insert(1, request(pid_1, false));
        requests.push(request(samples().remove(0).0, true));

        let mut executor: Box<dyn ActionExecutor<Approval = policy::Approved>> =
            Box::new(MockExecutor::default());
        assert_eq!(executor.actions(), ActionKind::ALL);
        let outcomes: Vec<_> = requests
            .iter()
            .map(|r| match policy::decide(r.clone()) {
                Ok(approved) => executor.execute(approved),
                Err(refused) => refused,
            })
            .collect();
        let names: Vec<_> = outcomes.iter().map(ActionOutcome::as_str).collect();
        assert_eq!(
            names,
            [
                "done",
                "refused",
                "done",
                "failed",
                "refused",
                "done",
                "simulated"
            ]
        );
        assert_eq!(
            outcomes[1],
            ActionOutcome::Refused {
                guard: Guard::CriticalProcess
            }
        );
        assert_eq!(
            outcomes[4],
            ActionOutcome::Refused {
                guard: Guard::PackageFile
            }
        );
    }

    #[test]
    fn the_policy_decides_what_the_executor_sees() {
        let mut executor = MockExecutor::default();
        let refused = ActionRequest {
            action: Action::Suspend(ProcessTarget {
                key: ProcessKey::new(1, 5),
                tree: true,
            }),
            alert: None,
            actor: Actor::Agent,
            dry_run: false,
        };
        let approved = ActionRequest {
            action: Action::Kill(ProcessTarget {
                key: ProcessKey::new(4242, 5),
                tree: true,
            }),
            ..refused.clone()
        };
        for request in [refused, approved.clone()] {
            if let Ok(decision) = policy::decide(request) {
                assert_eq!(executor.execute(decision), ActionOutcome::Done);
            }
        }
        assert_eq!(executor.received, [approved]);
    }
}
