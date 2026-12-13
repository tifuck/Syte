use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Arc;

use antimalware_common::{
    Alert, AuthEvent, AuthService, BootId, Capability, Category, Confidence, Connection, Counter,
    Direction, EventId, Evidence, Exec, Exit, FileEvent, FileRename, Fork, HostId, Ident,
    KernelModule, List, MonoTime, NameText, Outcome, PathText, ProcessKey, ProcessRef,
    ProcessSnapshot, Protocol, SensorStatus, Severity, TitleText, User,
};

use super::*;

const HOST: &str = "01234567-89ab-cdef-0123-456789abcdef";
const BOOT: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";
/// 2025-12-13T00:00:01.234567891Z
const WALL: u64 = 1_765_584_001_234_567_891;

fn ident(name: &str) -> Ident {
    Ident::new(name).unwrap()
}

fn event(payload: EventPayload, name: Option<&str>) -> Event {
    let snapshot = ProcessSnapshot {
        name: name.map(NameText::from),
        ..ProcessSnapshot::default()
    };
    Event {
        event_id: EventId::new(7),
        boot_id: BOOT.parse::<BootId>().unwrap(),
        host_id: HOST.parse::<HostId>().unwrap(),
        ts_mono_ns: MonoTime::from_nanos(1),
        ts_wall: WallTime::from_unix_nanos(WALL),
        proc: Some(ProcessRef::with_snapshot(
            ProcessKey::new(4242, 9),
            Arc::new(snapshot),
        )),
        payload,
    }
}

#[test]
fn control_characters_and_escape_sequences_are_escaped() {
    assert_eq!(escape("plain /usr/bin/ls é ✓"), "plain /usr/bin/ls é ✓");
    assert_eq!(escape("a\nb\rc\td"), "a\\nb\\rc\\td");
    assert_eq!(
        escape("\u{1b}[2J\u{1b}]0;title\u{7}"),
        "\\x1b[2J\\x1b]0;title\\x07"
    );
    assert_eq!(escape("\0\u{7f}"), "\\x00\\x7f");
    assert_eq!(escape("back\\slash"), "back\\\\slash");
    assert_eq!(
        escape("\u{85}\u{9b}31m"),
        "\\u{0085}\\u{009b}31m",
        "C1 controls"
    );
}

#[test]
fn line_and_bidi_controls_are_escaped() {
    assert_eq!(escape("a\u{2028}b\u{2029}c"), "a\\u{2028}b\\u{2029}c");
    // "evil\u{202e}txt.exe" would show as "evilexe.txt".
    assert_eq!(escape("evil\u{202e}txt.exe"), "evil\\u{202e}txt.exe");
    for c in [
        '\u{061c}', '\u{200e}', '\u{200f}', '\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}',
        '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
    ] {
        let out = escape(&c.to_string());
        assert_eq!(out, format!("\\u{{{:04x}}}", u32::from(c)));
    }
    assert_eq!(escape("\u{200d}"), "\u{200d}", "joiners stay (emoji)");
}

#[test]
fn bytes_that_are_not_utf8_show_as_hex() {
    assert_eq!(escape_bytes(b"/tmp/\xff\xfeok"), "/tmp/\\xff\\xfeok");
    assert_eq!(escape_bytes(b"\xc3\x28"), "\\xc3(");
    assert_eq!(escape_bytes(b"\x1b\xff\n"), "\\x1b\\xff\\n");
    let hex = PathText::from_bytes(b"/tmp/\x80name\x1b");
    assert_eq!(text(&hex), "/tmp/\\x80name\\x1b");
    let cut = NameText::from_partial_bytes(b"long");
    assert_eq!(text(&cut), "long…");
    // Every escaped form is free of control and bidi characters.
    let all: Vec<u8> = (0..=255).collect();
    let out = escape_bytes(&all);
    assert!(!out.chars().any(is_unsafe), "{out}");
    let chars: String = ('\u{0}'..='\u{3000}').collect();
    assert!(!escape(&chars).chars().any(is_unsafe));
}

#[test]
fn times_are_readable() {
    assert_eq!(
        wall(WallTime::from_unix_nanos(WALL)),
        "2025-12-13T00:00:01.234Z"
    );
    assert_eq!(uptime(0), "00:00:00");
    assert_eq!(uptime(3_723_000_000_000), "01:02:03");
    assert_eq!(uptime(90_061_000_000_000), "1d 01:01:01");
}

#[test]
fn status_is_aligned_and_escaped() {
    let status = Status {
        agent_version: NameText::from("0.1.0\u{1b}[31m"),
        schema_version: 1,
        host_id: HOST.parse().unwrap(),
        boot_id: BOOT.parse().unwrap(),
        uptime_ns: 3_723_000_000_000,
        sensors: List::from_items([SensorStatus {
            name: ident("process"),
            seen: 10,
            filtered: 1,
            sent: 9,
            dropped: 0,
        }]),
        pipeline: List::from_items([
            Counter {
                name: ident("queue.capacity"),
                value: 16384,
            },
            Counter {
                name: ident("control.clients"),
                value: 1,
            },
        ]),
        capabilities: List::from_items([Capability {
            name: ident("btf"),
            available: true,
        }]),
    };
    let expected = "\
agent version   0.1.0\\x1b[31m
schema version  1
host id         01234567-89ab-cdef-0123-456789abcdef
boot id         0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0
uptime          01:02:03

sensors
  name             seen      filtered          sent       dropped
  process            10             1             9             0

counters
  queue.capacity          16384
  control.clients             1

capabilities
  btf  available
";
    assert_eq!(output_status(&status), expected);

    let empty = Status {
        sensors: List::new(),
        capabilities: List::new(),
        ..status
    };
    let text = output_status(&empty);
    assert!(text.contains("sensors\n  (none)\n"), "{text}");
    assert!(text.contains("capabilities\n  (not probed)\n"), "{text}");
}

fn output_status(status: &Status) -> String {
    super::status(status)
}

#[test]
fn events_print_on_one_line_per_kind() {
    let exec = event(
        EventPayload::ProcessExec(Exec {
            argv: Argv::from_args(["/bin/sh", "-c", "echo \u{1b}[2J; id"]),
            cwd: Some(PathText::from("/root")),
            env: None,
            stdio: None,
            fileless: None,
            caps: None,
        }),
        Some("sh"),
    );
    let exit = event(
        EventPayload::ProcessExit(Exit {
            code: None,
            signal: Some(9),
        }),
        Some("sleep"),
    );
    let fork = event(
        EventPayload::ProcessFork(Fork {
            child: ProcessKey::new(4343, 10),
        }),
        Some("bash"),
    );
    let file = event(
        EventPayload::FileCreate(FileEvent {
            path: PathText::from_bytes(b"/tmp/\xffx\nforged"),
            id: None,
            meta: None,
        }),
        Some("touch"),
    );
    let rename = event(
        EventPayload::FileRenameTo(FileRename {
            path: PathText::from("/etc/passwd"),
            id: None,
            from: PathText::from("/tmp/p"),
            meta: None,
        }),
        Some("mv"),
    );
    let connect = event(
        EventPayload::NetConnect(Connection {
            protocol: Protocol::Tcp,
            direction: Some(Direction::Outbound),
            local: None,
            remote: Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)),
                443,
            )),
        }),
        Some("curl"),
    );
    let sudo = event(
        EventPayload::AuthSudo(AuthEvent {
            service: AuthService::Sudo,
            outcome: Outcome::Failure,
            user: Some(User {
                id: None,
                name: Some(NameText::from("mallory\u{202e}")),
            }),
            target_user: Some(User {
                id: Some("0".parse().unwrap()),
                name: None,
            }),
            source: None,
            session: None,
            tty: None,
        }),
        Some("sudo"),
    );
    let module = event(
        EventPayload::KernelModuleLoad(KernelModule {
            name: NameText::from("rootkit"),
            path: Some(PathText::from("/tmp/r.ko")),
            id: None,
        }),
        Some("insmod"),
    );
    let alert = event(
        EventPayload::AlertRaise(Alert {
            rule_id: NameText::from("LNX-0001"),
            title: TitleText::from("Shell from web server"),
            category: Category::Behavior,
            severity: Severity::High,
            confidence: Confidence::Medium,
            attack: List::new(),
            count: NonZeroU32::MIN,
            evidence: Evidence::default(),
        }),
        None,
    );
    let t = "2025-12-13T00:00:01.234Z";
    let cases = [
        (
            exec,
            format!("{t} process.exec pid=4242 sh argv: /bin/sh -c echo \\x1b[2J; id cwd=/root"),
        ),
        (exit, format!("{t} process.exit pid=4242 sleep signal=9")),
        (fork, format!("{t} process.fork pid=4242 bash child=4343")),
        (
            file,
            format!("{t} file.create pid=4242 touch path=/tmp/\\xffx\\nforged"),
        ),
        (
            rename,
            format!("{t} file.rename_to pid=4242 mv path=/etc/passwd from=/tmp/p"),
        ),
        (
            connect,
            format!("{t} net.connect pid=4242 curl tcp remote=192.0.2.7:443"),
        ),
        (
            sudo,
            format!("{t} auth.sudo pid=4242 sudo sudo failure user=mallory\\u{{202e}} target=0"),
        ),
        (
            module,
            format!("{t} kernel.module_load pid=4242 insmod module=rootkit path=/tmp/r.ko"),
        ),
        (
            alert,
            format!("{t} alert.raise pid=4242 - [high] LNX-0001 Shell from web server"),
        ),
    ];
    for (event, expected) in cases {
        let line = super::event(&event);
        assert_eq!(line, expected);
        assert!(!line.chars().any(is_unsafe), "{line}");
    }

    let mut orphan = event(
        EventPayload::ProcessExit(Exit {
            code: Some(0),
            signal: None,
        }),
        None,
    );
    orphan.proc = None;
    assert_eq!(
        super::event(&orphan),
        format!("{t} process.exit pid=- - code=0")
    );
}
