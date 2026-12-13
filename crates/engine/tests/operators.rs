//! Operators against value classes (RULES.md 4.1, 5.2 to 5.11): what each
//! class accepts, what it rejects, and the typed operands.
#![cfg(test)]

mod common;

use antimalware_common::{EventKind, Protocol, StdioKind};
use antimalware_engine::rules::{
    Code, Entry, EnumValue, Form, GlobToken, Op, Rule, TextMatch, Values,
};
use common::{HEAD, codes, exec_rule, local, rule};

/// A rule on `kind` with one condition line.
fn on(kind: &str, condition: &str) -> String {
    format!("{HEAD}event: {kind}\nmatch:\n  {condition}\n")
}

/// The error codes of a rule with this one condition.
fn errors(kind: &str, condition: &str) -> Vec<Code> {
    codes(&local(&on(kind, condition)))
        .into_iter()
        .map(|(code, ..)| code)
        .collect()
}

fn ops(rule: &Rule) -> Vec<Op> {
    let Form::Single(single) = rule.form() else {
        panic!("not single")
    };
    let Entry::Field(test) = &single.condition().unwrap().entries()[0] else {
        panic!("not a field")
    };
    test.ops().to_vec()
}

fn first_op(kind: &str, condition: &str) -> Op {
    ops(&rule(&on(kind, condition))).remove(0)
}

#[test]
fn operators_outside_their_class_are_r021() {
    for (kind, condition) in [
        ("process.exec", "process.name: {lt: 3}"),
        ("process.exec", "process.exe: {cidr: 192.0.2.0/24}"),
        ("process.exec", "process.args: {any_bits: 1}"),
        ("process.exec", "process.pid: {prefix: x}"),
        ("process.exec", "process.pid: {cidr: 192.0.2.0/24}"),
        ("process.exec", "process.uid: {any_bits: 1}"),
        ("process.exec", "process.gid: {all_bits: 1}"),
        ("process.exec", "process.gid: {glob: 'x*'}"),
        ("net.promisc", "net.promisc.enabled: {prefix: t}"),
        ("net.promisc", "net.promisc.enabled: {lt: 1}"),
        ("process.exec", "process.stdin: {contains: so}"),
        ("process.exec", "process.stdin: {gt: 1}"),
        ("net.connect", "net.remote.ip: {lt: 1}"),
        ("net.connect", "net.remote.ip: {prefix: '192.'}"),
        ("net.connect", "net.remote.port: {any_bits: 1}"),
        ("net.connect", "net.remote.port: {regex: '22'}"),
        ("process.exec", "process.exe_id: x"),
        ("process.exec", "process.exe_id: [x, y]"),
        ("process.exec", "process.exe_id: {eq: x}"),
        ("process.exec", "process.exe_id: {prefix: x}"),
        ("process.exec", "process.key: {eq: x}"),
        ("process.exec", "process.key: {truncated: true}"),
        ("process.exec", "process.pid: {truncated: true}"),
        ("net.promisc", "net.promisc.enabled: {ref: a.b}"),
        ("process.exec", "process.name: {ref: a.process.name}"),
        ("process.exec", "process.pid: {ref: a.process.pid}"),
        ("process.exec", "process.name: {nocase: true}"),
        ("process.exec", "process.name: {regex: a, nocase: true}"),
        ("process.exec", "process.name: {exists: true, nocase: true}"),
        ("process.exec", "process.pid: {eq: 1, nocase: true}"),
    ] {
        assert_eq!(errors(kind, condition), [Code::R021], "{condition}");
    }
}

#[test]
fn every_class_takes_its_operators() {
    // text
    let Op::Text(op) = first_op(
        "process.exec",
        "process.name: {suffix: [sh, zsh], nocase: true}",
    ) else {
        panic!()
    };
    assert_eq!(
        (op.kind(), op.nocase(), op.patterns().len()),
        (TextMatch::Suffix, true, 2)
    );
    assert!(matches!(
        first_op("process.exec", "process.name: {truncated: false}"),
        Op::Truncated(false)
    ));
    assert!(matches!(
        first_op("process.exec", "process.name: {exists: false}"),
        Op::Exists(false)
    ));
    assert!(
        matches!(first_op("process.exec", "process.name: {regex: '(?i)^sh$'}"), Op::Regex(r) if r[0].is_end_anchored())
    );
    // path
    let Op::Glob(glob) = first_op(
        "process.exec",
        "process.exe: {glob: ['/tmp/**', '~/x'], nocase: true}",
    ) else {
        panic!()
    };
    assert!(glob.nocase() && !glob.globs()[0].is_home() && glob.globs()[1].is_home());
    // args
    assert!(matches!(
        first_op("process.exec", "process.args: {contains: '-e'}"),
        Op::Text(_)
    ));
    assert!(matches!(
        first_op("process.exec", "process.args: {glob: '--vacuum*'}"),
        Op::Glob(_)
    ));
    // int
    assert_eq!(
        first_op("process.exec", "process.pid: [1, 0x10, 0o7]"),
        Op::Eq(Values::Int(vec![1, 16, 7]))
    );
    assert!(matches!(
        first_op("file.attr_change", "file.mode: {any_bits: 0o6000}"),
        Op::AnyBits(0o6000)
    ));
    assert!(matches!(
        first_op("file.attr_change", "file.mode: {all_bits: 0o111}"),
        Op::AllBits(0o111)
    ));
    assert!(
        matches!(first_op("file.write_close", "file.size: {le: [0, 10]}"), Op::Compare(_, v) if v == [0, 10])
    );
    // uid, gid
    assert_eq!(
        first_op("process.exec", "process.uid: 0"),
        Op::Eq(Values::Int(vec![0]))
    );
    assert!(matches!(
        first_op("process.exec", "process.gid: {ge: 1000}"),
        Op::Compare(..)
    ));
    // bool
    assert_eq!(
        first_op("net.promisc", "net.promisc.enabled: true"),
        Op::Eq(Values::Bool(vec![true]))
    );
    // enum
    assert_eq!(
        first_op("process.exec", "event.kind: process.exec"),
        Op::Eq(Values::Enum(vec![EnumValue::Kind(EventKind::ProcessExec)]))
    );
    assert_eq!(
        first_op("net.connect", "net.protocol: [tcp, sctp]"),
        Op::Eq(Values::Enum(vec![
            EnumValue::Protocol(Protocol::Tcp),
            EnumValue::Protocol(Protocol::from_name("sctp").unwrap())
        ]))
    );
    // ip
    assert_eq!(
        first_op("net.connect", "net.remote.ip: '::ffff:192.0.2.1'"),
        Op::Eq(Values::Ip(vec!["192.0.2.1".parse().unwrap()]))
    );
    let Op::Cidr(nets) = first_op(
        "net.connect",
        "net.remote.ip: {cidr: [192.0.2.0/24, '2001:db8::/32']}",
    ) else {
        panic!()
    };
    assert_eq!(nets[1].prefix(), 32);
    // port
    assert!(matches!(
        first_op("net.connect", "net.remote.port: {lt: 1024}"),
        Op::Compare(..)
    ));
    // file_id, proc_key
    assert!(matches!(
        first_op("process.exec", "process.exe_id: {exists: true}"),
        Op::Exists(true)
    ));
    assert!(matches!(
        first_op("process.exec", "process.parent.key: {exists: false}"),
        Op::Exists(false)
    ));
}

#[test]
fn literals_are_typed_by_the_schema() {
    // Plain scalars that YAML 1.1 would type are text where text is expected.
    let Op::Text(op) = first_op("process.exec", "process.name: [yes, no, 'on', 7z, 010, ~x]")
    else {
        panic!()
    };
    let texts: Vec<&str> = op.patterns().iter().map(|p| p.rest()).collect();
    assert_eq!(texts, ["yes", "no", "on", "7z", "010", "~x"]);
    for (condition, code) in [
        ("process.pid: '1'", Code::R011),
        ("process.pid: 010", Code::R022),
        ("process.pid: -1", Code::R022),
        ("process.pid: 1_000", Code::R022),
        ("process.pid: 4294967296", Code::R022),
        ("process.cgroup_id: 18446744073709551616", Code::R022),
        ("process.uid: 4294967296", Code::R022),
        ("process.name: {exists: yes}", Code::R011),
        ("process.name: {exists: 'true'}", Code::R011),
        ("process.name: {truncated: [true]}", Code::R011),
        ("process.name: {eq: []}", Code::R012),
        ("process.name: []", Code::R012),
        ("process.name: {}", Code::R012),
        ("process.name: [[a]]", Code::R011),
        ("process.name: {bogus: 1}", Code::R009),
        ("process.stdin: sockets", Code::R012),
        ("process.pid: {any_bits: [1, 2]}", Code::R011),
    ] {
        assert_eq!(errors("process.exec", condition), [code], "{condition}");
    }
    assert_eq!(
        errors("net.raw_socket", "net.raw.protocol: 65536"),
        [Code::R022]
    );
    assert!(errors("net.raw_socket", "net.raw.protocol: 65535").is_empty());
    assert_eq!(
        errors("net.connect", "net.remote.port: 65536"),
        [Code::R022]
    );
    assert_eq!(errors("net.connect", "net.protocol: TCP"), [Code::R012]);
    assert_eq!(
        errors("net.promisc", "net.promisc.enabled: yes"),
        [Code::R011]
    );
    assert_eq!(
        errors("net.connect", "net.remote.ip: 192.0.2.256"),
        [Code::R022]
    );
    assert_eq!(
        errors("net.connect", "net.remote.ip: 'fe80::1%eth0'"),
        [Code::R022]
    );
    assert_eq!(
        errors("net.connect", "net.remote.ip: {cidr: 192.0.2.1/24}"),
        [Code::R022]
    );
    assert_eq!(errors("auth.login", "auth.outcome: maybe"), [Code::R012]);
    assert_eq!(
        errors("process.exec", "event.kind: alert.raise"),
        [Code::R012]
    );
}

#[test]
fn standard_streams_take_the_three_socket_values() {
    for (name, kind) in [
        ("net_socket", StdioKind::NetSocket),
        ("unix_socket", StdioKind::UnixSocket),
        ("socket", StdioKind::Socket),
    ] {
        for field in ["process.stdin", "process.stdout", "process.stderr"] {
            assert_eq!(
                first_op("process.exec", &format!("{field}: {name}")),
                Op::Eq(Values::Enum(vec![EnumValue::Stdio(kind)])),
                "{field}: {name}"
            );
        }
    }
    assert_eq!(
        first_op("process.exec", "process.stdin: [net_socket, socket]"),
        Op::Eq(Values::Enum(vec![
            EnumValue::Stdio(StdioKind::NetSocket),
            EnumValue::Stdio(StdioKind::Socket)
        ]))
    );
    // An unknown name: R012 at the value, listing every name.
    for bad in ["inet_socket", "Net_socket", "net-socket", "sockets"] {
        let parsed = local(&on("process.exec", &format!("process.stdin: {bad}")));
        assert_eq!(codes(&parsed), [(Code::R012, 10, 18)], "{bad}");
        assert_eq!(
            parsed.diagnostics()[0].message(),
            format!(
                "\"{bad}\" is not a name of field `process.stdin`: closed, tty, pipe, socket, \
                 file, other, net_socket, unix_socket"
            )
        );
    }
}

#[test]
fn patterns_longer_than_the_field_never_match() {
    let at = "n".repeat(256);
    assert!(errors("process.exec", &format!("process.name: {at}")).is_empty());
    assert_eq!(
        errors("process.exec", &format!("process.name: {at}x")),
        [Code::R022]
    );
    assert_eq!(
        errors("process.exec", &format!("process.name: {{prefix: {at}x}}")),
        [Code::R022]
    );
    assert_eq!(
        errors(
            "process.exec",
            &format!("process.name: {{contains: {at}x}}")
        ),
        [Code::R022]
    );
    let env = "e".repeat(4097);
    assert_eq!(
        errors(
            "process.exec",
            &format!("process.env.path: {{suffix: {env}}}")
        ),
        [Code::R022]
    );
    assert!(
        errors(
            "process.exec",
            &format!("process.env.path: {{suffix: {}}}", &env[1..])
        )
        .is_empty()
    );
}

#[test]
fn home_directories() {
    let Op::Text(op) = first_op(
        "process.exec",
        "process.exe: {prefix: ['~/.local/', '~', /usr/]}",
    ) else {
        panic!()
    };
    let homes: Vec<(bool, &str)> = op
        .patterns()
        .iter()
        .map(|p| (p.is_home(), p.rest()))
        .collect();
    assert_eq!(homes, [(true, "/.local/"), (true, ""), (false, "/usr/")]);
    // `~` is literal in suffix and contains, and in text and args fields.
    let Op::Text(op) = first_op("process.exec", "process.exe: {suffix: '~x'}") else {
        panic!()
    };
    assert!(!op.patterns()[0].is_home());
    let Op::Text(op) = first_op("process.exec", "process.name: '~root'") else {
        panic!()
    };
    assert_eq!(
        (op.patterns()[0].is_home(), op.patterns()[0].rest()),
        (false, "~root")
    );
    assert!(errors("process.exec", "process.args: {glob: '~root*'}").is_empty());
    for condition in [
        "process.exe: '~root/x'",
        "process.exe: {prefix: '~x'}",
        "process.cwd: {glob: '~user/*'}",
    ] {
        assert_eq!(
            errors("process.exec", condition),
            [Code::R024],
            "{condition}"
        );
    }
    // `process.env.*` is text: `~` stays literal.
    assert!(errors("process.exec", "process.env.path: {prefix: '~user'}").is_empty());
}

#[test]
fn glob_dialect() {
    let Op::Glob(glob) = first_op(
        "process.exec",
        "process.exe: {glob: '/usr/lib*/**/ld-linux*.so*'}",
    ) else {
        panic!()
    };
    assert!(glob.globs()[0].tokens().contains(&GlobToken::AnyDirs));
    for (condition, code) in [
        ("process.exe: {glob: 'usr/**'}", Code::R023),
        ("process.exe: {glob: '/usr/**x'}", Code::R023),
        ("process.exe: {glob: '/usr/{a,b}'}", Code::R023),
        ("process.exe: {glob: '/[/]'}", Code::R023),
        ("process.exe: {glob: '/x\\y'}", Code::R023),
        ("process.name: {glob: 'a/**'}", Code::R023),
        ("process.args: {glob: '**'}", Code::R023),
    ] {
        assert_eq!(errors("process.exec", condition), [code], "{condition}");
    }
}

#[test]
fn regex_checks() {
    for (condition, code) in [
        ("process.cmdline: {regex: '(?<=x)y'}", Code::R025),
        ("process.cmdline: {regex: '(a)\\1'}", Code::R025),
        ("process.cmdline: {regex: '['}", Code::R025),
        ("process.cmdline: {regex: '\\w{200}'}", Code::R025),
    ] {
        assert_eq!(errors("process.exec", condition), [code], "{condition}");
    }
    let at = "a".repeat(1024);
    assert!(errors("process.exec", &format!("process.cmdline: {{regex: {at}}}")).is_empty());
    assert_eq!(
        errors(
            "process.exec",
            &format!("process.cmdline: {{regex: {at}a}}")
        ),
        [Code::R025]
    );
    let Op::Regex(regexes) = first_op(
        "process.exec",
        "process.cmdline: {regex: ['a$', '(?m)a$', 'a\\z', 'a']}",
    ) else {
        panic!()
    };
    let anchored: Vec<bool> = regexes.iter().map(|r| r.is_end_anchored()).collect();
    assert_eq!(anchored, [true, false, true, false]);
}

#[test]
fn ref_needs_a_sequence_step() {
    assert_eq!(
        errors("process.exec", "process.exe_id: {ref: a.file.id}"),
        [Code::R021]
    );
}

#[test]
fn absent_fields_on_some_kinds_warn() {
    let parsed = local(&format!(
        "{HEAD}event: [file.create, file.sensitive_read]\nmatch:\n  file.mode: {{any_bits: 0o111}}\n"
    ));
    assert!(!parsed.has_errors());
    assert_eq!(codes(&parsed), [(Code::W002, 10, 3)]);
    assert!(
        parsed.diagnostics()[0]
            .message()
            .contains("file.sensitive_read")
    );
    assert_eq!(parsed.documents().len(), 1);
}

#[test]
fn combinators() {
    let rule = rule(&exec_rule(
        "match:\n  any:\n    - process.name: a\n    - none:\n        - process.uid: 0\n",
    ));
    let Form::Single(single) = rule.form() else {
        panic!()
    };
    assert!(
        matches!(&single.condition().unwrap().entries()[0], Entry::Any(maps) if maps.len() == 2)
    );
    assert_eq!(
        codes(&local(&exec_rule("match:\n  all: []\n"))),
        [(Code::R026, 10, 8)]
    );
    assert_eq!(
        codes(&local(&exec_rule("match:\n  all: [{}]\n"))),
        [(Code::R026, 10, 9)]
    );
    assert_eq!(
        codes(&local(&exec_rule("match:\n  not: [{process.name: a}]\n"))),
        [(Code::R018, 10, 3)]
    );
    assert_eq!(
        codes(&local(&exec_rule("match:\n  all: {process.name: a}\n"))),
        [(Code::R011, 10, 8)]
    );
}

#[test]
fn several_findings_per_document() {
    let parsed = local(&exec_rule(
        "colour: red\nshade: blue\nmatch:\n  process.colour: x\n  process.pid: x\n",
    ));
    let found: Vec<Code> = codes(&parsed).into_iter().map(|(c, ..)| c).collect();
    assert_eq!(found, [Code::R009, Code::R009, Code::R018, Code::R022]);
    assert!(parsed.documents().is_empty());
    let keyed: Vec<&str> = parsed.diagnostics().iter().map(|d| d.key_path()).collect();
    assert_eq!(
        keyed,
        [
            "colour",
            "shade",
            "match.process.colour",
            "match.process.pid"
        ]
    );
    assert!(
        parsed
            .diagnostics()
            .iter()
            .all(|d| d.rule_id() == Some("LOCAL-T"))
    );
}
