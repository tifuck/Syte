//! Icons, replies without a bus, and one run on a private `dbus-daemon`
//! with GLib's `gdbus` as an independent client. Never the user's bus.

use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};

use super::*;
use crate::status::Limit;
use crate::tests::policy;
use syte_common::Mode;

const ALL: [Indication; 6] = [
    Indication::Watching(policy(Mode::Audit)),
    Indication::Alert {
        policy: policy(Mode::Audit),
        limit: None,
    },
    Indication::DefaultOff(policy(Mode::Off)),
    Indication::Limited(Limit::Coverage, policy(Mode::Audit)),
    Indication::Stale,
    Indication::Unavailable(Why::Stopped),
];

/// The ARGB pixel at grid point (x, y) of the 48 px icon.
fn at(pixels: &[u8], x: usize, y: usize) -> [u8; 4] {
    let i = (y * 48 + x) * 4;
    [pixels[i], pixels[i + 1], pixels[i + 2], pixels[i + 3]]
}

#[test]
fn each_state_draws_a_distinct_watcher_mark() {
    let icons: Vec<_> = ALL.iter().map(|&i| pixmap(look(i), 48)).collect();
    for (i, a) in icons.iter().enumerate() {
        assert_eq!(a.len(), 48 * 48 * 4);
        for b in &icons[i + 1..] {
            assert_ne!(a, b);
        }
    }
    let [watching, alert, default_off, limited, stale, unavailable] = icons.as_slice() else {
        unreachable!()
    };
    // Pupil centre, ring (top), a dot centre, and an empty corner.
    assert_eq!(at(watching, 24, 24), [255, 237, 237, 238]);
    assert_eq!(at(alert, 24, 24), [255, 255, 79, 79]);
    assert_eq!(at(alert, 38, 24), at(watching, 38, 24));
    assert_eq!(at(default_off, 24, 24)[0], 102);
    assert_eq!(at(default_off, 38, 24)[0], 102);
    assert_eq!(at(limited, 24, 24)[0], 0);
    assert_eq!(at(limited, 24, 17)[0], 255);
    assert_eq!(at(stale, 24, 24)[0], 0);
    assert_eq!(at(stale, 24, 17)[0], 102);
    assert_eq!(at(unavailable, 24, 17)[0], 0);
    assert_eq!(at(unavailable, 20, 23)[0], 102);
    for icon in &icons {
        assert_eq!(at(icon, 0, 0)[0], 0);
    }
    for size in SIZES {
        assert_eq!(
            pixmap(look(Indication::Watching(policy(Mode::Audit))), size).len(),
            size * size * 4
        );
    }
}

fn call(path: &str, interface: &str, member: &str, body: Vec<Value>) -> Message {
    let mut m = Message::call(":1.9", path, interface, member).with(body);
    m.serial = 5;
    m.sender = Some(":1.2".into());
    m
}

fn prop(item: &mut Item, name: &str) -> Value {
    let reply = item.answer(
        &call(
            ITEM_PATH,
            PROPERTIES,
            "Get",
            vec![Value::str(SNI), Value::str(name)],
        ),
        Instant::now(),
    );
    assert_eq!(reply.kind, crate::bus::METHOD_RETURN, "{name}: {reply:?}");
    let [Value::Variant(value)] = reply.body.as_slice() else {
        panic!("{reply:?}");
    };
    (**value).clone()
}

#[test]
fn properties_and_menu_are_read_only_and_follow_the_state() {
    let mut item = Item::new(PathBuf::from("/nonexistent/syte-desktop"));
    assert_eq!(prop(&mut item, "Status"), Value::str("Active"));
    assert_eq!(
        prop(&mut item, "IconAccessibleDesc"),
        Value::str("Syte: Not confirmed: checking the agent")
    );
    assert_eq!(prop(&mut item, "Menu"), Value::Path(MENU_PATH.into()));
    item.state = Indication::Alert {
        policy: policy(Mode::Audit),
        limit: None,
    };
    assert_eq!(prop(&mut item, "Status"), Value::str("NeedsAttention"));
    let now = Instant::now();
    for (m, error) in [
        (
            call(
                ITEM_PATH,
                PROPERTIES,
                "Set",
                vec![
                    Value::str(SNI),
                    Value::str("Status"),
                    Value::variant(Value::str("Passive")),
                ],
            ),
            "org.freedesktop.DBus.Error.PropertyReadOnly",
        ),
        (
            call(
                ITEM_PATH,
                PROPERTIES,
                "Get",
                vec![Value::str(SNI), Value::str("Nope")],
            ),
            "org.freedesktop.DBus.Error.UnknownProperty",
        ),
        (
            call("/elsewhere", PROPERTIES, "GetAll", vec![Value::str(SNI)]),
            "org.freedesktop.DBus.Error.UnknownObject",
        ),
        (
            call(ITEM_PATH, SNI, "Activate", vec![Value::str("x")]),
            "org.freedesktop.DBus.Error.InvalidArgs",
        ),
        (
            call(ITEM_PATH, SNI, "Quit", Vec::new()),
            "org.freedesktop.DBus.Error.UnknownMethod",
        ),
        (
            call(
                MENU_PATH,
                MENU,
                "Event",
                vec![
                    Value::I32(99),
                    Value::str("clicked"),
                    Value::variant(Value::I32(0)),
                    Value::U32(0),
                ],
            ),
            "org.freedesktop.DBus.Error.InvalidArgs",
        ),
    ] {
        let reply = item.answer(&m, now);
        assert_eq!(reply.error_name.as_deref(), Some(error), "{m:?}");
        assert_eq!(reply.reply_serial, Some(5));
        assert_eq!(reply.destination.as_deref(), Some(":1.2"));
    }
    let layout = item.answer(
        &call(
            MENU_PATH,
            MENU,
            "GetLayout",
            vec![
                Value::I32(0),
                Value::I32(-1),
                Value::Array("s".into(), Vec::new()),
            ],
        ),
        now,
    );
    let [Value::U32(_), Value::Struct(root)] = layout.body.as_slice() else {
        panic!("{layout:?}");
    };
    let Value::Array(_, children) = &root[2] else {
        panic!("{root:?}");
    };
    // No app installed: a label and a separator, no action.
    assert_eq!(children.len(), 2);
    let text = format!("{children:?}");
    assert!(text.contains("Open alerts need review"), "{text}");
    assert!(text.contains("\"enabled\""), "{text}");
}

#[test]
fn opening_the_app_starts_one_fixed_program_with_a_checked_token() {
    let mut item = Item::new(PathBuf::from("/usr/bin/true"));
    let now = Instant::now();
    let token = |t: &str| {
        call(
            ITEM_PATH,
            SNI,
            "ProvideXdgActivationToken",
            vec![Value::str(t)],
        )
    };
    item.answer(&token("bad token\n"), now);
    assert_eq!(item.token, None);
    item.answer(&token(&"x".repeat(TOKEN_MAX + 1)), now);
    assert_eq!(item.token, None);
    item.answer(&token("good_token-1"), now);
    assert_eq!(item.token.as_deref(), Some("good_token-1"));
    let click = call(
        MENU_PATH,
        MENU,
        "Event",
        vec![
            Value::I32(OPEN),
            Value::str("clicked"),
            Value::variant(Value::I32(0)),
            Value::U32(0),
        ],
    );
    assert_eq!(item.answer(&click, now).kind, crate::bus::METHOD_RETURN);
    assert!(item.child.is_some());
    assert_eq!(item.token, None);
    // A second request within the gap starts nothing, even after exit.
    let deadline = Instant::now() + Duration::from_secs(5);
    while item.reap() {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(10));
    }
    item.answer(
        &call(
            ITEM_PATH,
            SNI,
            "Activate",
            vec![Value::I32(0), Value::I32(0)],
        ),
        now,
    );
    assert!(item.child.is_none());
    item.answer(
        &call(
            ITEM_PATH,
            SNI,
            "Activate",
            vec![Value::I32(0), Value::I32(0)],
        ),
        now + LAUNCH_GAP,
    );
    assert!(item.child.is_some());
    while item.reap() {
        thread::sleep(Duration::from_millis(10));
    }
}

/// A `dbus-daemon` on a socket in a private temporary directory, with no
/// service activation. Killed and removed on drop.
struct PrivateBus {
    daemon: Child,
    dir: PathBuf,
    address: String,
}

impl PrivateBus {
    fn start() -> Self {
        let dir = std::env::temp_dir().join(format!("session-bus-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let config = dir.join("bus.conf");
        fs::write(
            &config,
            format!(
                "<busconfig><type>session</type><listen>unix:path={}/bus</listen>\
                 <auth>EXTERNAL</auth><policy context=\"default\">\
                 <allow send_destination=\"*\" eavesdrop=\"true\"/><allow eavesdrop=\"true\"/>\
                 <allow own=\"*\"/></policy></busconfig>",
                dir.display()
            ),
        )
        .unwrap();
        let mut daemon = Command::new("/usr/bin/dbus-daemon")
            .arg(format!("--config-file={}", config.display()))
            .args(["--nofork", "--nopidfile", "--nosyslog", "--print-address=1"])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut address = String::new();
        BufReader::new(daemon.stdout.take().unwrap())
            .read_line(&mut address)
            .unwrap();
        Self {
            daemon,
            dir,
            address: address.trim().to_owned(),
        }
    }
}

impl Drop for PrivateBus {
    fn drop(&mut self) {
        let _ = self.daemon.kill();
        let _ = self.daemon.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// `gdbus call` on the private bus; its stdout.
fn gdbus(address: &str, dest: &str, path: &str, method: &str, args: &[&str]) -> String {
    let out = Command::new("/usr/bin/gdbus")
        .args([
            "call",
            "--address",
            address,
            "--timeout",
            "5",
            "--dest",
            dest,
        ])
        .args(["--object-path", path, "--method", method, "--"])
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

/// Waits on `bus` for a message `matches` accepts, answering nothing.
fn expect(bus: &mut Bus, what: &str, matches: impl Fn(&Message) -> bool) -> Message {
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        match bus.next(until).unwrap() {
            Some(m) if matches(&m) => return m,
            Some(_) => {}
            None => panic!("no {what} within 10 s"),
        }
    }
}

/// A host connection: owns the watcher name and accepts one registration.
fn host(address: &str, name: &str) -> Bus {
    let mut bus = Bus::connect(address).unwrap();
    let own = Message::call(DRIVER, "/org/freedesktop/DBus", DRIVER, "RequestName")
        .with(vec![Value::str(WATCHER), Value::U32(4)]);
    assert_eq!(
        bus.call(&own, &mut |_, _| Ok(())).unwrap().body,
        [Value::U32(1)]
    );
    let register = expect(&mut bus, "registration", |m| {
        m.is(WATCHER, "RegisterStatusNotifierItem")
    });
    assert_eq!(register.body, [Value::str(name)]);
    bus.send(&Message::reply(&register, Vec::new())).unwrap();
    bus
}

#[test]
#[ignore = "starts a private /usr/bin/dbus-daemon and uses /usr/bin/gdbus"]
fn private_bus_shows_updates_and_survives_losing_the_host() {
    let private = PrivateBus::start();
    let address = private.address.clone();
    let (publisher, feed) = channel().unwrap();
    let item_bus = address.clone();
    let served = thread::spawn(move || {
        let mut bus = Bus::connect(&item_bus).unwrap();
        let mut item = Item::new(PathBuf::from("/nonexistent/syte-desktop"));
        item.run(&mut bus, &feed)
    });
    let name = format!("org.kde.StatusNotifierItem-{}-1", std::process::id());
    let get = |prop: &str| {
        gdbus(
            &address,
            &name,
            ITEM_PATH,
            "org.freedesktop.DBus.Properties.Get",
            &[SNI, prop],
        )
    };
    // No host yet: the item exists and claims nothing.
    let until = Instant::now() + Duration::from_secs(10);
    let mut probe = Bus::connect(&address).unwrap();
    loop {
        let owner = Message::call(DRIVER, "/org/freedesktop/DBus", DRIVER, "GetNameOwner")
            .with(vec![Value::str(&name)]);
        if probe.call(&owner, &mut |_, _| Ok(())).is_ok() {
            break;
        }
        assert!(Instant::now() < until, "item never took its name");
        thread::sleep(Duration::from_millis(20));
    }
    assert!(get("IconAccessibleDesc").contains("Not confirmed: checking the agent"));
    let all = gdbus(
        &address,
        &name,
        ITEM_PATH,
        "org.freedesktop.DBus.Properties.GetAll",
        &[SNI],
    );
    for needle in [
        "'Status': <'Active'>",
        "'Menu': <objectpath '/MenuBar'>",
        "'IconPixmap': <[(16, 16, [byte",
    ] {
        assert!(all.contains(needle), "{needle} in {all}");
    }
    let xml = gdbus(
        &address,
        &name,
        ITEM_PATH,
        "org.freedesktop.DBus.Introspectable.Introspect",
        &[],
    );
    assert!(xml.contains(r#"name="Activate""#), "{xml}");

    // A host appears and gets the registration; then a state change.
    let mut first = host(&address, &name);
    let watch = Message::call(DRIVER, "/org/freedesktop/DBus", DRIVER, "AddMatch")
        .with(vec![Value::str("type='signal',path='/StatusNotifierItem'")]);
    first.call(&watch, &mut |_, _| Ok(())).unwrap();
    publisher.set(Indication::Alert {
        policy: policy(Mode::Audit),
        limit: None,
    });
    let status = expect(&mut first, "NewStatus", |m| m.is(SNI, "NewStatus"));
    assert_eq!(status.body, [Value::str("NeedsAttention")]);
    let changed = expect(&mut first, "PropertiesChanged", |m| {
        m.is(PROPERTIES, "PropertiesChanged")
    });
    assert!(format!("{:?}", changed.body).contains("Open alerts need review"));
    assert!(get("Status").contains("'NeedsAttention'"));
    let menu = gdbus(
        &address,
        &name,
        MENU_PATH,
        "com.canonical.dbusmenu.GetLayout",
        &["0", "-1", "[]"],
    );
    assert!(menu.contains("Open alerts need review"), "{menu}");

    // The host goes away and another takes over: the item registers again.
    drop(first);
    publisher.set(Indication::Unavailable(Why::Stopped));
    let _second = host(&address, &name);
    assert!(get("IconAccessibleDesc").contains("Not watching: agent not running"));
    assert!(get("Status").contains("'Active'"));

    // Losing the bus ends this run with an error, not a hang.
    drop(probe);
    drop(private);
    let error = served.join().unwrap();
    assert!(
        matches!(
            error.kind(),
            ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::BrokenPipe
        ),
        "{error:?}"
    );
}

/// Writes each state's 48 px icon as a PAM file for visual review.
#[test]
#[ignore = "writes files to SYTE_ICON_DUMP"]
fn dump_icon_states() {
    let Some(dir) = std::env::var_os("SYTE_ICON_DUMP") else {
        return;
    };
    let names = [
        "watching",
        "alert",
        "default_off",
        "limited",
        "stale",
        "unavailable",
    ];
    for (state, name) in ALL.iter().zip(names) {
        for size in [16, 48] {
            let argb = pixmap(look(*state), size);
            let mut pam = format!(
                "P7\nWIDTH {size}\nHEIGHT {size}\nDEPTH 4\nMAXVAL 255\nTUPLTYPE RGB_ALPHA\nENDHDR\n"
            )
            .into_bytes();
            for px in argb.chunks(4) {
                pam.extend_from_slice(&[px[1], px[2], px[3], px[0]]);
            }
            fs::write(Path::new(&dir).join(format!("{name}-{size}.pam")), pam).unwrap();
        }
    }
}
