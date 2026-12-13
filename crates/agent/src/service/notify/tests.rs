use std::ffi::OsString;
use std::time::Duration;

use super::*;
use crate::test_support::TempDir;

/// A datagram socket the test listens on, as the service manager would.
fn listener(dir: &TempDir) -> (UnixDatagram, OsString) {
    let path = dir.path().join("notify.sock");
    let socket = UnixDatagram::bind(&path).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    (socket, path.into_os_string())
}

fn receive(socket: &UnixDatagram) -> String {
    let mut buf = [0u8; 4096];
    let n = socket.recv(&mut buf).unwrap();
    String::from_utf8(buf[..n].to_vec()).unwrap()
}

fn nothing_waiting(socket: &UnixDatagram) -> bool {
    socket.set_nonblocking(true).unwrap();
    let mut buf = [0u8; 64];
    let empty = socket.recv(&mut buf).is_err();
    socket.set_nonblocking(false).unwrap();
    empty
}

#[test]
fn each_message_is_one_datagram_with_its_assignments() {
    let dir = TempDir::new("notify-path");
    let (socket, path) = listener(&dir);
    let notifier = Notifier::new(Some(&path));
    assert!(notifier.is_enabled());
    notifier.ready("running, 0 sensors");
    assert_eq!(receive(&socket), "READY=1\nSTATUS=running, 0 sensors");
    notifier.watchdog();
    assert_eq!(receive(&socket), "WATCHDOG=1");
    let before = monotonic_usec();
    notifier.reloading("reloading\nnow");
    let message = receive(&socket);
    let usec: u64 = message
        .strip_prefix("RELOADING=1\nMONOTONIC_USEC=")
        .and_then(|rest| rest.strip_suffix("\nSTATUS=reloading now"))
        .unwrap_or_else(|| panic!("{message:?}"))
        .parse()
        .unwrap();
    assert!(before <= usec && usec <= monotonic_usec(), "{usec}");
    notifier.status("a\nREADY=1\rb");
    assert_eq!(
        receive(&socket),
        "STATUS=a READY=1 b",
        "one assignment only"
    );
    notifier.stopping("shutting down");
    assert_eq!(receive(&socket), "STOPPING=1\nSTATUS=shutting down");
    assert!(nothing_waiting(&socket));
    assert!(!notifier.warned.load(Ordering::Relaxed));
}

#[test]
fn abstract_socket_names_work() {
    let name = format!("antimalware-agent-test-notify-{}", std::process::id());
    let addr = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
    let socket = UnixDatagram::bind_addr(&addr).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let notifier = Notifier::new(Some(OsStr::new(&format!("@{name}"))));
    assert!(notifier.is_enabled());
    notifier.ready("x");
    assert_eq!(receive(&socket), "READY=1\nSTATUS=x");
    notifier.watchdog();
    assert_eq!(receive(&socket), "WATCHDOG=1");
}

#[test]
fn without_the_variable_nothing_is_sent() {
    let notifier = Notifier::new(None);
    assert!(!notifier.is_enabled());
    assert!(notifier.send("READY=1").is_ok());
    notifier.ready("x");
    notifier.watchdog();
    notifier.stopping("x");
    assert!(!notifier.warned.load(Ordering::Relaxed));
}

#[test]
fn a_missing_socket_is_an_error_logged_once_never_a_stop() {
    let dir = TempDir::new("notify-missing");
    let path = dir.path().join("absent.sock");
    let notifier = Notifier::new(Some(path.as_os_str()));
    assert!(notifier.is_enabled());
    assert!(notifier.send("READY=1").is_err());
    notifier.ready("x");
    assert!(notifier.warned.load(Ordering::Relaxed));
    notifier.watchdog();
    notifier.stopping("x");
}

#[test]
fn unusable_values_disable_notifications() {
    for value in [
        "",
        "relative/notify.sock",
        "vsock:2:1234",
        "@",
        &format!("/{}", "x".repeat(200)),
    ] {
        let notifier = Notifier::new(Some(OsStr::new(value)));
        // "@" alone is the empty abstract name, which is a valid address.
        assert_eq!(notifier.is_enabled(), value == "@", "{value:?}");
    }
    let err = address(OsStr::new("vsock:2:1\n<3>x")).unwrap_err();
    assert!(err.contains("vsock:2:1\\n<3>x"), "{err}");
}

#[test]
fn the_monotonic_time_is_the_kernel_clock_in_microseconds() {
    let read = || {
        let t = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
        u64::try_from(t.tv_sec).unwrap() * 1_000_000 + u64::try_from(t.tv_nsec).unwrap() / 1000
    };
    let before = read();
    let usec = monotonic_usec();
    let after = read();
    assert!(before <= usec && usec <= after, "{before} {usec} {after}");
    assert!(before > 0);
}

#[test]
fn the_reloading_message_has_the_documented_form() {
    assert_eq!(
        reloading_message(1_234_567, "a\rb"),
        "RELOADING=1\nMONOTONIC_USEC=1234567\nSTATUS=a b"
    );
}
