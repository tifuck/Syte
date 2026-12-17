//! Wire format, hostile input and the client handshake over socket pairs.

use std::io::{BufRead, BufReader};
use std::thread;

use super::*;

fn sample() -> Message {
    Message::call("org.example.Peer", "/a/b", "org.example.Iface", "Do").with(vec![
        Value::str("text"),
        Value::Path("/x".into()),
        Value::Sig("a{sv}".into()),
        Value::Bool(true),
        Value::Byte(7),
        Value::I16(-2),
        Value::U16(3),
        Value::I32(-5),
        Value::U32(6),
        Value::I64(-7),
        Value::U64(8),
        Value::F64(1.5),
        Value::Bytes(vec![1, 2, 3]),
        Value::Array("s".into(), vec![Value::str("a"), Value::str("bc")]),
        Value::Array("s".into(), Vec::new()),
        Value::dict(vec![("k", Value::U32(1)), ("l", Value::Bool(false))]),
        Value::Struct(vec![Value::Byte(1), Value::U64(2)]),
        Value::variant(Value::Array(
            "(iiay)".into(),
            vec![Value::Struct(vec![
                Value::I32(1),
                Value::I32(1),
                Value::Bytes(vec![255, 1, 2, 3]),
            ])],
        )),
    ])
}

#[test]
fn every_supported_type_round_trips() {
    let msg = sample();
    let bytes = msg.encode(42);
    assert_eq!(Message::framed(&bytes).unwrap(), Some(bytes.len()));
    let decoded = Message::decode(&bytes).unwrap();
    assert_eq!(decoded.serial, 42);
    assert_eq!(
        Message {
            serial: 42,
            ..decoded.clone()
        },
        Message { serial: 42, ..msg }
    );
    assert_eq!(decoded.body.len(), 18);
}

#[test]
fn big_endian_headers_are_read() {
    let bytes = [
        b'B',
        METHOD_RETURN,
        0,
        1,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        1,
        0,
        0,
        0,
        8,
        5,
        1,
        b'u',
        0,
        0,
        0,
        0,
        7,
    ];
    assert_eq!(Message::framed(&bytes).unwrap(), Some(24));
    let msg = Message::decode(&bytes).unwrap();
    assert_eq!(msg.reply_serial, Some(7));
    assert_eq!(msg.kind, METHOD_RETURN);
}

fn with_body(signature: &str, body: &[u8]) -> Vec<u8> {
    let mut msg = Message::signal("/p", "i.f", "m", Vec::new()).encode(1);
    // Rebuild the header with a chosen signature and raw body.
    let mut fields = Out(msg.drain(..12).collect());
    fields.put(&Value::Array(
        "(yv)".into(),
        vec![
            Value::Struct(vec![
                Value::Byte(1),
                Value::variant(Value::Path("/p".into())),
            ]),
            Value::Struct(vec![
                Value::Byte(8),
                Value::variant(Value::Sig(signature.into())),
            ]),
        ],
    ));
    fields.pad(8);
    let mut bytes = fields.0;
    bytes[4..8].copy_from_slice(&len32(body.len()).to_le_bytes());
    bytes.extend_from_slice(body);
    bytes
}

#[test]
fn hostile_bodies_are_rejected_not_trusted() {
    let ok = with_body("u", &7u32.to_le_bytes());
    assert_eq!(Message::decode(&ok).unwrap().body, [Value::U32(7)]);
    for (sig, body) in [
        ("b", 2u32.to_le_bytes().to_vec()),
        ("s", [3, 0, 0, 0, b'a', b'b', b'c', 1].to_vec()),
        ("s", [2, 0, 0, 0, 0xff, 0xfe, 0].to_vec()),
        ("s", [9, 0, 0, 0, b'a', 0].to_vec()),
        ("yu", [1, 9, 0, 0, 5, 0, 0, 0].to_vec()),
        ("ai", [0xff, 0xff, 0, 0, 1, 0, 0, 0].to_vec()),
        ("ai", [2, 0, 0, 0, 1, 0, 0, 0].to_vec()),
        ("()", Vec::new()),
        ("a{vs}", 0u32.to_le_bytes().to_vec()),
        ("h", 0u32.to_le_bytes().to_vec()),
        ("u", [7, 0, 0, 0, 0].to_vec()),
    ] {
        assert!(
            Message::decode(&with_body(sig, &body)).is_err(),
            "{sig} {body:?}"
        );
    }
    let deep = "a".repeat(40) + "y";
    assert!(Message::decode(&with_body(&deep, &[0; 4])).is_err());
    // Variants nested past the limit: each level is signature "v".
    let mut nested = Vec::new();
    for _ in 0..40 {
        nested.extend_from_slice(&[1, b'v', 0]);
    }
    nested.extend_from_slice(&[1, b'y', 0, 1]);
    assert!(Message::decode(&with_body("v", &nested)).is_err());
    let mut truncated = sample().encode(3);
    truncated.pop();
    assert!(Message::decode(&truncated).is_err());
}

#[test]
fn framing_refuses_foreign_streams_and_oversize() {
    assert_eq!(Message::framed(b"l\x01\x00\x01").unwrap(), None);
    assert!(Message::framed(b"GET / HTTP/1.1\r\n\r\n").is_err());
    let mut big = sample().encode(1);
    big[4..8].copy_from_slice(&len32(MESSAGE_MAX).to_le_bytes());
    assert!(Message::framed(&big).is_err());
    let mut fds = Out(vec![b'l', SIGNAL, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0]);
    fds.put(&Value::Array(
        "(yv)".into(),
        vec![Value::Struct(vec![
            Value::Byte(9),
            Value::variant(Value::U32(1)),
        ])],
    ));
    fds.pad(8);
    assert!(Message::decode(&fds.0).is_err());
}

#[test]
fn addresses_take_unix_paths_and_abstract_names_only() {
    let addrs = socket_addresses(
        "tcp:host=192.0.2.1,port=1;unix:path=/tmp/a%2cb,guid=00;unix:abstract=/tmp/dbus-x",
    );
    assert_eq!(addrs.len(), 2);
    assert_eq!(
        addrs[0].as_pathname().unwrap(),
        std::path::Path::new("/tmp/a,b")
    );
    assert_eq!(addrs[1].as_abstract_name().unwrap(), b"/tmp/dbus-x");
    assert!(socket_addresses("unix:path=/x%zz").is_empty());
}

/// A fake bus daemon: authenticates, answers Hello, then runs `then`.
fn fake_daemon(then: impl FnOnce(UnixStream) + Send + 'static) -> UnixStream {
    let (client, server) = UnixStream::pair().unwrap();
    thread::spawn(move || {
        let mut reader = BufReader::new(server.try_clone().unwrap());
        let mut nul = [0];
        reader.read_exact(&mut nul).unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let uid: String = getuid()
            .as_raw()
            .to_string()
            .bytes()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(line, format!("AUTH EXTERNAL {uid}\r\n"));
        (&server).write_all(b"OK 0123456789abcdef\r\n").unwrap();
        line.clear();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line, "BEGIN\r\n");
        let mut head = [0; 16];
        reader.read_exact(&mut head).unwrap();
        let total = Message::framed(&head).unwrap().unwrap();
        let mut rest = vec![0; total - 16];
        reader.read_exact(&mut rest).unwrap();
        let hello = Message::decode(&[head.as_slice(), &rest].concat()).unwrap();
        assert!(hello.is(DRIVER, "Hello"));
        let reply = Message::reply(&hello, vec![Value::str(":1.7")]);
        (&server).write_all(&reply.encode(1)).unwrap();
        then(server);
    });
    client
}

#[test]
fn handshake_then_calls_time_out_while_serving_other_messages() {
    let client = fake_daemon(|server| {
        let incoming = Message::call(":1.7", "/StatusNotifierItem", "i.f", "Ping");
        (&server).write_all(&incoming.encode(2)).unwrap();
        // Never answer the call; keep the connection open a while.
        thread::sleep(Duration::from_millis(600));
    });
    let mut bus = Bus::over(client, Duration::from_millis(300)).unwrap();
    assert_eq!(bus.unique, ":1.7");
    let mut seen = Vec::new();
    let call = Message::call(DRIVER, "/", DRIVER, "GetNameOwner");
    let error = bus
        .call(&call, &mut |_, m| {
            seen.push(m.member.unwrap_or_default());
            Ok(())
        })
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::TimedOut);
    assert_eq!(seen, ["Ping"]);
}

#[test]
fn refused_authentication_and_closed_bus_are_errors() {
    let (client, server) = UnixStream::pair().unwrap();
    thread::spawn(move || {
        let mut buf = [0; 64];
        let _ = (&server).read(&mut buf);
        let _ = (&server).write_all(b"REJECTED EXTERNAL\r\n");
    });
    let error = Bus::over(client, Duration::from_millis(500)).err().unwrap();
    assert_eq!(error.kind(), ErrorKind::PermissionDenied);
    let client = fake_daemon(drop);
    let mut bus = Bus::over(client, Duration::from_millis(500)).unwrap();
    let until = Instant::now() + Duration::from_secs(2);
    assert!(bus.next(until).is_err());
}
