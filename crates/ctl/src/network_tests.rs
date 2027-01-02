use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::time::Duration;

use serde_json::{Value, json};
use syte_common::{BootId, Direction, ErrorCode, NetworkPage, NetworkParams, ProcessKey, Protocol};

use crate::args::NetworkFilter;
use crate::{EXIT_ERROR, EXIT_PROTOCOL, Failure, USAGE, network, output};

#[path = "../../desktop/src/bridge/network_argv.rs"]
mod desktop_network;

#[test]
fn desktop_network_argv_parses_as_the_same_unfiltered_json_page() {
    for params in [
        NetworkParams::default(),
        NetworkParams {
            before: Some(u64::MAX),
            limit: 1,
        },
    ] {
        let argv = desktop_network::argv(params).unwrap();
        let options = crate::args::parse(argv.into_iter().map(Into::into)).unwrap();
        assert_eq!(options.socket, crate::args::default_socket());
        assert_eq!(
            options.command,
            crate::args::Command::Network {
                params,
                filter: NetworkFilter::default(),
                json: true,
            }
        );
    }
}

const BOOT: BootId = BootId::from_bytes([3; 16]);
const KEY: ProcessKey = ProcessKey::new(42, 10);

fn body() -> Value {
    let socket = json!({"netns":"4", "lifetime":"9007199254740993"});
    let tcp = json!({"protocol":"tcp", "direction":"outbound", "remote":"[::ffff:192.0.2.4]:443"});
    let bucket = |peer: &str, bytes: &str| {
        json!({
            "process":KEY, "executable":"7:8", "socket":{"netns":"4", "lifetime":"8"},
            "start":"1000000000", "end":"1500000000",
            "connection":{"protocol":"udp","remote":peer,"direction":"outbound"},
            "traffic":{"source":"syscall","sent":bytes,"sent_packets":"1"}
        })
    };
    json!({
        "boot_id":BOOT, "at":"4000000000", "wall":"7000000000", "generation":"9", "next_before":"3",
        "coverage":{
            "enabled":true,"paused":false,"udp":true,"dns":true,"accounting":true,"detection":false,"history_ms":0,
            "checks":[{"name":"tcp", "state":"degraded", "reason":"loss", "required":false, "last_success_age_s":2}]
        },
        "gaps":{"cursor_lost":false, "tracking":"0", "queue":"42", "store":"18446744073709551615"},
        "records":[
            {"boot_id":BOOT, "seq":"5", "fact":{
                "at":"3200000000", "wall":"6200000000", "phase":"udp_send", "actor":"caller",
                "process":{"pid":42, "start_ns":"3000000000"},
                "connection":{"protocol":"udp", "direction":"outbound", "remote":"192.0.2.1:53"},
                "traffic":{"source":"syscall", "sent":"0"}
            }},
            {"boot_id":BOOT, "seq":"4", "executable":"7:8", "event":{"boot_id":BOOT,"event_id":"72"}, "fact":{
                "at":"250", "wall":"6000000000", "phase":"failed", "actor":"originator", "process":KEY,
                "started":"150", "errno":111, "cgroup":"8", "ifindex":12, "socket":socket, "connection":tcp
            }},
            {"boot_id":BOOT, "seq":"3", "fact":{
                "at":"100", "wall":"5900000000", "phase":"listen", "actor":"caller", "process":KEY,
                "connection":{"protocol":"tcp", "local":"[::]:443"}
            }}
        ],
        "traffic":[bucket("192.0.2.1:443", "7"), bucket("192.0.2.2:80", "3"), {
            "socket":socket, "start":"1000000000", "end":"3000000000", "connection":tcp,
            "traffic":{"source":"socket_counter", "received":"1", "received_packets":"1"}
        }],
        "dns":[
            {"at":"1500000000", "local":"192.0.2.3:53000", "remote":"192.0.2.1:53", "question":"example.org", "qtype":1},
            {"at":"2000000000", "local":"192.0.2.3:53000", "remote":"192.0.2.1:53", "question":"example.com", "qtype":28,
             "answer":"2001:db8::1", "ttl_s":8, "expires":"10000000000", "netns":"4", "requester":KEY}
        ],
        "context":[{"peer":"192.0.2.4", "prefix":"192.0.2.0", "prefix_len":24, "source":"fixture\u{202e}",
            "generation":"10", "published":"1", "expires":"8000000000", "country":"Example", "country_code":"XX",
            "asn":64496, "organization":"Example Org"}]
    })
}

fn with_totals() -> Value {
    let mut page = body();
    page["totals"] = json!([
        {"since":"1", "last":"4000000000", "protocol":"tcp", "source":"syscall", "netns":"4",
         "process":KEY, "executable":"7:8", "sent":"0", "received":"18446744073709551615", "incomplete":true},
        {"since":"1", "last":"300", "protocol":"udp", "source":"syscall", "netns":"4",
         "process":KEY, "executable":"7:8", "sent":"74"},
        {"since":"1", "last":"200", "protocol":"tcp", "source":"syscall", "netns":"4",
         "process":{"pid":42, "start_ns":"20"}, "received":"8"},
        {"since":"1", "last":"100", "protocol":"tcp", "source":"syscall", "netns":"4", "sent":"5"},
        {"since":"1", "last":"100", "protocol":"tcp", "source":"socket_counter", "netns":"4", "sent":"9"}
    ]);
    page
}

fn render(body: Value, filter: NetworkFilter) -> String {
    let page: NetworkPage = serde_json::from_value(body).unwrap();
    assert!(page.valid());
    output::network(&page, &filter)
}

fn with_packets() -> Value {
    let mut page = body();
    page["coverage"]["checks"] = json!([{"name":"network_packets", "state":"degraded", "reason":"packet_loss", "required":false}]);
    page["packets"] = json!({
        "since":"1", "checked":"3000000000", "partial":false, "kernel_dropped":"1", "rejected":"2", "omitted":"3",
        "peers":[
            {"peer":"2001:db8::4", "ifindex":2, "protocol":58, "direction":"inbound", "icmp":[1,3], "count":"9007199254740993"},
            {"peer":"192.0.2.6", "ifindex":2, "protocol":47, "direction":"outbound", "count":"1"}
        ]
    });
    page
}

#[test]
fn packet_metadata_keeps_exact_counts_and_never_matches_processes() {
    let output = render(with_packets(), NetworkFilter::default());
    assert!(output.contains("kernel_dropped=1 rejected=2 omitted=3"));
    assert!(output.contains("ICMPv6 protocol=58 inbound peer=2001:db8::4 ifindex=2 packets=9007199254740993 type=1 code=3"));
    assert!(output.contains("IP protocol=47 outbound peer=192.0.2.6 ifindex=2 packets=1"));
    for filter in [
        NetworkFilter {
            process: Some((BOOT, KEY)),
            ..Default::default()
        },
        NetworkFilter {
            protocol: Some(Protocol::Tcp),
            ..Default::default()
        },
        NetworkFilter {
            direction: Some(Direction::Outbound),
            ..Default::default()
        },
    ] {
        assert!(!render(with_packets(), filter).contains("peer=2001:db8::4"));
    }
}

#[test]
fn separate_actor_evidence_and_current_windows() {
    let shown = render(body(), NetworkFilter::default());
    for expected in [
        "generation=9 at_ns=4000000000",
        "enabled=true udp=true dns=true accounting=true detection=false history_ms=0 paused=false",
        "Coverage: tcp state=degraded reason=loss required=false last_success_age_s=2",
        "tracking=0 ring=unknown invalid=unknown queue=42 history=unknown traffic=unknown dns=unknown store=18446744073709551615",
        "udp_send boot=",
        "sent_bytes=0 received_bytes=unknown",
        "listen boot=",
        "local=[::]:443",
        "failed boot=",
        "netns=4 lifetime=9007199254740993",
        &format!(
            "actor=originator process={BOOT}/42@10 exe_id=7:8 cgroup=8 ifindex=12 event={BOOT}/72"
        ),
        "started_ns=150 duration_ns=100 errno=111",
        "caller=unknown exe_id=unknown source=socket_counter",
        "sent_bytes=7 received_bytes=unknown sent_packets=1 received_packets=unknown up_B/s=14 down_B/s=unknown",
        "up_B/s=unknown down_B/s=<1",
        &format!(
            "caller={BOOT}/42@10 exe_id=7:8 netns=4 up_bytes=10 [##########] (2/2) down_bytes=unknown (0/2)"
        ),
        "start_ns=1000000000 end_ns=1500000000 up_B/s=20 down_B/s=unknown",
        "question at_ns=1500000000",
        "requester=unknown name=example.org qtype=1",
        "answer at_ns=2000000000",
        &format!(
            "requester={BOOT}/42@10 name=example.com qtype=28 answer=2001:db8::1 ttl_s=8 expires_ns=10000000000"
        ),
        "peer=192.0.2.4 prefix=192.0.2.0/24 country=\"Example\" code=\"XX\" ASN=64496 organization=\"Example Org\"",
        "source=\"fixture\\u{202e}\" generation=10 published=",
        "Older records: --before 3",
    ] {
        assert!(shown.contains(expected), "{expected}: {shown}");
    }
    assert!(!shown.contains('\u{202e}'));
}

#[test]
fn filters_keep_the_cursor_and_never_follow_pid_or_socket_alone() {
    let mut filter = NetworkFilter {
        process: Some((BOOT, KEY)),
        ..Default::default()
    };
    let shown = render(body(), filter.clone());
    assert!(shown.contains("Records: 2/3"));
    assert!(shown.contains("Traffic: 2/3"));
    assert!(shown.contains("DNS: 1/2"));
    assert!(
        !shown.contains("udp_send")
            && !shown.contains("socket_counter")
            && !shown.contains("example.org")
    );
    filter.direction = Some(Direction::Outbound);
    filter.protocol = Some(Protocol::Udp);
    let shown = render(body(), filter.clone());
    assert!(shown.contains("Records: 0/3"));
    assert!(shown.contains("Traffic: 2/3"));
    assert!(shown.contains("DNS omitted"));
    assert!(shown.contains("Older records: --before 3"));
    assert!(!shown.contains("example.com") && !shown.contains("fixture"));
    let mut page = body();
    page["coverage"]["history_ms"] = json!(5000);
    page["records"][1]["boot_id"] = json!(BootId::from_bytes([4; 16]));
    page["records"][1]["event"]["boot_id"] = page["records"][1]["boot_id"].clone();
    page["next_before"] = json!("99");
    filter.protocol = Some(Protocol::Tcp);
    let shown = render(page, filter);
    assert!(shown.contains("Records: 0/3") && shown.contains("Older records: --before 99"));
    assert!(!shown.contains("failed boot="));
}

#[test]
fn inbound_accept_and_unattributed_close_are_distinct() {
    let mut page = body();
    let inbound = json!({"protocol":"tcp","direction":"inbound", "local":"[2001:db8::1]:443",
                         "remote":"[2001:db8::2]:40000"});
    page["records"][0]["fact"] = json!({"at":"300", "wall":"6200000000", "phase":"closed",
        "actor":"unknown", "connection":inbound});
    page["records"][1]["fact"] = json!({"at":"250", "wall":"6000000000", "phase":"accept",
        "process":KEY, "actor":"caller", "connection":inbound});
    page["context"] = Value::Null;
    let filter = NetworkFilter {
        direction: Some(Direction::Inbound),
        ..Default::default()
    };
    let shown = render(page, filter);
    assert!(shown.contains("Records: 2/3") && shown.contains("Traffic: 0/3"));
    assert!(shown.contains("closed boot=") && shown.contains("actor=unknown process=unknown"));
    assert!(shown.contains("duration_ns=unknown errno=unknown"));
    assert!(shown.contains("accept boot=") && shown.contains("actor=caller process="));
    assert!(
        shown.contains("tcp direction=inbound local=[2001:db8::1]:443 peer=[2001:db8::2]:40000")
    );
    assert!(shown.contains("Offline context: unknown"));
    assert!(!shown.contains("listen boot="));
}

#[test]
fn unknown_udp_peers_count_for_the_caller_and_binds_have_no_direction() {
    let mut page = body();
    let unnamed = json!({"protocol":"udp", "direction":"outbound", "local":"192.0.2.3:5500"});
    page["records"][0]["fact"]["connection"] = unnamed.clone();
    page["records"][0]["fact"]["socket"] = json!({"netns":"4", "lifetime":"8"});
    page["records"][1] = json!({"boot_id":BOOT, "seq":"4", "fact":{"at":"250", "wall":"6000000000",
        "phase":"udp_bind", "actor":"caller", "process":KEY,
        "connection":{"protocol":"udp", "local":"192.0.2.3:5500"}}});
    page["traffic"][1]["connection"] = unnamed;
    page["traffic"][0]["peer_source"] = json!("connected_socket");
    page["context"] = Value::Null;
    let shown = render(page, NetworkFilter::default());
    for expected in [
        "udp direction=outbound local=192.0.2.3:5500 peer=unknown netns=4 lifetime=8\n    actor=caller",
        "udp direction=outbound local=192.0.2.3:5500 peer=unknown netns=4 lifetime=8\n    caller=",
        "udp direction=outbound local=unknown peer=192.0.2.1:443 peer_source=connected_socket netns=4 lifetime=8\n    caller=",
        "up_bytes=10 [##########] (2/2)",
        "udp_bind boot=",
        "udp direction=unknown local=192.0.2.3:5500 peer=unknown",
    ] {
        assert!(shown.contains(expected), "{expected}: {shown}");
    }
}

#[test]
fn peer_source_is_shown_for_udp_peers_and_kept_in_json() {
    let mut page = body();
    let shown = render(page.clone(), NetworkFilter::default());
    assert!(shown.contains("peer=192.0.2.1:53 peer_source=unknown "));
    assert!(shown.contains("peer=[::ffff:192.0.2.4]:443 netns="));
    page["records"][0]["fact"]["peer_source"] = json!("message");
    let shown = render(page.clone(), NetworkFilter::default());
    assert!(shown.contains("peer=192.0.2.1:53 peer_source=message "));
    let typed: NetworkPage = serde_json::from_value(page.clone()).unwrap();
    assert_eq!(serde_json::to_value(typed).unwrap(), page);
    page["records"][1]["fact"]["peer_source"] = json!("message");
    let tcp: NetworkPage = serde_json::from_value(page).unwrap();
    assert!(!tcp.valid());
}

#[test]
fn activity_is_informational_filterable_and_distinguishes_off_unavailable_and_empty() {
    let mut page = body();
    let shown = |page: &Value, filter| render(page.clone(), filter);
    let all = NetworkFilter::default;
    assert!(shown(&page, all()).contains("Activity: not available, detection is off"));
    page["coverage"]["detection"] = json!(true);
    assert!(shown(&page, all()).contains("Activity: unavailable, not reported by this agent"));
    page["activity"] = json!([]);
    page["gaps"]["activity"] = json!("0");
    let empty = shown(&page, all());
    assert!(empty.contains("Activity: 0/0") && empty.contains("none seen"));
    assert!(empty.contains(" activity=0 cursor_lost="));
    let other = json!({"pid":43, "start_ns":"11"});
    page["activity"] = json!([
        {"kind":"periodic", "at":"3000000000", "wall":"6000000000", "process":KEY, "executable":"7:8",
         "netns":"4", "protocol":"udp", "peer":"192.0.2.1:443", "peer_source":"connected_socket",
         "started":"1000000000", "interval_ns":"10000000000", "samples":7},
        {"kind":"first_peer", "at":"2000000000", "wall":"5000000000", "process":other,
         "netns":"4", "protocol":"tcp", "peer":"[2001:db8::2]:443", "omitted":"24", "incomplete":true}
    ]);
    let text = shown(&page, all());
    for expected in [
        "Activity: 2/2 informational, not alerts or verdicts",
        "not ever on this host",
        "as polling and keepalives also produce",
        "periodic at_ns=3000000000 udp peer=192.0.2.1:443 peer_source=connected_socket netns=4",
        "started_ns=1000000000 interval_ns=10000000000 samples=7\n",
        "first_peer at_ns=2000000000 tcp peer=[2001:db8::2]:443 netns=4",
        &format!("process={BOOT}/43@11 exe_id=unknown omitted_for_process=>=24"),
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    let filter = NetworkFilter {
        process: Some((BOOT, KEY)),
        ..Default::default()
    };
    let text = shown(&page, filter);
    assert!(text.contains("Activity: 1/2") && !text.contains("2001:db8::2"));
    let filter = NetworkFilter {
        direction: Some(Direction::Inbound),
        ..Default::default()
    };
    assert!(shown(&page, filter).contains("Activity: 0/2"));
    // The JSON form is the typed page, unchanged.
    let typed: NetworkPage = serde_json::from_value(page.clone()).unwrap();
    assert_eq!(serde_json::to_value(typed).unwrap(), page);
}

#[test]
fn running_totals_separate_callers_sources_protocols_and_windows() {
    let shown = render(with_totals(), NetworkFilter::default());
    assert!(shown.contains("up_bytes=10 [##########] (2/2)"));
    let (_, totals) = shown.split_once("Running totals: 5/5").unwrap();
    for expected in [
        "sampled bytes",
        "Syscall bytes are lower bounds",
        "incomplete=true (unmeasured direction, eviction or saturation)",
        "Do not add sources, buckets or pages",
        &format!(
            "protocol=tcp source=syscall caller={BOOT}/42@10 exe_id=7:8 netns=4 since_ns=1 last_ns=4000000000 up_bytes=0 down_bytes=18446744073709551615 incomplete=true"
        ),
        &format!(
            "protocol=udp source=syscall caller={BOOT}/42@10 exe_id=7:8 netns=4 since_ns=1 last_ns=300 up_bytes=74 down_bytes=unknown"
        ),
        &format!(
            "protocol=tcp source=syscall caller={BOOT}/42@20 exe_id=unknown netns=4 since_ns=1 last_ns=200 up_bytes=unknown down_bytes=8"
        ),
        "protocol=tcp source=syscall caller=unassigned exe_id=unknown netns=4 since_ns=1 last_ns=100 up_bytes=5 down_bytes=unknown",
        "protocol=tcp source=socket_counter caller=unassigned exe_id=unknown netns=4 since_ns=1 last_ns=100 up_bytes=9 down_bytes=unknown",
    ] {
        assert!(totals.contains(expected), "{expected}: {totals}");
    }
    let mut filter = NetworkFilter {
        process: Some((BOOT, KEY)),
        protocol: Some(Protocol::Tcp),
        direction: None,
    };
    let text = render(with_totals(), filter.clone());
    assert!(text.contains("Running totals: 1/5") && text.contains("incomplete=true"));
    assert!(!text.contains("caller=unassigned") && !text.contains("up_bytes=74"));
    filter.process = Some((BootId::from_bytes([4; 16]), KEY));
    let text = render(with_totals(), filter.clone());
    assert!(text.contains("Running totals: 0/5") && !text.contains("no byte measurements"));
    filter.process = None;
    filter.direction = Some(Direction::Outbound);
    let text = render(with_totals(), filter);
    assert!(text.contains("Running totals omitted: no connection or operation direction"));
    assert!(!text.contains("incomplete=true") && !text.contains("up_bytes=74"));
}

#[test]
fn running_totals_distinguish_off_unavailable_and_no_measurements() {
    let mut page = json!({"boot_id":BOOT, "at":"1", "wall":"1", "generation":"1",
        "coverage":{"enabled":true,"paused":false,"udp":false,"dns":false,"accounting":false,
            "detection":false,"history_ms":0,"checks":[]},
        "records":[],"traffic":[],"dns":[],"gaps":{"cursor_lost":false}});
    let all = NetworkFilter::default;
    assert!(render(page.clone(), all()).contains("Running totals: accounting is off"));
    page["coverage"]["accounting"] = json!(true);
    assert!(render(page.clone(), all()).contains("Running totals: unavailable"));
    page["totals"] = json!([]);
    let empty = render(page.clone(), all());
    assert!(empty.contains("Running totals: 0/0") && empty.contains("no byte measurements"));
    let udp = NetworkFilter {
        protocol: Some(Protocol::Udp),
        ..Default::default()
    };
    assert!(render(page, udp).contains("Running totals: UDP is off"));
}

#[test]
fn large_deltas_use_real_intervals_and_separate_images() {
    let mut page = body();
    for index in [0, 1] {
        page["traffic"][index]["traffic"]["sent"] = json!(u64::MAX.to_string());
        page["traffic"][index]["end"] = json!("1000000001");
    }
    let mut other = page["traffic"][0].clone();
    other["executable"] = json!("7:9");
    other["traffic"]["sent"] = json!("0");
    page["traffic"][2] = other;
    let shown = render(page, NetworkFilter::default());
    assert!(shown.contains("exe_id=7:8 netns=4 up_bytes=36893488147419103230"));
    assert!(shown.contains("up_B/s=36893488147419103230000000000 down_B/s=unknown"));
    assert!(shown.contains("exe_id=7:9 netns=4 up_bytes=0"));
}

#[test]
fn paused_or_disabled_pages_and_cursor_loss_are_not_inactivity() {
    for (enabled, paused) in [(true, true), (false, false)] {
        let page = json!({"boot_id":BOOT, "at":"1", "wall":"1", "generation":"1",
            "coverage":{"enabled":enabled, "paused":paused,"udp":false,"dns":false,"accounting":false,
                "detection":false,"history_ms":0,"checks":[]},
            "records":[],"traffic":[],"dns":[],"gaps":{"cursor_lost":true}});
        let shown = render(page, NetworkFilter::default());
        assert!(shown.contains("Coverage: unknown") && shown.contains("Continuation lost"));
        assert!(shown.contains("No evidence accessible"));
        assert!(!shown.contains("Records:") && !shown.contains("Older records:"));
    }
}

fn exchange(reply: Value, params: NetworkParams, json: bool) -> Result<String, Failure> {
    let path = std::env::temp_dir().join(format!("syte-network-{}.sock", std::process::id()));
    let listener = UnixListener::bind(&path).unwrap();
    let peer = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut line = String::new();
        BufReader::new(&stream).read_line(&mut line).unwrap();
        writeln!(&stream, "{reply}").unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&line).unwrap(),
            json!({"v":1,"id":"1","type":"network.list","body":params})
        );
    });
    let result = network(&path, params, &NetworkFilter::default(), json);
    peer.join().unwrap();
    std::fs::remove_file(path).unwrap();
    result
}

#[test]
fn socket_validates_whole_page_before_text_or_json_and_preserves_legacy_error() {
    assert!(USAGE.contains("network [--before <cursor>]"));
    let params = NetworkParams {
        before: Some(6),
        limit: 3,
    };
    let mut line = json!({"v":1,"id":"1","type":"network","body":body()});
    line["body"]["unexpected"] = json!("unvalidated");
    let encoded = exchange(line.clone(), params, true).unwrap();
    assert_eq!(encoded.lines().count(), 1);
    assert!(!encoded.contains('\u{202e}'));
    assert_eq!(serde_json::from_str::<Value>(&encoded).unwrap(), body());
    assert_eq!(
        exchange(line.clone(), params, false).unwrap(),
        render(body(), NetworkFilter::default())
    );
    let mut packets = json!({"v":1,"id":"1","type":"network","body":with_packets()});
    let encoded = exchange(packets.clone(), params, true).unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&encoded).unwrap(),
        with_packets()
    );
    packets["body"]["packets"]["peers"][0]["count"] = json!("0");
    for json in [false, true] {
        assert_eq!(
            exchange(packets.clone(), params, json).unwrap_err().code,
            EXIT_PROTOCOL
        );
    }
    let mut totals = json!({"v":1,"id":"1","type":"network","body":with_totals()});
    let encoded = exchange(totals.clone(), params, true).unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&encoded).unwrap(),
        with_totals()
    );
    totals["body"]["totals"][4]["process"] = json!(KEY);
    for json in [false, true] {
        assert_eq!(
            exchange(totals.clone(), params, json).unwrap_err().code,
            EXIT_PROTOCOL
        );
        for bad in [
            NetworkParams { limit: 2, ..params },
            NetworkParams {
                before: Some(5),
                ..params
            },
        ] {
            assert_eq!(
                exchange(line.clone(), bad, json).unwrap_err().code,
                EXIT_PROTOCOL
            );
        }
        let mut invalid = line.clone();
        invalid["body"]["dns"][1]["expires"] = json!("4000000000");
        assert_eq!(
            exchange(invalid, params, json).unwrap_err().code,
            EXIT_PROTOCOL
        );
        let mut paused = line.clone();
        paused["body"]["coverage"]["paused"] = json!(true);
        assert_eq!(
            exchange(paused, params, json).unwrap_err().code,
            EXIT_PROTOCOL
        );
    }
    let old = json!({"v":1,"id":"1","type":"error","body":{"code":"unknown_request","message":"unsupported"}});
    let err = exchange(old, params, true).unwrap_err();
    assert_eq!(err.code, EXIT_ERROR);
    assert_eq!(err.agent, Some(ErrorCode::UnknownRequest));
    assert!(err.message.contains("unknown_request"));
}
