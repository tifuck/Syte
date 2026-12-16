//! Guest assertions for live-alert.sh. Compare complete ctl JSON bodies;
//! request ids are local to the connection.
use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;

use serde_json::{Value, json};

fn read(path: &str) -> String {
    const LIMIT: u64 = 16 * 1024 * 1024;
    let mut text = String::new();
    let size = fs::File::open(path)
        .unwrap_or_else(|e| panic!("{path}: {e}"))
        .take(LIMIT + 1)
        .read_to_string(&mut text)
        .unwrap();
    assert!(size as u64 <= LIMIT, "{path} too large");
    text
}

fn rows(path: &str) -> Vec<Value> {
    let text = read(path);
    assert!(text.is_empty() || text.ends_with('\n'), "partial {path}");
    text.lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

// /proc stat fields 3, 4 and 22, after the last ')' of comm. CLK_TCK
// checked by the harness. Snapshot both keys while Bash waits for EOF.
fn process(pid: u32) -> (Value, u32) {
    let stat = read(&format!("/proc/{pid}/stat"));
    let fields: Vec<_> = stat
        .rsplit_once(") ")
        .unwrap()
        .1
        .split_whitespace()
        .collect();
    assert!(!matches!(fields[0], "Z" | "X" | "T"));
    let start = fields[19].parse::<u64>().unwrap() * 10_000_000;
    let key = json!({"pid": pid, "start_ns": start.to_string()});
    (key, fields[1].parse().unwrap())
}

fn observe(case: &str, host: &str, boot: &str) {
    let report = read(&format!("{case}.report"));
    let (pid, fifo) = report
        .trim_end()
        .strip_prefix("pid=")
        .unwrap()
        .split_once(" fifo=")
        .unwrap();
    let pid: u32 = pid.parse().unwrap();
    let (actor, ppid) = process(pid);
    let parent = process(ppid).0;
    let dir = Path::new(fifo).parent().unwrap();
    assert_eq!(dir.parent(), Some(Path::new("/dev/shm")));
    assert_eq!(dir.join("input.sh"), Path::new(fifo));
    let file = fs::symlink_metadata(fifo).unwrap();
    assert!(file.file_type().is_fifo());
    assert_eq!(
        (file.uid(), file.gid(), file.mode() & 0o777),
        (65534, 65534, 0o600)
    );
    let status = read(&format!("/proc/{pid}/status"));
    for field in ["Uid:", "Gid:"] {
        let ids = status
            .lines()
            .find_map(|line| line.strip_prefix(field))
            .unwrap();
        assert_eq!(ids.split_whitespace().collect::<Vec<_>>(), ["65534"; 4]);
    }
    let exe = format!("/proc/{pid}/exe");
    assert_eq!(fs::read_link(&exe).unwrap(), Path::new("/usr/bin/bash"));
    let meta = fs::metadata(&exe).unwrap();
    let exe_id = format!("{}:{}", meta.dev(), meta.ino());
    assert_eq!(
        read(&format!("/proc/{pid}/cmdline")),
        format!("/usr/bin/bash\0{fifo}\0")
    );
    assert_eq!(process(pid), (actor.clone(), ppid));
    assert_eq!(process(ppid).0, parent);
    let facts = json!({
        "host": host, "boot": boot, "actor": actor, "parent": parent,
        "fifo": fifo, "exe_id": exe_id,
    });
    println!("{facts}");
}

fn listed(case: &str) -> Value {
    let mut list = rows(&format!("{case}.list"));
    assert_eq!(list.len(), 1, "{case}: expected one change");
    let line = list.pop().unwrap();
    assert_eq!(line["type"], "alert");
    line["body"].clone()
}

fn id(event: &Value) -> String {
    let boot = event["boot_id"].as_str().unwrap();
    let seq = event["event_id"].as_str().unwrap().parse::<u64>().unwrap();
    format!("{boot}/{seq}")
}

fn check(case: &str) {
    let facts: Value = serde_json::from_str(&read(&format!("{case}.proc"))).unwrap();
    let item = listed(case);
    let show = rows(&format!("{case}.show"));
    assert_eq!(show.len(), 2);
    assert_eq!(show[0]["type"], "alert");
    assert_eq!(show[0]["body"], item);
    assert_eq!(item["state"], json!({"history":[]}));
    assert_eq!(show[1]["type"], "event");
    let alert = &item["alert"];
    let exec = &show[1]["body"];
    assert_eq!(alert["kind"], "alert.raise");
    assert_eq!(exec["kind"], "process.exec");
    assert_ne!(id(alert), id(exec));
    for event in [alert, exec] {
        assert_eq!(event["host_id"], facts["host"]);
        assert_eq!(event["boot_id"], facts["boot"]);
    }
    assert_eq!(alert["proc"], exec["proc"]);
    assert_eq!(alert["ts_mono_ns"], exec["ts_mono_ns"]);
    assert_eq!(alert["ts_wall"], exec["ts_wall"]);
    let payload = &alert["payload"];
    let evidence = &payload["evidence"];
    assert_eq!(payload["rule_id"], "LNX-EXEC-0004");
    assert_eq!(
        payload["title"],
        "Bash invocation with a script path under /dev/shm"
    );
    assert_eq!(payload["severity"], "low");
    assert_eq!(payload["confidence"], "low");
    assert_eq!(payload["category"], "behavior");
    assert_eq!(payload["attack"], json!(["T1059.004"]));
    assert_eq!(payload["count"], 1);
    assert_eq!(evidence["first_seen"], exec["ts_wall"]);
    assert_eq!(evidence["last_seen"], exec["ts_wall"]);
    assert_eq!(
        evidence["events"],
        json!([{"boot_id": facts["boot"], "event_id": exec["event_id"]}])
    );
    assert_eq!(evidence["user"]["id"], "65534");
    assert_eq!(exec["proc"]["key"], facts["actor"]);
    let snapshot = &exec["proc"]["snapshot"];
    assert_eq!(snapshot["parent"], facts["parent"]);
    assert_eq!(snapshot["exe"], "/usr/bin/bash");
    assert_eq!(snapshot["exe_id"], facts["exe_id"]);
    for field in [
        "uid", "euid", "suid", "fsuid", "gid", "egid", "sgid", "fsgid",
    ] {
        assert_eq!(snapshot["creds"][field], "65534");
    }
    let argv = json!(["/usr/bin/bash", facts["fifo"]]);
    assert_eq!(exec["payload"]["argv"], argv);
    let chain = &evidence["processes"];
    let chain = chain
        .as_array()
        .or_else(|| chain["items"].as_array())
        .unwrap();
    let [.., parent, actor] = chain.as_slice() else {
        panic!("missing lineage")
    };
    assert_eq!(parent["key"], facts["parent"]);
    assert_eq!(actor["key"], facts["actor"]);
    assert_eq!(actor["snapshot"], *snapshot);
    assert_eq!(actor["argv"], argv);
    println!(
        "PASS {case}: {} cites {} cursor={} facts={facts}",
        id(alert),
        id(exec),
        item["cursor"]
    );
}

fn tap(events: &[Value], exec: &Value) {
    let cited = id(exec);
    let mut found = None;
    for row in events {
        assert_eq!(row["type"], "event");
        let event = &row["body"];
        let marked =
            event["kind"] == "process.exec" && event["payload"]["argv"] == exec["payload"]["argv"];
        if id(event) == cited {
            assert!(marked, "cited id reused for a different event");
        }
        if marked {
            assert!(found.is_none(), "duplicate marker argv");
            found = Some(event);
        }
    }
    assert_eq!(found, Some(exec), "tap differs from stored evidence");
}

fn next_cursor(text: &str, previous: u64) -> Option<u64> {
    let digits = text.strip_prefix('c')?;
    if digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u64>().ok().filter(|seq| *seq > previous)
}

fn stream(cases: &str) {
    let tail = rows("alerts");
    assert_eq!(tail.len(), cases.len(), "wrong alert stream length");
    let mut ids = HashSet::new();
    let mut previous = 0;
    let mut keys = HashSet::new();
    for (case, line) in cases.chars().zip(&tail) {
        let item = listed(&case.to_string());
        assert_eq!(line["type"], "alert");
        assert_eq!(line["body"], item);
        let cursor = item["cursor"].as_str().unwrap();
        previous = next_cursor(cursor, previous)
            .unwrap_or_else(|| panic!("{case}: invalid cursor {cursor:?} after c{previous}"));
        let alert = &item["alert"];
        assert!(keys.insert(alert["proc"]["key"].to_string()));
        assert!(ids.insert(id(alert)));
        assert!(ids.insert(id(&alert["payload"]["evidence"]["events"][0])));
    }
    if cases == "ABC" {
        let all = rows("final.list");
        assert_eq!(all.len(), 3);
        for (line, expected) in all.iter().zip(tail) {
            assert_eq!(line["type"], "alert");
            assert_eq!(line["body"], expected["body"]);
        }
    }
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    match args[1].as_str() {
        "observe" => observe(&args[2], &args[3], &args[4]),
        "id" => {
            let item = listed(&args[2]);
            let cursor = item["cursor"].as_str().unwrap();
            assert!(
                next_cursor(cursor, 0).is_some(),
                "invalid cursor {cursor:?}"
            );
            println!("{} {cursor}", id(&item["alert"]));
        }
        "check" => check(&args[2]),
        "stream" => stream(&args[2]),
        "tap" => tap(&rows(&args[2]), &rows("A.show")[1]["body"]),
        _ => panic!("unknown check"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_increasing_positions() {
        for bad in ["c0", "c", "1", "C1", "c+1", "c01", "c18446744073709551616"] {
            assert_eq!(next_cursor(bad, 0), None, "{bad}");
        }
        assert_eq!(next_cursor("c10", 9), Some(10));
        assert_eq!(next_cursor("c10", 10), None);
        assert_eq!(next_cursor("c9", 10), None);
    }

    fn marked(pid: u32) -> Value {
        json!({"type":"event", "body":{
            "boot_id":"boot", "event_id":pid.to_string(), "kind":"process.exec",
            "proc":{"key":{"pid":pid}}, "payload":{"argv":["bash", "marker"]}
        }})
    }

    #[test]
    #[should_panic(expected = "duplicate marker argv")]
    fn duplicate_marker_under_another_identity() {
        tap(&[marked(1), marked(2)], &marked(1)["body"]);
    }

    #[test]
    #[should_panic(expected = "tap differs from stored evidence")]
    fn unique_marker_but_wrong_exec() {
        tap(&[marked(2)], &marked(1)["body"]);
    }
}
