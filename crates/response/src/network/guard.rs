//! Require the host network, a routed peer and no existing local session
//! with it. Missing, truncated and undecodable proc tables are refusals.

use std::fs::File;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::MetadataExt;
use std::time::Instant;

use serde_json::Value;
use syte_common::ProcessKey;
use syte_sensor_linux::procfs::parse::{Stat, parse_stat};
use syte_sensor_linux::procfs::parse_net_line;

use super::runner::{Nft, Query};

pub(super) fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !matches!(
            v4.octets(),
            [0 | 10 | 127 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [169, 254, ..]
                | [172, 16..=31, ..]
                | [192, 168, ..]
                | [192, 0, 0 | 2, _]
                | [192, 31, 196, _]
                | [192, 52, 193, _]
                | [192, 88, 99, _]
                | [192, 175, 48, _]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
        ),
        IpAddr::V6(v6) => {
            let [a, b, c, ..] = v6.segments();
            (0x2000..0x4000).contains(&a)
                && !matches!(
                    (a, b, c),
                    (0x2001, 0..=0x1ff | 0xdb8, _)
                        | (0x2002 | 0x3ffe, _, _)
                        | (0x2620, 0x4f, 0x8000)
                        | (0x3fff, 0..=0xfff, _)
                )
        }
    }
}

fn namespace(task: &str) -> Option<(u64, u64)> {
    let file = File::open(format!("/proc/{task}/ns/net")).ok()?;
    let meta = file.metadata().ok()?;
    (i128::from(rustix::fs::fstatfs(&file).ok()?.f_type) == 0x6e73_6673)
        .then_some((meta.dev(), meta.ino()))
}

// The caller already proves the initial PID namespace. Use the network
// namespace of host init, never a network namespace selected by the alert.
pub(super) fn host_network(pid: u32) -> bool {
    let Some(init) = namespace("1") else {
        return false;
    };
    pid > 1 && namespace("thread-self") == Some(init) && namespace(&pid.to_string()) == Some(init)
}

fn stat(pid: u32) -> Option<Stat> {
    let mut bytes = Vec::new();
    File::open(format!("/proc/{pid}/stat"))
        .ok()?
        .take(4097)
        .read_to_end(&mut bytes)
        .ok()?;
    let s = parse_stat(&bytes).ok()?;
    (bytes.len() <= 4096 && s.pid == pid && !s.exiting && !s.kernel_thread).then_some(s)
}

pub(super) fn host_process(key: ProcessKey) -> bool {
    let current = || stat(key.pid()).and_then(|s| s.start_ns()) == Some(key.start_ns());
    key.start_ns() != 0 && current() && host_network(key.pid()) && current()
}

fn local_operator(mut pid: u32, deadline: Instant) -> Option<()> {
    for _ in 0..64 {
        if Instant::now() >= deadline {
            return None;
        }
        if pid == 1 {
            return Some(());
        }
        let s = stat(pid)?;
        let name = s.comm.as_bytes();
        if name.starts_with(b"sshd") || name.starts_with(b"dropbear") || name.starts_with(b"mosh") {
            return None;
        }
        pid = s.ppid?;
    }
    None
}

fn table(name: &str, deadline: Instant) -> Option<String> {
    const MAX: usize = 2 * 1024 * 1024;
    if Instant::now() >= deadline {
        return None;
    }
    let mut text = String::new();
    let n = File::open(format!("/proc/thread-self/net/{name}"))
        .ok()?
        .take(u64::try_from(MAX).ok()? + 1)
        .read_to_string(&mut text)
        .ok()?;
    (n <= MAX && text.ends_with('\n') && Instant::now() < deadline).then_some(text)
}

fn via_gateway4(ip: Ipv4Addr, routes: &str, trie: &str) -> Option<()> {
    // A local /32 need not have a corresponding link route in the main table.
    if !trie.lines().any(|l| l == "Local:")
        || trie
            .split_ascii_whitespace()
            .any(|s| s.parse::<Ipv4Addr>() == Ok(ip))
    {
        return None;
    }
    let mut rows = routes.lines();
    if !rows.next()?.starts_with("Iface") {
        return None;
    }
    let addr = u32::from_ne_bytes(ip.octets());
    let mut routed = false;
    for row in rows {
        let mut columns = row.split_ascii_whitespace();
        let dest = u32::from_str_radix(columns.nth(1)?, 16).ok()?;
        let gateway = u32::from_str_radix(columns.next()?, 16).ok()?;
        let flags = u32::from_str_radix(columns.next()?, 16).ok()?;
        let mask = u32::from_str_radix(columns.nth(3)?, 16).ok()?;
        if addr == gateway {
            return None;
        }
        if addr & mask == dest {
            if gateway == 0 || flags & 3 != 3 {
                return None;
            }
            routed = true;
        }
    }
    routed.then_some(())
}

fn via_gateway6(ip: Ipv6Addr, routes: &str) -> Option<()> {
    let addr = u128::from(ip);
    let mut routed = false;
    for row in routes.lines() {
        let mut columns = row.split_ascii_whitespace();
        let dest = u128::from_str_radix(columns.next()?, 16).ok()?;
        let prefix = u32::from_str_radix(columns.next()?, 16).ok()?;
        let gateway = u128::from_str_radix(columns.nth(2)?, 16).ok()?;
        let flags = u32::from_str_radix(columns.nth(3)?, 16).ok()?;
        if prefix > 128 || gateway == addr {
            return None;
        }
        // The kernel includes an unreachable ::/0 sentinel in this table.
        if flags & 1 == 0 {
            continue;
        }
        if (addr ^ dest).leading_zeros() >= prefix {
            if gateway == 0 {
                return None;
            }
            routed = true;
        }
    }
    routed.then_some(())
}

fn no_session(ip: IpAddr, text: &str, v6: bool) -> Option<()> {
    let mut rows = text.lines();
    if !rows.next()?.contains("local_address") {
        return None;
    }
    for row in rows {
        let entry = parse_net_line(row.as_bytes(), v6).ok()?;
        // Include mapped addresses, nonstandard SSH ports and connected UDP.
        if entry.local.ip().to_canonical() == ip || entry.remote.ip().to_canonical() == ip {
            return None;
        }
    }
    Some(())
}

fn contains(ip: IpAddr, network: IpAddr, prefix: u32) -> Option<bool> {
    match (ip, network) {
        (IpAddr::V4(a), IpAddr::V4(b)) if prefix <= 32 => {
            Some((u32::from(a) ^ u32::from(b)).leading_zeros() >= prefix)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) if prefix <= 128 => {
            Some((u128::from(a) ^ u128::from(b)).leading_zeros() >= prefix)
        }
        _ => None,
    }
}

fn nonlocal(ip: IpAddr, links: &Value) -> Option<()> {
    let mut seen = false;
    for link in links.as_array()? {
        for addr in link.get("addr_info")?.as_array()? {
            let local: IpAddr = addr.get("local")?.as_str()?.parse().ok()?;
            if local.to_canonical() == ip || addr.get("peer").is_some() {
                return None;
            }
            if local.is_ipv4() == ip.is_ipv4() {
                let prefix = u32::try_from(addr.get("prefixlen")?.as_u64()?).ok()?;
                if contains(ip, local, prefix)? {
                    return None;
                }
                seen = true;
            }
        }
    }
    seen.then_some(())
}

// Support only the ordinary local/main/default lookup chain. Selectors,
// policy rules, missing rows or an unknown output dialect are not proof.
fn standard_rules(rules: &Value, v6: bool) -> Option<()> {
    let rows = rules.as_array()?;
    let expected = [(0, "local"), (32766, "main"), (32767, "default")];
    if rows.len() != 3 && !(v6 && rows.len() == 2) {
        return None;
    }
    for (row, (priority, table)) in rows.iter().zip(expected) {
        if row.get("priority")?.as_u64()? != priority
            || row.get("src")?.as_str()? != "all"
            || row.get("table")?.as_str()? != table
            || row
                .as_object()?
                .keys()
                .any(|k| !matches!(k.as_str(), "priority" | "src" | "table" | "protocol"))
        {
            return None;
        }
    }
    Some(())
}

// Require an unambiguous route via one gateway, not just a default route
// from /proc. Check every table, even for gateways of unrelated prefixes.
fn all_routes(ip: IpAddr, routes: &Value, v6: bool) -> Option<()> {
    let mut routed = false;
    let width = if v6 { 128 } else { 32 };
    let rows = routes.as_array()?;
    if rows.is_empty() {
        return None;
    }
    for row in rows {
        // In particular, reject multipath, via, nhid, encap and source routing.
        if row.as_object()?.keys().any(|k| {
            !matches!(
                k.as_str(),
                "type"
                    | "dst"
                    | "gateway"
                    | "dev"
                    | "table"
                    | "protocol"
                    | "scope"
                    | "prefsrc"
                    | "metric"
                    | "flags"
                    | "pref"
                    | "expires"
                    | "mtu"
            )
        }) || !row.get("flags")?.as_array()?.is_empty()
            || row.get("dev")?.as_str()?.is_empty()
        {
            return None;
        }
        let table = match row.get("table") {
            None => "main",
            Some(t) => t.as_str()?,
        };
        if !matches!(table, "local" | "main" | "default") {
            return None;
        }
        for field in ["gateway", "prefsrc"] {
            if let Some(value) = row.get(field) {
                let address: IpAddr = value.as_str()?.parse().ok()?;
                if address.is_ipv6() != v6
                    || address.is_unspecified()
                    || address.to_canonical() == ip
                {
                    return None;
                }
            }
        }
        let dst = row.get("dst")?.as_str()?;
        let matches = if dst == "default" {
            ip.is_ipv6() == v6
        } else {
            let (network, prefix) = match dst.split_once('/') {
                Some((address, bits)) => (address, bits.parse::<u32>().ok()?),
                None => (dst, width),
            };
            let network: IpAddr = network.parse().ok()?;
            if network.is_ipv6() != v6 || prefix > width {
                return None;
            }
            ip.is_ipv6() == v6 && contains(ip, network, prefix)?
        };
        if matches {
            if routed
                || table != "main"
                || row.get("gateway").is_none()
                || row.get("type").is_some_and(|kind| kind != "unicast")
                || row
                    .get("scope")
                    .is_some_and(|scope| scope != "global" && scope != "universe")
            {
                return None;
            }
            routed = true;
        }
    }
    (routed || ip.is_ipv6() != v6).then_some(())
}

fn routing(ip: IpAddr, mut inspect: impl FnMut(Query) -> Option<Value>) -> Option<()> {
    nonlocal(ip, &inspect(Query::Addresses)?)?;
    // Reject even unused nexthop objects: the simple route view cannot
    // prove which path an indirection or resilient group would select.
    if !inspect(Query::Nexthops)?.as_array()?.is_empty() {
        return None;
    }
    standard_rules(&inspect(Query::Rules4)?, false)?;
    standard_rules(&inspect(Query::Rules6)?, true)?;
    all_routes(ip, &inspect(Query::Routes4)?, false)?;
    all_routes(ip, &inspect(Query::Routes6)?, true)
}

pub(super) fn safe(ip: IpAddr, operator: u32, deadline: Instant, nft: &mut Nft) -> Option<()> {
    local_operator(operator, deadline)?;
    routing(ip, |query| nft.inspect(query))?;
    match ip {
        IpAddr::V4(v4) => via_gateway4(
            v4,
            &table("route", deadline)?,
            &table("fib_trie", deadline)?,
        )?,
        IpAddr::V6(v6) => via_gateway6(v6, &table("ipv6_route", deadline)?)?,
    }
    for name in ["udp", "udp6", "tcp", "tcp6"] {
        no_session(ip, &table(name, deadline)?, name.ends_with('6'))?;
    }
    (Instant::now() < deadline).then_some(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn simple(query: Query) -> Option<Value> {
        let mut rules = json!([
            {"priority":0,"src":"all","table":"local"},
            {"priority":32766,"src":"all","table":"main"}
        ]);
        Some(match query {
            Query::Addresses => json!([{"addr_info":[
                {"local":"192.0.2.1","prefixlen":24},
                {"local":"2001:db8:1::1","prefixlen":64}
            ]}]),
            Query::Nexthops => json!([]),
            Query::Rules4 => {
                rules
                    .as_array_mut()?
                    .push(json!({"priority":32767,"src":"all","table":"default"}));
                rules
            }
            Query::Rules6 => rules,
            Query::Routes4 => json!([
                {"dst":"default","dev":"eth0","gateway":"192.0.2.2","flags":[]},
                {"dst":"192.0.2.0/24","dev":"eth0","scope":"link","flags":[]}
            ]),
            Query::Routes6 => json!([
                {"dst":"default","dev":"eth0","gateway":"fe80::1","flags":[]}
            ]),
        })
    }

    #[test]
    fn only_directly_proven_gateway_paths_pass() {
        let ip = "203.0.113.1".parse().unwrap();
        assert!(routing(ip, simple).is_some());
        assert!(routing("2001:db8:2::1".parse().unwrap(), simple).is_some());
        assert!(routing("192.0.2.1".parse().unwrap(), simple).is_none());
        assert!(routing("2001:db8:1::2".parse().unwrap(), simple).is_none());
        for extra in [
            json!({"dst":"198.51.100.0/24","gateway":ip,"dev":"eth0","flags":[]}),
            json!({"dst":"default","table":"123","gateway":ip,"dev":"eth0","flags":[]}),
            json!({"dst":"default","multipath":[{"gateway":ip}],"dev":"eth0","flags":[]}),
            json!({"dst":"default","nexthops":[{"via":ip}],"dev":"eth0","flags":[]}),
            json!({"dst":"default","nhid":1,"dev":"eth0","flags":[]}),
            json!({"dst":"203.0.113.0/24","dev":"eth0","flags":[]}),
            json!({"dst":"203.0.113.0/99","dev":"eth0","flags":[]}),
        ] {
            let mut routes = simple(Query::Routes4).unwrap();
            routes.as_array_mut().unwrap().push(extra);
            assert!(all_routes(ip, &routes, false).is_none());
        }
    }

    #[test]
    fn reject_custom_rules_nexthops_and_incomplete_evidence() {
        let ip = "203.0.113.1".parse().unwrap();
        assert!(
            routing(ip, |q| match q {
                Query::Nexthops => Some(json!([{"id":1,"via":ip}])),
                other => simple(other),
            })
            .is_none()
        );
        assert!(
            routing(ip, |q| match q {
                Query::Routes6 => None,
                other => simple(other),
            })
            .is_none()
        );
        let mut rules = simple(Query::Rules4).unwrap();
        rules[1]["fwmark"] = json!(1);
        assert!(standard_rules(&rules, false).is_none());
        rules = simple(Query::Rules6).unwrap();
        rules[1]["table"] = json!(123);
        assert!(standard_rules(&rules, true).is_none());
    }

    #[test]
    fn exclude_private_reserved_and_mapped() {
        for addr in [
            "127.0.0.1",
            "10.0.0.0",
            "100.64.0.0",
            "169.254.0.0",
            "192.0.2.1",
            "198.18.0.0",
            "203.0.113.1",
            "224.0.0.1",
            "::1",
            "::ffff:192.0.2.1",
            "fc00::1",
            "fe80::1",
            "2001:db8::1",
            "2002::1",
            "3fff::1",
            "ff02::1",
        ] {
            assert!(!public(addr.parse().unwrap()), "{addr}");
        }
    }

    #[test]
    fn exclude_gateways_link_routes_and_local_addresses() {
        let ip = Ipv4Addr::new(192, 0, 2, 1);
        let addr = u32::from_ne_bytes(ip.octets());
        let routes = "Iface Destination Gateway Flags RefCnt Use Metric Mask\neth0 0 1 3 0 0 0 0\n";
        assert!(via_gateway4(ip, routes, "Local:\n").is_some());
        assert!(via_gateway4(ip, routes, "Local:\n  |-- 192.0.2.1\n").is_none());
        for row in [
            format!("0 {addr:X} 3 0 0 0 0"),
            format!("{addr:X} 0 1 0 0 0 FFFFFFFF"),
        ] {
            assert!(via_gateway4(ip, &format!("{routes}eth0 {row}"), "Local:\n").is_none());
        }
        let v6 = "2001:db8::1".parse().unwrap();
        let routes = "0 0 0 0 1 0 0 0 3 eth0\n";
        assert!(via_gateway6(v6, routes).is_some());
        let local = format!("{routes}20010db8000000000000000000000000 40 0 0 0 0 0 0 1 eth0");
        assert!(via_gateway6(v6, &local).is_none());
    }

    #[test]
    fn any_matching_socket_or_malformed_row_fails_closed() {
        let ip = Ipv4Addr::new(192, 0, 2, 1);
        let addr = u32::from_ne_bytes(ip.octets());
        let text = format!("sl local_address\n0: 00000000:0050 {addr:08X}:ABCD 01 0 0 0 0 0 12\n");
        assert!(no_session(ip.into(), &text, false).is_none());
        assert!(no_session(Ipv4Addr::LOCALHOST.into(), &text, false).is_some());
        assert!(no_session(ip.into(), "sl local_address\n?", false).is_none());
    }
}
