//! Freeze a small set of local unicast endpoints for the socket filter.
//! Recheck before publishing a batch; topology changes require a new filter.

use std::fs::{self, File};
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;

const LIMIT: usize = 32;
const INVALID: io::ErrorKind = io::ErrorKind::InvalidData;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(in crate::daemon) struct Local {
    pub index: i32,
    pub ip: IpAddr,
    pub kind: u16,
    // Keep excluded addresses in the snapshot: they are not remote peers.
    pub excluded: Option<&'static str>,
}

fn small(path: impl AsRef<Path>, limit: u64) -> io::Result<String> {
    let mut text = String::new();
    File::open(path)?
        .take(limit + 1)
        .read_to_string(&mut text)?;
    if text.len() as u64 > limit {
        return Err(INVALID.into());
    }
    Ok(text)
}

// getifaddrs allocates for the entire namespace. SIOCGIFCONF instead
// fills a caller-sized IPv4 array. Leave room to detect a short dump.
#[allow(unsafe_code)]
fn ipv4(fd: &OwnedFd) -> io::Result<Vec<(String, Ipv4Addr)>> {
    #[repr(C)]
    struct IfConf {
        len: libc::c_int,
        requests: *mut libc::ifreq,
    }
    // SAFETY: ifreq contains only plain C data, valid with all bits zero.
    let mut requests: [libc::ifreq; LIMIT + 1] = unsafe { std::mem::zeroed() };
    let mut config = IfConf {
        len: i32::try_from(std::mem::size_of_val(&requests)).map_err(|_| INVALID)?,
        requests: requests.as_mut_ptr(),
    };
    // SAFETY: Linux ifconf is an int and a pointer-sized union. Both the
    // header and the full advertised ifreq array stay writable for ioctl.
    if unsafe { libc::ioctl(fd.as_raw_fd(), libc::SIOCGIFCONF, &mut config) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let used = usize::try_from(config.len).map_err(|_| INVALID)?;
    let stride = size_of::<libc::ifreq>();
    if !used.is_multiple_of(stride) || used / stride > LIMIT {
        return Err(INVALID.into());
    }
    let mut result = Vec::new();
    for request in &requests[..used / stride] {
        let name = request.ifr_name.map(|b| b as u8);
        let name = std::ffi::CStr::from_bytes_until_nul(&name).map_err(|_| INVALID)?;
        // SAFETY: SIOCGIFCONF fills the address member. IPv4 octets start
        // after the two port bytes of sockaddr_in's data.
        let addr = unsafe { request.ifr_ifru.ifru_addr };
        if i32::from(addr.sa_family) != libc::AF_INET {
            return Err(INVALID.into());
        }
        let [_, _, a, b, c, d, ..] = addr.sa_data.map(|v| v as u8);
        result.push((
            name.to_str().map_err(|_| INVALID)?.to_owned(),
            Ipv4Addr::new(a, b, c, d),
        ));
    }
    Ok(result)
}

fn ipv6() -> io::Result<Vec<(i32, Ipv6Addr)>> {
    let text = match small("/proc/net/if_inet6", 4096) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        result => result?,
    };
    let mut result = Vec::new();
    for line in text.lines() {
        let mut fields = line.split_ascii_whitespace();
        let address = fields.next().ok_or(INVALID)?;
        let index = i32::from_str_radix(fields.next().ok_or(INVALID)?, 16).map_err(|_| INVALID)?;
        let flags = u32::from_str_radix(fields.nth(2).ok_or(INVALID)?, 16).map_err(|_| INVALID)?;
        if address.len() != 32 || result.len() == LIMIT {
            return Err(INVALID.into());
        }
        // Tentative and duplicate addresses are not evidence of locality.
        if flags & 0x48 == 0 {
            let bits = u128::from_str_radix(address, 16).map_err(|_| INVALID)?;
            result.push((index, Ipv6Addr::from(bits)));
        }
    }
    Ok(result)
}

// Only these fixed diagnostics may cross the capture boundary into logs.
#[derive(Debug)]
struct Gap(&'static str);

impl std::fmt::Display for Gap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Gap {}

pub(in crate::daemon) fn reason(error: &io::Error) -> &'static str {
    match error.get_ref().and_then(|e| e.downcast_ref::<Gap>()) {
        Some(gap) => gap.0,
        None => "packet capture or local interface check failed",
    }
}

pub(in crate::daemon) const LOOPBACK: u16 = 772;

// Linux ARPHRD_NONE (TUN, WireGuard), PPP, TUNNEL, TUNNEL6, SIT, IPGRE, IP6GRE.
// Only the IP packet on the addressed point-to-point device is in scope.
fn tunnel(kind: u16) -> bool {
    matches!(kind, 65534 | 512 | 768 | 769 | 776 | 778 | 823)
}

fn excluded(kind: u16, flags: u32, forwarding: bool, bridged: bool) -> Option<&'static str> {
    const POINT_TO_POINT_NO_ARP: u32 = 0x10 | 0x80;
    match kind {
        _ if bridged => Some("bridge or enslaved interface present"),
        LOOPBACK => None,
        _ if forwarding => Some("IP forwarding enabled"),
        1 => None, // ARPHRD_ETHER
        k if tunnel(k) && flags & POINT_TO_POINT_NO_ARP == POINT_TO_POINT_NO_ARP => None,
        _ => Some("unsupported link type"),
    }
}

// SIOCGIFCONF supplies an address label, not necessarily the device name.
// Only normalize a numeric alias with an exact sysfs device-name prefix.
fn matches_device(label: &str, name: &str) -> bool {
    match label.split_once(':') {
        None => label == name,
        Some((base, alias)) => {
            base == name && !alias.is_empty() && alias.bytes().all(|b| b.is_ascii_digit())
        }
    }
}

fn verified(mut result: Vec<Local>, expected: usize) -> io::Result<Vec<Local>> {
    result.sort_unstable_by_key(|local| (local.ip, local.index));
    if result.len() != expected {
        return Err(io::Error::other(Gap(
            "unmatched interface or address label",
        )));
    }
    for group in result.chunk_by_mut(|a, b| a.ip == b.ip) {
        if group.len() > 1 {
            for local in group {
                local.excluded = Some("ambiguous local address");
            }
        }
    }
    if result.iter().all(|local| local.excluded.is_some()) {
        let reason = result.first().and_then(|local| local.excluded);
        return Err(io::Error::other(Gap(
            reason.unwrap_or("missing local addresses")
        )));
    }
    Ok(result)
}

fn forwarding(name: &str, ipv6: bool) -> io::Result<[bool; 2]> {
    let v4 = small(format!("/proc/sys/net/ipv4/conf/{name}/forwarding"), 8)?.trim() != "0";
    if !ipv6 {
        return Ok([v4, false]);
    }
    let base = format!("/proc/sys/net/ipv6/conf/{name}");
    let v6 = small(format!("{base}/forwarding"), 8)?.trim() != "0";
    // Newer kernels can enable forwarding per device even when 'all' is off.
    let forced = match small(format!("{base}/force_forwarding"), 8) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        result => result?.trim() != "0",
    };
    Ok([v4, v6 || forced])
}

pub(in crate::daemon) fn snapshot(fd: &OwnedFd) -> io::Result<Vec<Local>> {
    let v4 = ipv4(fd)?;
    let v6 = ipv6()?;
    let mut result = Vec::new();
    let mut routed = forwarding("all", !v6.is_empty())?;
    for (n, entry) in fs::read_dir("/sys/class/net")?.enumerate() {
        if n == LIMIT {
            return Err(INVALID.into());
        }
        let entry = entry?;
        let name = entry.file_name().into_string().map_err(|_| INVALID)?;
        let path = entry.path();
        // A forwarded packet can carry the host's own source after SNAT.
        // Check every ingress device, even ones with no assigned address.
        let ingress = forwarding(&name, !v6.is_empty())?;
        routed[0] |= ingress[0];
        routed[1] |= ingress[1];
        let bridged = path.join("bridge").try_exists()? || path.join("master").try_exists()?;
        let index = small(path.join("ifindex"), 16)?
            .trim()
            .parse::<i32>()
            .map_err(|_| INVALID)?;
        let kind = small(path.join("type"), 16)?
            .trim()
            .parse()
            .map_err(|_| INVALID)?;
        let flags = if tunnel(kind) {
            let flags = small(path.join("flags"), 16)?;
            u32::from_str_radix(flags.trim().strip_prefix("0x").ok_or(INVALID)?, 16)
                .map_err(|_| INVALID)?
        } else {
            0
        };
        let ips = v4
            .iter()
            .filter(|(dev, _)| matches_device(dev, &name))
            .map(|(_, ip)| IpAddr::V4(*ip))
            .chain(
                v6.iter()
                    .filter(|(dev, _)| *dev == index)
                    .map(|(_, ip)| IpAddr::V6(*ip)),
            );
        for ip in ips {
            if index <= 0 || ip.is_loopback() != (kind == LOOPBACK) || result.len() == LIMIT {
                return Err(INVALID.into());
            }
            result.push((index, ip, kind, flags, bridged));
        }
    }
    let locals = result
        .into_iter()
        .map(|(index, ip, kind, flags, bridged)| Local {
            index,
            ip,
            kind,
            excluded: excluded(kind, flags, routed[usize::from(ip.is_ipv6())], bridged),
        })
        .collect();
    verified(locals, v4.len() + v6.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numeric_labels_match_only_their_device_and_missing_addresses_fail_closed() {
        assert!(matches_device("eth0", "eth0"));
        assert!(matches_device("eth0:1", "eth0"));
        for label in ["eth0:", "eth0:1:2", "eth01:1", "eth0:other", "eth1:1"] {
            assert!(!matches_device(label, "eth0"));
        }
        let local = Local {
            index: 1,
            ip: Ipv4Addr::LOCALHOST.into(),
            kind: LOOPBACK,
            excluded: None,
        };
        assert!(verified(vec![local], 1).is_ok());
        assert!(verified(vec![local], 2).is_err());
        assert!(verified(vec![local, local], 2).is_err());
    }

    #[test]
    fn mixed_topology_excludes_only_unproven_endpoints() {
        for kind in [65534, 512, 768, 769, 776, 778, 823] {
            assert_eq!(excluded(kind, 0x90, false, false), None);
            for flags in [0x10, 0x80] {
                assert!(excluded(kind, flags, false, false).is_some());
            }
            assert!(excluded(kind, 0x90, true, false).is_some());
            assert!(excluded(kind, 0x90, false, true).is_some());
        }
        let local = Local {
            index: 1,
            ip: Ipv4Addr::LOCALHOST.into(),
            kind: LOOPBACK,
            excluded: excluded(LOOPBACK, 0, true, false),
        };
        let bridge = Local {
            index: 2,
            ip: Ipv4Addr::new(192, 0, 2, 1).into(),
            kind: 1,
            excluded: excluded(1, 0, false, true),
        };
        let duplicate = Local {
            index: 3,
            excluded: None,
            ..bridge
        };
        let addresses = verified(vec![bridge, local, duplicate], 3).unwrap();
        assert_eq!(addresses[0], local);
        assert!(addresses[0].excluded.is_none());
        assert!(addresses[1..].iter().all(|a| a.excluded.is_some()));
        assert!(verified(vec![bridge], 1).is_err());
    }

    #[test]
    fn topology_gaps_have_only_fixed_diagnostics() {
        assert_eq!(excluded(1, 0, false, false), None);
        assert_eq!(excluded(LOOPBACK, 0, false, false), None);
        for (kind, forwarding, bridged, expected) in [
            (1, true, false, "IP forwarding enabled"),
            (1, false, true, "bridge or enslaved interface present"),
            (65534, false, false, "unsupported link type"),
        ] {
            let gap = excluded(kind, 0, forwarding, bridged).unwrap();
            let error = io::Error::other(Gap(gap));
            assert_eq!(reason(&error), expected);
        }
        let error = io::Error::other("untrusted detail");
        assert_eq!(
            reason(&error),
            "packet capture or local interface check failed"
        );
    }
}
