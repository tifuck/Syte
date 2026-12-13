//! Network payloads.

use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

use crate::NameText;

open_enum! {
    /// A transport protocol.
    ///
    /// Wire form: the lowercase name. Open set: a sensor may report another
    /// protocol by name, and a reader that does not know the name keeps it
    /// in [`Protocol::Other`] instead of failing.
    Protocol {
        /// TCP.
        Tcp => "tcp",
        /// UDP.
        Udp => "udp",
    }
}

closed_enum! {
    /// Which side opened a connection, seen from this host.
    ///
    /// Wire form: the lowercase name. Closed set: an unknown name is a
    /// decode error.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    Direction {
        /// This host connected out.
        Outbound => "outbound",
        /// A remote host connected in.
        Inbound => "inbound",
    }
}

/// Payload of `net.connect`, `net.accept`, `net.listen` and `net.close`: a
/// socket of the event's process.
///
/// Addresses are IPv4 or IPv6 socket addresses (`SocketAddr`). Which fields
/// are set depends on the kind: `net.connect` and `net.accept` have
/// `remote`, `net.listen` has `local` and no `remote` or `direction`,
/// `net.close` has what the sensor saw when the socket was open.
///
/// Wire form: `{"protocol":"tcp","direction":"outbound",
/// "local":"192.0.2.1:40000","remote":"[2001:db8::1]:443"}`; `protocol`
/// required, the others omitted when not known. IPv6 addresses are in
/// brackets and may carry a `%<scope id>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Connection {
    /// The transport protocol.
    pub protocol: Protocol,
    /// Who opened the connection.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direction: Option<Direction>,
    /// The local address and port.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local: Option<SocketAddr>,
    /// The remote address and port.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote: Option<SocketAddr>,
}

closed_enum! {
    /// The address family of a raw or packet socket.
    ///
    /// Wire form: the lowercase name. Closed set: an unknown name is a
    /// decode error.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    SocketFamily {
        /// A raw IPv4 socket.
        Inet => "inet",
        /// A raw IPv6 socket.
        Inet6 => "inet6",
        /// A packet socket (link layer, `AF_PACKET`; Linux-only).
        Packet => "packet",
    }
}

/// Payload of `net.raw_socket`: the event's process created a raw or packet
/// socket (a sniffing indicator).
///
/// Wire form: `{"family":"packet","protocol":<number>}`, both required.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RawSocket {
    /// The address family.
    pub family: SocketFamily,
    /// The protocol argument of `socket()`, in host byte order: an IP
    /// protocol number for raw IP sockets, an EtherType for packet sockets
    /// (`3` is `ETH_P_ALL`).
    pub protocol: u16,
}

/// Payload of `net.promisc`: a network interface entered or left
/// promiscuous mode.
///
/// Wire form: `{"interface":<Text>,"enabled":<bool>}`, both required.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Promisc {
    /// The interface name, for example `eth0`.
    pub interface: NameText,
    /// Whether promiscuous mode is now on.
    pub enabled: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check<T>(value: &T, json: &str)
    where
        T: Serialize + for<'de> Deserialize<'de> + PartialEq + std::fmt::Debug,
    {
        assert_eq!(serde_json::to_string(value).unwrap(), json);
        assert_eq!(&serde_json::from_str::<T>(json).unwrap(), value);
    }

    #[test]
    fn network_payloads_have_the_pinned_wire_form() {
        check(
            &Connection {
                protocol: Protocol::Tcp,
                direction: Some(Direction::Outbound),
                local: Some("192.0.2.1:40000".parse().unwrap()),
                remote: Some("[2001:db8::1]:443".parse().unwrap()),
            },
            concat!(
                r#"{"protocol":"tcp","direction":"outbound","#,
                r#""local":"192.0.2.1:40000","remote":"[2001:db8::1]:443"}"#
            ),
        );
        check(
            &Connection {
                protocol: Protocol::Udp,
                direction: None,
                local: Some("[fe80::1%2]:53".parse().unwrap()),
                remote: None,
            },
            r#"{"protocol":"udp","local":"[fe80::1%2]:53"}"#,
        );
        check(
            &RawSocket {
                family: SocketFamily::Packet,
                protocol: 3,
            },
            r#"{"family":"packet","protocol":3}"#,
        );
        check(
            &Promisc {
                interface: NameText::from("eth0"),
                enabled: true,
            },
            r#"{"interface":"eth0","enabled":true}"#,
        );
    }

    #[test]
    fn protocol_keeps_unknown_names() {
        assert_eq!(Protocol::from_name("tcp"), Ok(Protocol::Tcp));
        let sctp = Protocol::from_name("sctp").unwrap();
        assert!(matches!(sctp, Protocol::Other(_)));
        assert_eq!(sctp.as_str(), "sctp");
        assert_eq!(sctp.to_string(), "sctp");
        check(&sctp, r#""sctp""#);
        check(&Protocol::Udp, r#""udp""#);
        assert_eq!(
            serde_json::from_str::<Protocol>(r#""udp""#).unwrap(),
            Protocol::Udp
        );
    }

    #[test]
    fn rejects_malformed_network_payloads() {
        for bad in [
            "{}",
            r#"{"protocol":""}"#,
            r#"{"protocol":"TCP"}"#,
            r#"{"protocol":6}"#,
            r#"{"protocol":"tcp","direction":"sideways"}"#,
            r#"{"protocol":"tcp","remote":"192.0.2.1"}"#,
            r#"{"protocol":"tcp","remote":"example.com:80"}"#,
            r#"{"protocol":"tcp","remote":"192.0.2.1:65536"}"#,
            r#"{"protocol":"tcp","local":"2001:db8::1:80"}"#,
        ] {
            assert!(serde_json::from_str::<Connection>(bad).is_err(), "{bad}");
        }
        for bad in [
            r#"{"family":"unix","protocol":0}"#,
            r#"{"family":"inet","protocol":65536}"#,
            r#"{"family":"inet"}"#,
        ] {
            assert!(serde_json::from_str::<RawSocket>(bad).is_err(), "{bad}");
        }
        assert!(serde_json::from_str::<Promisc>(r#"{"interface":"eth0","enabled":1}"#).is_err());
    }
}
