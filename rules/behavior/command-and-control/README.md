# Linux command and control rules

## LNX-C2-0001

[LNX-C2-0001](LNX-C2-0001.yaml) (T1071) reports a `net.connect` or
`net.accept` event whose remote address is in an active IP indicator list
(`net.remote.ioc`, [RULES.md](../../../docs/architecture/RULES.md) 4.9). It
is experimental and audit only, with no response actions.

- An outbound match is a connection attempt. A refused or unanswered one
  matches too; the alert does not show success or transferred data.
- The severity is the rule's, not the list's. The verdict is only as good as
  the list: addresses are shared and reassigned.
- With `agent.network_monitor`, a successful TCP accept can match too.
  Neither a listening socket nor a handshake alone is an accept. Check
  `tcp_accept` in `syte-ctl network` separately from the default connect hook.
- This rule covers neither UDP nor domains. The [network audit detector](../../../docs/architecture/DETECTION.md#network-audit)
  uses separately approved lists for those. Its approved IP matches can
  also add TCP hits here without replacing ordinary rule lists.

### Setup

The default pack ships **no IP list**: this repository has no source with a
checked licence, and it does not make addresses up. Without a list the rule
loads and never matches. Put an ordinary list in the local rules directory
(`rules.local_dir`, by default `/etc/syte/rules.d`) as a file
named `<id>.ioc.txt`, owned by root and writable by root only. For example
`local-c2.ioc.txt`, with documentation addresses:

```text
#ioc-list 1
#type: ip
#id: local-c2
#source: in-house
#license: MIT OR Apache-2.0

192.0.2.10 Example address
198.51.100.0/24 Example network
2001:db8::/32
```

Then reload the agent (`systemctl reload syte-agent`). In `syte-ctl status`,
`ioc.ip` counts ordinary addresses and networks. A list that does not parse
is skipped, logged and counted in `ioc.local_skipped`; the others still load. Format and limits:
[IOC-LISTS.md](../../../docs/architecture/IOC-LISTS.md). Check that you may
use a third-party list before you copy it.

The [guest scenario](../../../tests/scenarios/README.md) connects to loopback
addresses only.

## LNX-C2-0002

[LNX-C2-0002](LNX-C2-0002.yaml) correlates two observations under one
process key: execution below `/dev/shm`, then an outbound TCP attempt within
60 seconds. It needs a complete resolved executable path and file identity,
not an argument or requested path. This high-severity, medium-confidence
sequence is experimental and audit only. Build tools can produce the same
events. Neither observation proves malicious intent.

It needs no IP list. It excludes ordinary listed destinations unless
`LNX-C2-0001` is `off`. A severity change does not disable that exclusion.
An approved-only hit does not suppress this sequence. The address filter
still excludes unspecified, loopback, private, shared, link-local,
site-local and multicast ranges, plus reserved high IPv4 addresses. An
address outside these ranges may still be on this host. The attempt does
not show that the destination was reached.

## LNX-C2-0003

[LNX-C2-0003](LNX-C2-0003.yaml) requires an executable file identity and a
`memfd` or `deleted` classification at exec, then an outbound TCP attempt
under the same process key within 60 seconds. It uses the same address and
indicator exclusions as `LNX-C2-0002`. A complete path below `/dev/shm`
stays with that rule even for a deleted executable.

This experimental audit-only sequence has high severity and medium
confidence. Sandboxes and self-updaters can trigger it. The process may
have executed another image before the attempt. The match proves neither
a successful connection nor malicious intent.
