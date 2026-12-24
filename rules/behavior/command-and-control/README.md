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
- The process sensor reports outbound TCP connects. While no sensor reports
  `net.accept`, inbound connections do not match. UDP is not covered.
- Domains are not matched.

### Setup

The default pack ships **no IP list**: this repository has no source with a
checked licence, and it does not make addresses up. Without a list the rule
loads and never matches. To use it, put your own list in the local rules
directory (`rules.local_dir`, by default `/etc/syte/rules.d`) as a file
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
`ioc.ip` counts the loaded addresses and networks. A list that does not parse
is skipped, logged and counted in `ioc.local_skipped`; the others still load. Format and limits:
[IOC-LISTS.md](../../../docs/architecture/IOC-LISTS.md). Check that you may
use a third-party list before you copy it.

The [guest scenario](../../../tests/scenarios/README.md) connects to loopback
addresses only.
