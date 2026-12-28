# crates/response

Linux backend for [manual response](../../docs/architecture/RESPONSE.md).
The action names describe guarded requests, not guaranteed effects. See
[live coverage](../../docs/status/README.md#experimental-manual-response).
No rule or event handler invokes the manual executor. The agent's
`control::manual` worker owns `Policy`, authenticates local root, checks
revisions and exemptions with the store and manages one-use previews that
expire after 60 seconds including system suspend. It requires a live Linux
`SO_PEERPIDFD` on x86_64 or aarch64. The agent, not `Policy`, enforces the
[portable upgrade interlock](../../docs/architecture/UPDATES.md#transactional-upgrade)
for preview, apply and receipt-based recovery.

- `Policy::prepare` checks eligibility and resolves a bounded `Plan`
  without acting. The operator supplies no target. Forward apply requires
  configured `protect`; `audit` is the default. Recovery instead needs the
  matching private receipt and its own confirmed preview.
- Forward requests need a recent, unacknowledged, event-backed alert from
  this agent boot. Passive scan matches supply no target. Even critical
  alerts face [exemption checks](../../docs/architecture/ALLOWLISTS.md#5-where-the-check-runs);
  any live entry blocks forward tree actions.
- The worker commits an audit intent before calling `Policy::execute`.
  Execution consumes the plan and rechecks the live selection. The worker
  requests audit finalization. An unresolved intent is not proof of an
  effect. Failure can leave partial effects without a usable recovery receipt.
- `process` pins each reviewed task with a pidfd and checks identity,
  layout, login scope and credentials. Same-layout re-exec can go
  undetected. Only `kill-tree` accepts multiple tasks (up to 32). Both kill
  actions are irreversible and require high confidence, which the default
  pack alone does not supply. Resume requires a single `done` suspension.
- `vault` requires a root:root, single-link regular file up to 64 MiB,
  an exact original path directly under `/tmp` or `/var/tmp` and pre-existing
  active fs-verity in both directions. Moves stay on one mount without
  replacement. The best-effort [restore rescan](../ctl/README.md#scan)
  skips files over 32 MiB and returns no verdict to the operator.
- For `block-ip`, `network` needs one outbound TCP attempt, not a sequence
  or proof of success. It requires iproute2 JSON for route checks and uses
  `nft` to drop only `ct state new` traffic for one evidenced public peer
  on input, output and forward, including container transit. The timeout is
  ten minutes; Syte does not repair a ruleset flush.

The `preexec` module provides read-only actor and policy checks and an
independent rate limiter for the agent's [lab responder](../../docs/architecture/RESPONSE.md#experimental-pre-exec-denial).
It installs no mark, answers no permission event and grants no manual
approval. See [CLI and recovery](../ctl/README.md#manual-response).
Automatic rule response and host isolation are not part of this backend.
