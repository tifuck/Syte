# crates/response

Linux backend for [manual response](../../docs/architecture/RESPONSE.md).
No rule or event handler invokes the manual executor. The agent's
`control::manual` worker owns `Policy`, authenticates local root, checks
revisions and exemptions with the store and manages one-use previews that
expire after 60 seconds including system suspend. It requires a live Linux
`SO_PEERPIDFD` on x86_64 or aarch64.

- `Policy::prepare` checks eligibility and resolves a bounded `Plan`
  without acting. The operator supplies no target. Forward apply requires
  configured `protect`; `audit` is the default. Recovery instead needs the
  matching private receipt and its own confirmed preview.
- The worker commits an audit intent before calling `Policy::execute`.
  Execution consumes the plan and rechecks the live selection. The worker
  records the outcome. An unresolved intent is not proof of an effect.
- `process` pins each reviewed task with a pidfd and checks identity,
  layout, login scope and credentials. Same-layout re-exec can go
  undetected. Only `kill-tree` accepts multiple tasks (up to 32). Kill
  cannot be undone. Resume requires a single `done` suspension.
- `vault` requires exact path spelling and pre-existing active fs-verity
  in both directions, then moves the inode without replacement on the same
  mount. Earlier entries without this proof are unsupported.
- `network` requires iproute2 JSON for route checks and uses `nft` to drop
  only `ct state new` traffic for one evidenced public peer on input, output
  and forward, including container transit, for ten minutes.

The `preexec` module provides read-only actor and policy checks and an
independent rate limiter for the agent's [lab responder](../../docs/architecture/RESPONSE.md#experimental-pre-exec-denial).
It installs no mark, answers no permission event and grants no manual
approval. See [CLI and recovery](../ctl/README.md#manual-response).
Automatic rule response and host isolation are not part of this backend.
