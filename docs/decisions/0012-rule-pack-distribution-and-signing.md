# 0012. Rule-pack distribution and signing

- Status: Accepted
- Date: 2026-12-12
- Task: P0.1.9 (answers Q9)

## Context

Automatic rule and signature updates arrive in v1 (P6.7.3). There is no
vendor server (ADR-0007) and hosting must be free. An update channel is a
prime target: a forged or rolled-back pack could blind every agent.

## Decision

- Packs are published as release assets of the project's public repository,
  with a small manifest: channel, pack version, SHA-256 of the pack, minimum
  agent version. The update URL is configurable for mirrors and offline
  hosts.
- Signatures: Ed25519 in minisign format, detached, over the manifest. The
  agent verifies the signature and the pack hash before it parses or
  deserializes anything (yara-x 1.19.0 or later, see THREAT-MODEL.md).
  Verification in Rust; the crate is chosen in P6.7.3 after a license check
  (ADR-0009).
- Keys: the maintainer holds the signing key offline; it is never stored in
  CI or in the repository. The public key ships in the packages.
- Rotation (P6.2.2): agents trust at most two keys during a rotation window;
  the new key is announced in a pack signed by the old key.
- Downgrade protection: pack versions are monotonic per channel; the agent
  refuses older versions (P6.7.3).

## Alternatives considered

- **Sigstore keyless signing**: verification depends on external services
  and identity providers; poor fit for offline hosts.
- **GPG**: heavy tooling and a large attack surface for one signature check.
- **Signing in CI**: a CI compromise would expose the key.
- **Own update server**: out of scope (ADR-0007) and not free to run.

## Consequences

- Each rule release needs a manual signing step by the maintainer.
- P6.7.3 implements fetch and verification; P6.2.2 implements rotation.
