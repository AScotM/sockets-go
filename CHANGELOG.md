# Changelog

## 4.0.0 — 2027-01-01

Complete rebuild of the original sockets-go versions.

- Generic sockstat/sockstat6 counter parsing with explicit source health.
- Native-endian IPv4/IPv6 decoding and protocol-aware socket states.
- TCP, UDP, UDP-Lite, raw and UNIX socket inventories.
- Queue and memory accounting, including distinct listening backlog semantics.
- Optional descriptor-to-inode PID ownership, shared FD handling, real UID,
  cgroup v2 path and systemd unit-name hint.
- Network namespace selection through a local process PID.
- Filters for protocol, family, state, addresses, ports, UID and owning PID.
- Deterministic sorting, inventory limits, details and summary-only output.
- JSON Lines, pretty single snapshots, bounded watch mode and sampled changes.
- Graceful signal handling, source status, strict mode and terminal sanitization.
- Standard-library-only Go module, Makefile, parser fixtures and tests.

Breaking changes: use go run . or build the module as a whole; the JSON schema
has changed; the legacy log-level flag has been removed.
