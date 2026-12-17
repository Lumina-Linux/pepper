# Pepper Roadmap & Planned Improvements

This document tracks planned enhancements for scaling Pepper from small/medium fleets (1–500 nodes) to large multi-thousand-node and high-availability deployments while preserving its single-dependency, static-binary philosophy.

## v1.5 — Large-Fleet Scalability & Self-Updating Minions (500 – 3,000+ Nodes)

- [x] **Master-Driven Minion Self-Upgrade (`minion.upgrade`):** Automatically align minion binaries (and optionally `pepper-call`) with the running `pepper-master` version using each minion's `pepper_version`, `kernel`, and `arch` grains:
  - **Local binary staging on Master:** Serve matching release binaries (`pepper-minion-linux-amd64`, `pepper-minion-linux-arm64`) from a configurable directory (e.g. `/var/lib/pepper/releases/<version>/`) over the existing mTLS 1.3 tunnel (using chunked transfer).
  - **Cryptographic verification & pre-swap smoke test:** Write to a temporary file on the same mount, verify the expected **SHA256** digest, and execute `<tmp> --version` to confirm binary integrity, architecture compatibility, and expected version before touching the live executable.
  - **Atomic swap, backup & clean restart:** Back up the current binary to `<exe>.prev`, perform an atomic `os.Rename` (safe on running Linux binaries without `ETXTBSY`), reply to the master, and exit cleanly for `systemd` (`Restart=always`) or `syscall.Exec` self-restart.
  - **Safe rollout modes:**
    - *On-demand (default):* `pepper '*' minion.upgrade test=True` to audit outdated minions, and `pepper '*' minion.upgrade --batch 10%` for canary/rolling upgrades.
    - *Optional automatic policy (`auto_upgrade_minions: true`):* Concurrency-limited background upgrade queue when a minion connects with a mismatched `pepper_version`.
  - **Opt-in security boundary:** Guarded by `allow_self_upgrade: true` in `pepper-minion.yaml` (and compatible `ReadWritePaths` guidance for hardened `systemd` units).
- [x] **Minion Reconnect Backoff + Jitter:** Replace the fixed `5s` reconnect sleep in `cmd/minion/main.go` with exponential backoff (`2s` → `60s`) plus random jitter (±30%) to prevent TLS/RSA thundering-herd spikes when `pepper-master` restarts.
- [x] **Streaming CLI Results (NDJSON):** Stream per-minion responses from `pepper-master` to `pepper` over the Unix socket as each minion completes instead of buffering the entire response slice in memory until the slowest host finishes.
- [x] **SHA256 Pre-Check & Chunked Transfer for `file.managed`:** Send the target file's SHA256 digest before transferring file contents so unchanged hosts skip payload transfer, and support chunked streaming for large files.
- [x] **Master Concurrency Guard & In-Memory State/Pillar Cache:** Add a configurable `max_concurrent_targets` / default batch ceiling on the master, plus an in-memory cache for `.pps`, `groups.yaml`, and pillar files invalidated by file `mtime` or `SIGHUP`.
- [x] **Configurable `max_pending_csrs`:** Promote `maxPendingCSRs` (currently hardcoded to `100`) to a YAML config option in `pepper-master.yaml` to support large burst enrollments (e.g., Terraform/cloud-init clusters).
- [x] **Per-Minion Job Cache Layout:** Split job cache storage from a single JSON file per JID into per-minion files (`<jobs_dir>/<jid>/<minion_id>.json`) with configurable retention so large `state.highstate` runs do not serialize multi-megabyte monolithic files.
- [x] **Observability & Systemd Scaling Defaults:**
  - Raise `LimitNOFILE=65536` in `contrib/systemd/pepper-master.service`.
  - Add an optional lightweight `/metrics` endpoint (Prometheus text format, stdlib only) exposing connected minions, reconnect rate, active jobs, command latency, and certificates nearing expiry.

## v1.5.1 — Cryptographic Modernization, Automatic Upgrade Rollback & Scale Benchmarks

- [x] **Ed25519 PKI by Default (Backward-Compatible):** Generate Ed25519 keys (PKCS#8) by default for Master Root CA, `server.key`, `client.key`, and mTLS auto-renewals, while continuing to load and sign legacy RSA 2048+/4096 and ECDSA P-256+ keys transparently.
- [x] **Automatic Post-Upgrade Rollback Watchdog:** Persist a `.upgrade-pending` sentinel before replacing `pepper-minion`; if the newly launched binary fails to complete mTLS 1.3 registration with the Master within 60 seconds (or crashes 3 consecutive times on startup), automatically restore `.prev` and restart.
- [x] **Reproducible 1,000-Minion mTLS 1.3 Scale Benchmark:** Include an opt-in Go benchmark (`PEPPER_SCALE_BENCH=1 go test -v -run TestScaleBenchmark ./cmd/master`) publishing real memory, goroutine, handshake, and NDJSON-streamed `test.ping` numbers.

## v2.0 — High Availability & Multi-Region Topology (3,000 – 20,000+ Nodes)

- [ ] **Native Multi-Master Support in `pepper-minion`:** Allow `masters: [master1:4505, master2:4505]` in `pepper-minion.yaml`, launching one independent mTLS 1.3 daemon goroutine per master. Because Pepper uses standard X.509 PKI, any master sharing the same CA and Git-synced state/pillar trees can authenticate and manage minions without proprietary key-sync protocols.
- [ ] **Active-Passive HA Reference Architecture:** Document a turnkey Active-Passive setup using a shared Root CA, Git-synced `/srv/pepper`, and a TCP VIP (Keepalived / HAProxy).
- [ ] **Optional External Job Returners:** Support forwarding job results to an external store (webhook / SQLite / PostgreSQL) for long-term auditing and shared Multi-Master job history.
- [ ] **Hierarchical Relay / Syndic Mode:** Optional regional `pepper-relay` / master-of-masters fan-out for multi-datacenter or 10,000+ node deployments.
