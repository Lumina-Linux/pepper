<p align="center">
  <img src="assets/pepper-banner.jpg" alt="Pepper — Lightweight Orchestration & Configuration Management" width="780">
</p>

<p align="center">
  <a href="https://github.com/Lumina-Linux/pepper/actions/workflows/ci.yml"><img src="https://github.com/Lumina-Linux/pepper/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/Lumina-Linux/pepper/releases/latest"><img src="https://img.shields.io/github/v/release/Lumina-Linux/pepper?color=e63946&label=release" alt="Latest Release"></a>
  <a href="go.mod"><img src="https://img.shields.io/badge/Go-1.21+-00ADD8?logo=go&logoColor=white" alt="Go 1.21+"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/Lumina-Linux/pepper" alt="License: GPL-3.0-or-later"></a>
</p>

Lightweight, zero-bloat configuration management and remote execution orchestrator written in Go. Built as a modern, single-binary alternative to SaltStack with strict **mTLS 1.3** transport, **CSR-based** node enrollment, and **Master-authoritative** nodegroups.

## Architecture

Pepper maintains a clean, symmetric 4-binary design with a single external dependency (`gopkg.in/yaml.v3`):

* **Server side**
  * `pepper-master`: Persistent orchestrator daemon (mTLS 1.3 listener, CSR enrollment API, mtime-cached state/pillar renderer with `SIGHUP` flush, hot-reloaded Master nodegroups, per-minion job cache, optional Prometheus `/metrics`, Master-driven minion upgrades, structured logging, and NDJSON-streaming Unix control socket at `/run/pepper/pepper.sock`).
  * `pepper`: Master CLI utility that streams responses live as minions finish (`--out text|json|ndjson`), applies states (`--test` dry-run supported), upgrades minions, and manages keys/fingerprints.
* **Client side**
  * `pepper-minion`: Lightweight agent daemon that maintains a persistent, full-duplex multiplexed mTLS 1.3 tunnel (`request_id`) with exponential backoff + jitter reconnects (`2s` → `60s`), opt-in verified self-upgrade, and structured logging.
  * `pepper-call`: On-demand local execution utility (fetches rendered state plans over mTLS and applies them locally, including `--test` dry-run mode).

## Security Model

* **mTLS 1.3 with Ed25519 PKI:** All Master-Minion traffic is mutually authenticated using an auto-generated **Ed25519** Root CA (legacy RSA 2048+/4096 and ECDSA P-256+ keys remain fully supported for seamless upgrades). Minion identity is always derived from the signed certificate `CN`, never from self-reported text.
* **Exact Certificate Verification, Live Revocation & Auto-Renewal:** Every mTLS connection checks an exact byte-for-byte match against `accepted/<minion_id>.crt`, and `pepper key reject <minion_id>` immediately terminates active sessions. Client and server certificates automatically renew over mTLS 1.3 (`RENEW_CERT`) within 30 days of expiration with zero manual intervention.
* **Private Keys Never Leave the Node:** Minions generate their own **Ed25519** private key locally (`client.key`, PKCS#8) and submit a **Certificate Signing Request (CSR)** to the Master.
* **Master-Authoritative Nodegroups:** Group membership (for `@group` targeting, `top.pps`, and group Pillars) is defined on the Master in `groups.yaml` (or `nodegroups:` in `pepper-master.yaml`), hot-reloaded on every request. Compromised minions cannot self-assign into other groups.
* **Hybrid Enrollment & `master_finger` Pinning:**
  * *Manual Approval (Default):* Leave `enroll_token` empty. Incoming CSRs are signature-validated, rate-limited, and queued in `pending/` until approved with `pepper key accept <minion_id>`. Run `pepper key finger` on the Master and set `master_finger` in `pepper-minion.yaml` to pin the Master Root CA's SHA-256 fingerprint (**prevents CA spoofing** even over plain HTTP; enable `enroll_tls: true` on untrusted networks to also encrypt CSR metadata in transit).
  * *Zero-Touch Auto-Enrollment:* Set a shared `enroll_token` on Master and Minions, and enable `enroll_tls: true` on the Master (`https://` in `enroll_url`) to encrypt the token and CSR metadata in transit.
* **Hardened Local Control Socket:** Created at `/run/pepper/pepper.sock` (`0700` directory, `0600` socket) by default; customizable via `socket_path` in `pepper-master.yaml` or `PEPPER_SOCKET`.

## Building & Testing

Requires **Go 1.21+**.

```bash
# Run static checks and test suite (with race detector on Linux/macOS)
go vet ./...
go test -v -race ./...
```

Use the included cross-compilation scripts (`build.ps1` for Windows, `build.sh` for Linux, `build.zsh` for macOS) or build manually:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o dist/arm64/pepper-master ./cmd/master
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o dist/arm64/pepper ./cmd/cli
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o dist/amd64/pepper-minion ./cmd/minion
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o dist/amd64/pepper-call ./cmd/pepper-call
```

## Deployment Layout

### Master (`/opt/pepper`)
* Binaries: `/usr/local/bin/pepper-master`, `/usr/local/bin/pepper`
* Config: `/opt/pepper/pepper-master.yaml` (from `cmd/master/pepper-master.yaml.example`)
* Nodegroups: `/opt/pepper/groups.yaml` (from `cmd/master/groups.yaml.example`)
* State tree: `/opt/pepper/states/` (`top.pps`, `*.pps`, and files referenced via `pepper://...`)
* Pillars: `/opt/pepper/pillars/` (`common.yaml`, `groups/<group>.yaml`, `minions/<minion_id>.yaml`)
* Job cache: `/var/cache/pepper/jobs/<jid>/` (`meta.json` + `<minion_id>.json`, retention controlled by `jobs_retention`)
* Release binaries (optional, for `minion.upgrade`): `/var/lib/pepper/releases/<version>/` (`pepper-minion-<os>-<arch>` and optional `pepper-call-<os>-<arch>`)
* Auto-managed: `/opt/pepper/certs/` (`0700`), `/run/pepper/pepper.sock` (`0600`), and optional `log_file` (e.g. `/var/log/pepper/master.log`)

### Minion (`/opt/pepper`)
* Binaries: `/usr/local/bin/pepper-minion`, `/usr/local/bin/pepper-call`
* Config: `/opt/pepper/pepper-minion.yaml` (from `cmd/minion/pepper-minion.yaml.example`)
* Auto-managed: `/opt/pepper/certs/` (`client.key`, `client.crt`, `ca.crt`) and optional `log_file` (e.g. `/var/log/pepper/minion.log`)

### Running with `systemd`

Sample unit files are included in `contrib/systemd/`:

```bash
# On the Master
sudo cp contrib/systemd/pepper-master.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now pepper-master

# On each Minion
sudo cp contrib/systemd/pepper-minion.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now pepper-minion
```

## Quick Start

1. Copy `cmd/master/pepper-master.yaml.example` to `/opt/pepper/pepper-master.yaml` and configure `cert_sans` with your Master's hostname/IP.
2. Copy `cmd/master/groups.yaml.example` to `/opt/pepper/groups.yaml` and define your nodegroups (exact IDs or globs like `"web-*"`).
3. Start `pepper-master` (auto-initializes an Ed25519 Root CA and server certificate) and print the CA fingerprint:

   ```bash
   pepper key finger
   ```

4. Copy `cmd/minion/pepper-minion.yaml.example` to `/opt/pepper/pepper-minion.yaml` on each target node, optionally paste the `master.ca` SHA-256 into `master_finger`, and start `pepper-minion`.
5. Approve pending nodes on the Master (if using manual approval):

   ```bash
   pepper key list
   pepper key finger
   pepper key accept web-01
   ```

## Common Commands

```bash
# Fleet status, job history & key management
pepper manage status
pepper manage up
pepper manage down
pepper jobs list
pepper jobs lookup <jid>
pepper key list
pepper key finger
pepper key accept web-01
pepper key reject web-01

# Connectivity, versions, host grains & pillars
pepper '*' test.ping
pepper '*' test.version
pepper '*' grains.items
pepper '*' grains.get os
pepper '*' grains.refresh
pepper 'web-01' pillar.items
pepper 'web-01' pillar.get env

# Remote execution (ID, glob, Master @group, G@ grain, or compound expressions)
pepper '@webservers' cmd.run "uptime"
pepper 'G@os:debian' cmd.run "uname -r"
pepper '@critical and G@os:debian and not infra' test.ping

# Master-driven minion binary upgrades (requires allow_self_upgrade: true on minion)
pepper '*' minion.upgrade --test
pepper '*' minion.upgrade --batch 10%
pepper 'web-01' minion.upgrade --force

# State management, show_pps, rolling --batch, --async, --out json|ndjson, --test & queue=True
pepper 'web-01' state.show_pps webserver
pepper 'web-01' state.apply webserver --test
pepper 'web-01' state.apply webserver
pepper 'web-01' state.apply webserver queue=True
pepper '@webservers' state.apply highstate --batch 2
pepper '*' state.apply highstate --async
pepper '*' test.ping --out json
pepper '*' test.ping --out ndjson

# Local on-demand execution (on the Minion)
pepper-call state.show_pps highstate
pepper-call state.apply highstate --test
pepper-call state.apply highstate queue=True
pepper-call state.apply highstate --out json
```

## State Modules & Example Manifest (`.pps`)

* `grains.items` / `grains.get` / `grains.refresh` (`saltutil.refresh_grains`) — inspect or hot-refresh auto-detected host facts (`os`, `os_family`, `osrelease`, `arch`, `kernel`, `hostname`, `num_cpus`, `ipv4`) and optional custom `grains:` from `pepper-minion.yaml` (available in templates as `{{ .grains.* }}`)
* `pillar.items` / `pillar.get` & `state.show_pps` — inspect Master-merged Pillars and preview compiled `.pps` execution plans before applying
* `manage.status` / `manage.up` / `manage.down` — see which accepted minions are currently connected vs offline
* `pkg.installed` / `pkg.removed` / `pkg.latest` — `apt`, `pacman`, `dnf`, `apk` (supports single `name` or bulk `pkgs` lists)
* `file.managed` — atomic writes with mode/owner (`user`/`group`), Go `text/template` rendering from YAML Pillars, binary file support, SHA-256 pre-check (skips transferring unchanged files), automatic 256 KiB chunked streaming for large files, and colorized unified diffs (set `show_changes: false` to suppress diffs for secrets)
* `file.directory` / `file.absent` / `file.symlink` — idempotent directory, cleanup, and symlink management
* `service.running` / `service.dead` — `systemd` active + enabled checks, with single or multi-file `watch` triggers for automatic `reload-or-restart`
* `user.present` / `user.absent` & `ssh_auth.present` / `ssh_auth.absent` — system user management and idempotent `authorized_keys` handling
* `cron.present` / `cron.absent` — marker-tracked per-user crontab entries (`minute`, `hour`, `daymonth`, `month`, `dayweek`, or `schedule`)
* `cmd.run` — command execution with idempotency guards (`creates`, `unless`, `onlyif`), `cwd`, and `--test` support
* **State composition & dependencies:** `.pps` manifests support top-level `include:` (with deduplication and cycle detection), `require:` (skips dependents if a prerequisite fails), `onchanges:` (runs steps like `cmd.run` only when referenced prerequisites changed), and `watch:` (reloads `service.running`). Both `onchanges:` and `watch:` accept **either state IDs** (e.g. `nginx_site_conf`) **or target paths** (e.g. `/etc/nginx/conf.d/app.conf`).
* **Async jobs, live streaming & JSON/NDJSON output:** `pepper` streams each minion's output as soon as it finishes (`--out text`, `--out json`, or `--out ndjson`). Pass `--async` to run in the background and query per-minion persisted results later with `pepper jobs list` / `pepper jobs lookup <jid>`. Application-level mTLS heartbeats (`heartbeat_seconds: 30`) evict stale NAT/firewall connections promptly for accurate `manage.status`.
* **Large-fleet scalability & observability:** Minions reconnect using exponential backoff (`2s` → `60s`) with ±30% crypto-random jitter to avoid thundering-herd spikes. The Master supports an mtime-validated in-memory cache for `.pps`/pillar/`groups.yaml` (flushable via `SIGHUP`), configurable `max_concurrent_targets`, `max_pending_csrs`, `jobs_retention`, `LimitNOFILE=65536` in systemd, and an optional stdlib Prometheus `/metrics` endpoint (`metrics_addr: "127.0.0.1:9105"`).
* **Master-driven Minion Self-Upgrade (`minion.upgrade`):** Stage matching release binaries in `releases_dir` (e.g. `/var/lib/pepper/releases/1.5.1/pepper-minion-linux-amd64` and optional `pepper-call-linux-amd64`), enable `allow_self_upgrade: true` on target minions, and run `pepper '*' minion.upgrade --batch 10%` (or enable `auto_upgrade_minions: true`). Includes SHA-256 verification, `<tmp> --version` pre-swap smoke test, `.prev` backup, atomic `rename`, and an automatic post-swap rollback watchdog.

> **State Concurrency & Queueing (`queue=True` / `--queue`):** By default, concurrent `state.apply` / `state.highstate` runs targeting the same Minion (from Master pushes or local `pepper-call` runs) fail fast to prevent conflicting package/file changes. Pass `queue=True` (or `--queue`) to wait in queue and execute automatically once the active state run finishes.
>
> **Compact Colorized Summaries:** Both `pepper` and `pepper-call` render concise SaltStack-style state summaries with per-step timing, `Succeeded`/`Failed` counters, and automatic ANSI colors (cyan host headers, green unchanged, cyan changed, yellow dry-run/warnings, red failures with trimmed error tails). Colors disable automatically when piped or when `NO_COLOR` / `--no-color` is set (force with `FORCE_COLOR=1`).

```yaml
include:
  - base

install_nginx:
  pkg.installed:
    - pkgs:
        - nginx

nginx_conf_dir:
  file.directory:
    - name: /etc/nginx/conf.d
    - mode: "0755"

nginx_site_conf:
  file.managed:
    - name: /etc/nginx/conf.d/app.conf
    - mode: "0644"
    - require:
        - nginx_conf_dir
    - content: |
        # Managed by Pepper for {{ .minion_id }} ({{ .grains.os }}/{{ .grains.arch }}, env: {{ .env }})

validate_nginx_conf:
  cmd.run:
    - name: nginx -t
    - onchanges:
        - nginx_site_conf

init_dhparam:
  cmd.run:
    - name: openssl dhparam -out /etc/nginx/dhparam.pem 2048
    - creates: /etc/nginx/dhparam.pem

ensure_nginx_running:
  service.running:
    - name: nginx
    - require:
        - install_nginx
        - validate_nginx_conf
    - watch:
        - /etc/nginx/nginx.conf
        - /etc/nginx/conf.d/app.conf
```

## Self-Upgrading Minions (`minion.upgrade`)

Pepper can push verified `pepper-minion` (and optional companion `pepper-call`) binary upgrades directly from the Master over the existing mTLS 1.3 tunnel, matching each node's `kernel` and `arch` grains to the Master's running version:

1. **Stage release binaries on the Master** under `releases_dir` (default `/var/lib/pepper/releases`):

   ```text
   /var/lib/pepper/releases/1.5.1/
   ├── pepper-minion-linux-amd64
   ├── pepper-minion-linux-arm64
   ├── pepper-call-linux-amd64      # optional: upgraded alongside pepper-minion
   └── pepper-call-linux-arm64      # optional
   ```

2. **Opt in on target Minions** by setting `allow_self_upgrade: true` in `/opt/pepper/pepper-minion.yaml` (disabled by default for safety). If you harden `pepper-minion.service` with `ProtectSystem=strict`, grant write access to the binary directory (e.g. `ReadWritePaths=/usr/local/bin`).
3. **Audit and roll out** on demand, or enable automatic upgrades on connect:

   ```bash
   # Preview which minions are outdated without transferring binaries
   pepper '*' minion.upgrade --test

   # Rolling upgrade in 10% waves
   pepper '*' minion.upgrade --batch 10%

   # Reinstall or target a specific staged version
   pepper 'web-01' minion.upgrade 1.5.1 --force
   ```

To upgrade mismatched minions automatically when they register, set `auto_upgrade_minions: true` and `max_concurrent_upgrades: 5` in `pepper-master.yaml`.

**Safety pipeline & trust model:**
* Streams in 256 KiB chunks over authenticated mTLS 1.3 into a temporary file on the same filesystem.
* Verifies the **SHA-256** digest end-to-end before touching the live binary.
* Executes `<tmp> --version` as a pre-swap smoke test to confirm executable integrity, architecture match, and expected version.
* Writes a `<exe>.upgrade-pending` rollback sentinel, backs up the running binary to `<exe>.prev`, performs an atomic `rename` swap, replies to the Master, and restarts cleanly (`systemd` `Restart=always` or `syscall.Exec`).
* **Automatic post-swap rollback:** On startup, if `<exe>.upgrade-pending` is present, the minion starts a health watchdog. Once it completes mTLS 1.3 registration with the Master, the sentinel is cleared. If registration fails for **60 seconds** or the binary crashes **3 consecutive times** on boot, it automatically restores `<exe>.prev` and restarts.
* **Trust boundary (explicit design choice):** `minion.upgrade` inherits the Master's trust boundary (like any central orchestrator) — if the Master host or `releases_dir` is compromised, so are staged binaries. That is why `allow_self_upgrade` is strictly **opt-in (`false` by default)**: operators who prefer immutable OS packages and strict `ProtectSystem=strict` hardening never grant write access to `/usr/local/bin`.

## Scalability, Caching, Benchmarks & Observability

Pepper is designed with large fleets in mind — keeping per-connection overhead minimal without external brokers or runtimes:

* **Anti-thundering-herd reconnects:** Minions reconnect using exponential backoff (`2s` → `60s`) with ±30% `crypto/rand` jitter so Master restarts do not synchronize TLS handshakes across the fleet.
* **Live NDJSON streaming:** `pepper-master` streams each minion's result to `pepper` as soon as it finishes (`--out text`, `--out json`, or `--out ndjson`).
* **Per-minion job cache:** Results are written incrementally under `<jobs_dir>/<jid>/meta.json` and `<jobs_dir>/<jid>/<minion_id>.json` without holding the global store lock during disk I/O (configurable `jobs_retention`, backward-compatible with legacy v1.4 flat files).
* **Zero-transfer unchanged files & chunking:** `file.managed` runs a lightweight SHA-256 pre-check first (transferring 0 file bytes when unchanged) and automatically streams files larger than 256 KiB in verified chunks.
* **Master cache & concurrency tuning:** `.pps`, `groups.yaml`, `pillar`, and state files are cached in memory with automatic `mtime`/size validation and can be flushed manually via `SIGHUP` (`kill -HUP <pid>`). Tune `max_concurrent_targets`, `max_pending_csrs`, and `LimitNOFILE=65536` (included in `contrib/systemd/pepper-master.service`) for large fleets.
* **Prometheus `/metrics` endpoint:** Set `metrics_addr: "127.0.0.1:9105"` in `pepper-master.yaml` to expose stdlib Prometheus text metrics:
  * `pepper_master_info`, `pepper_connected_minions`, `pepper_accepted_minions`, `pepper_pending_csrs`, `pepper_certs_expiring_soon`
  * `pepper_minion_connections_total`, `pepper_minion_disconnects_total`, `pepper_active_jobs`
  * `pepper_commands_total`, `pepper_command_errors_total`, `pepper_command_duration_seconds_{sum,count}`
  * `pepper_file_hash_cache_hits_total`, `pepper_file_transfers_total`, `pepper_minion_upgrades_total`, `pepper_minion_upgrade_errors_total`
  * `pepper_cached_files`, `pepper_goroutines`, `pepper_mem_alloc_bytes`

### Synthetic Scale Benchmark (1,000 mTLS 1.3 Minions)

Reproducible single-host loopback benchmark (`cmd/master/scale_bench_test.go`) connecting **1,000 simulated Ed25519 mTLS 1.3 minions** to a live `pepper-master` listener and running full-fleet NDJSON-streamed `test.ping` sweeps with per-minion disk job persistence enabled:

```bash
PEPPER_SCALE_BENCH=1 go test -v -run TestScaleBenchmark ./cmd/master
```

| Metric (1,000 live Ed25519 mTLS 1.3 minions, loopback, 16-core `amd64`) | Measured Result |
| :--- | :--- |
| Ed25519 cert issuance (1,000 certs signed & stored) | `1.05s` |
| Full mTLS 1.3 handshake + `REGISTER` (1,000 tunnels) | **`540ms`** (`1,850 conn/s`) |
| Idle goroutines (Master + 1,000 simulated clients combined) | `2,003` (~1/minion on Master) |
| Combined process `HeapAlloc` (Master + 1,000 clients idle) | **`28.45 MiB`** |
| Full-fleet `test.ping '*'` (NDJSON stream + 1,000 job files persisted) | **`~805ms`** (`~1,240 minions/s`) |

*(Synthetic loopback benchmark — real-world latency will vary with WAN RTT, disk I/O, and module workload, while Master-only RAM is lower than the combined test process figure above).*

## Grains (Host Facts)

Each Minion automatically collects host facts on startup (`id`, `hostname`, `kernel`, `arch`, `num_cpus`, `ipv4`, `os`, `os_family`, `osrelease`, `osfullname`, `pepper_version`) and merges any optional custom `grains:` defined in `pepper-minion.yaml`:

* **Inspect:** `pepper '*' grains.items`, `pepper '*' grains.get os`, or locally with `pepper-call grains.items`.
* **Target:** filter minions with SaltStack-style `G@key:pattern` expressions (case-insensitive, supports globs), e.g. `pepper 'G@os_family:Debian' test.ping` or `pepper 'G@ipv4:192.168.0.*' cmd.run "uptime"`.
* **Templates:** reference grains in `.pps` manifests and `file.managed` templates via `{{ .grains.os }}`, `{{ .grains.arch }}`, `{{ .grains.hostname }}`, etc.
* **Security boundary:** grains are never used to select Pillar files — secret isolation always remains strictly governed by the mTLS `CN` and Master-side `groups.yaml`.

## Logging

Both `pepper-master` and `pepper-minion` emit structured `log/slog` logs (`debug`, `info`, `warn`, `error`) to `stdout` (ready for `systemd`/`journalctl`). Set `log_file` in their respective YAML configs (e.g. `/var/log/pepper/master.log` or `/var/log/pepper/minion.log`) to simultaneously append logs to disk.

## Roadmap

See [ROADMAP.md](ROADMAP.md) for completed milestones and planned v2.0 High Availability & multi-region features.

## License

See [LICENSE](LICENSE).
