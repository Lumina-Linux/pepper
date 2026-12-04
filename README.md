# Pepper

Lightweight, zero-bloat configuration management and remote execution orchestrator written in Go. Built as a modern, single-binary alternative to SaltStack with strict **mTLS 1.3** transport and **CSR-based** node enrollment.

## Architecture

Pepper maintains a clean, symmetric 4-binary design:

* **Server side**
  * `pepper-master`: Persistent orchestrator daemon (mTLS 1.3 listener, CSR enrollment API, state/pillar renderer, Master-authoritative nodegroups, and local Unix control socket).
  * `pepper`: Master CLI utility to target minions, apply states, and manage keys.
* **Client side**
  * `pepper-minion`: Lightweight agent daemon that maintains an mTLS 1.3 tunnel to the Master.
  * `pepper-call`: On-demand local execution utility (fetches rendered state plans over mTLS and applies them locally).

## Security Model

* **mTLS 1.3 Everywhere:** All Master-Minion traffic is mutually authenticated using an auto-generated Root CA. Minion identity is always derived from the signed certificate `CN`, never from self-reported text.
* **Live Certificate Verification & Revocation:** Every mTLS connection verifies an exact match against `accepted/<minion_id>.crt`, and `pepper key reject <minion_id>` disconnects active sessions immediately.
* **Private Keys Never Leave the Node:** Minions generate their own RSA private key locally (`client.key`) and submit a **Certificate Signing Request (CSR)** to the Master.
* **Master-Authoritative Nodegroups:** Group membership (used for `@group` targeting, `top.pps`, and group Pillars) is defined on the Master in `groups.yaml` (or `nodegroups` in `pepper-master.yaml`), preventing compromised minions from escalating into other groups.
* **Hybrid Enrollment & Master Fingerprint Pinning:**
  * *Manual Approval (Default):* Leave `enroll_token` empty. Incoming CSRs are validated, rate-limited, and queued in `pending/` until approved with `pepper key accept <minion_id>`. Use `pepper key finger` and `master_finger` in `pepper-minion.yaml` to pin the Master's Root CA SHA-256 fingerprint (preventing MITM attacks even over HTTP).
  * *Zero-Touch Auto-Enrollment:* Set a shared `enroll_token` (with `enroll_tls: true` recommended) on Master and Minions for automated provisioning.

## Building

Requires Go 1.21+.

```bash
go mod tidy
```

Use the included cross-compilation scripts (`build.ps1` for Windows, `build.sh` for Linux, `build.zsh` for macOS) or build manually:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o dist/arm64/pepper-master ./cmd/master
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o dist/arm64/pepper ./cmd/cli
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o dist/amd64/pepper-minion ./cmd/minion
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o dist/amd64/pepper-call ./cmd/pepper-call
```

## Quick Start

1. Copy `cmd/master/pepper-master.yaml.example` to `/opt/pepper/pepper-master.yaml` and configure `cert_sans` with your Master's hostname/IP.
2. (Optional) Copy `cmd/master/groups.yaml.example` to `/opt/pepper/groups.yaml` to define your Master-side nodegroups.
3. Start `pepper-master`. It will initialize its Root CA and server certificate automatically.
4. Copy `cmd/minion/pepper-minion.yaml.example` to `/opt/pepper/pepper-minion.yaml` on each target node and start `pepper-minion`.
5. Approve the node on the Master (if not using `enroll_token`):

```bash
pepper key list
pepper key finger
pepper key accept web-01
```

## Common Commands

```bash
# Connectivity & versions
pepper '*' test.ping
pepper '*' test.version

# Remote execution (by ID, wildcard, or @group)
pepper '@webservers' cmd.run "uptime"

# State management (Master-pushed) & dry-run mode
pepper 'web-01' state.apply webserver --test
pepper 'web-01' state.apply webserver
pepper '*' state.apply highstate

# Local on-demand execution (on the Minion)
pepper-call state.apply highstate --test
pepper-call state.apply highstate
```

## Supported State Modules

* `pkg.installed` (`apt`, `pacman`, `dnf`, `apk`, supporting single `name` or bulk `pkgs` lists)
* `file.managed` (atomic writes with Go `text/template` rendering from YAML Pillars)
* `service.running` (`systemd`, with `watch` triggers for automatic reloads)
* `cmd.run`

## License

See [LICENSE](LICENSE).
