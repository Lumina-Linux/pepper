Markdown
# Pepper

Lightweight, zero-bloat configuration management and remote execution orchestrator written in Go. Built as a modern, single-binary alternative to SaltStack with strict **mTLS 1.3** transport and **CSR-based** node enrollment.

## Architecture

Pepper maintains a clean, symmetric 4-binary design:

* **Server side**
  * `pepper-master`: Persistent orchestrator daemon (mTLS 1.3 listener, CSR enrollment API, state/pillar renderer, and local Unix control socket).
  * `pepper`: Master CLI utility to target minions, apply states, and manage keys.
* **Client side**
  * `pepper-minion`: Lightweight agent daemon that maintains an mTLS 1.3 tunnel to the Master.
  * `pepper-call`: On-demand local execution utility (fetches rendered state plans over mTLS and applies them locally).

## Security Model

* **mTLS 1.3 Everywhere:** All Master-Minion traffic is mutually authenticated using an auto-generated Root CA.
* **Private Keys Never Leave the Node:** Minions generate their own RSA private key locally (`client.key`) and submit a **Certificate Signing Request (CSR)** to the Master.
* **Hybrid Enrollment:**
  * *Manual Approval (Default):* Leave `enroll_token` empty. Incoming CSRs are queued in `pending/` until approved with `pepper key accept <minion_id>`.
  * *Zero-Touch Auto-Enrollment:* Set a shared `enroll_token` on Master and Minions for automated provisioning.

## Building

Requires Go 1.21+.

```bash
go mod tidy
Use the included cross-compilation scripts (build.ps1 for Windows, build.zsh for macOS) or build manually:

Bash
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o dist/arm64/pepper-master ./cmd/master
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o dist/arm64/pepper ./cmd/cli
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o dist/amd64/pepper-minion ./cmd/minion
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o dist/amd64/pepper-call ./cmd/pepper-call
Quick Start
Copy cmd/master/pepper-master.yaml.example to /opt/pepper/pepper-master.yaml and configure cert_sans with your Master's hostname/IP.

Start pepper-master. It will initialize its Root CA and server certificate automatically.

Copy cmd/minion/pepper-minion.yaml.example to /opt/pepper/pepper-minion.yaml on each target node and start pepper-minion.

Approve the node on the Master (if not using enroll_token):

Bash
pepper key list
pepper key accept web-01
Common Commands
Bash
# Connectivity & versions
pepper '*' test.ping
pepper '*' test.version

# Remote execution (by ID, wildcard, or @group)
pepper '@webservers' cmd.run "uptime"

# State management (Master-pushed)
pepper 'web-01' state.apply webserver
pepper '*' state.apply highstate

# Local on-demand execution (on the Minion)
pepper-call state.apply highstate
Supported State Modules
pkg.installed (apt, pacman, dnf, apk)

file.managed (with Go text/template rendering from YAML Pillars)

service.running (systemd, with watch triggers for automatic reloads)

cmd.run

License
See LICENSE.
