# AGENTS.md — VexTunnel v2

## 1. Source of Truth & Precedence
1. `docs/SPEC.md` ALWAYS wins.
2. This `AGENTS.md` enforces project invariants, skill routing, and verification gates.
3. Installed skills are advisory. If any skill conflicts with `docs/SPEC.md` (e.g., suggesting CGO for builds, ORMs, `sqlc`/`sqlboiler`, Postgres pools, `MaxOpenConns > 1` on SQLite writes, `net/http` for raw payload ingress, or external DI/CLI/logging frameworks not in `docs/SPEC.md`), **`docs/SPEC.md` ALWAYS overrides that skill**.

## 2. Hard Invariants (Never Violate)
- **Static Release Builds:** Production binaries MUST build with `CGO_ENABLED=0` using pure Go (`modernc.org/sqlite`).
- **Zero OS Users:** Never create Linux OS users (`/etc/passwd`, `/etc/shadow`, `useradd`, `passwd`, PAM) for VPN clients.
- **Zero Daemon Exec:** Never import or call `os/exec` inside the 24/7 VPN daemon (`serve` mode). Clients get zero shell, SFTP, or reverse-tunnel (`-R`) access.
- **Zero `iptables` Accounting:** No `mangle`/`CONNMARK` byte accounting and never run `netfilter-persistent save`.
- **Network Safety:** Every listener MUST disable MPTCP (`SetMultipathTCP(false)`). Outbound dials MUST be IPv4-only and pass `Dialer.Control` SSRF/private-IP/abuse-port checks.
- **CLI-Only Sysops:** Keep `internal/sysops/` (firewall auto-detect, `bbr + fq` vs `bbr + cake` tuning, `fail2ban` + `journald` `event=ssh_auth_failed ip=<real_ip>`) strictly CLI-triggered — never imported by daemon packet paths.
- **Zero Trust Portal:** Web portal (`127.0.0.1:8088`) is exposed ONLY via Cloudflare Zero Trust; trust `CF-Connecting-IP` only on loopback requests.
- **Shell Packaging (`deploy/`):** All shell scripts MUST use `set -euo pipefail`, properly quoted variables, and idempotent checks.
- **Secret Hygiene:** Never read, print, commit, or hardcode private keys (`id_rsa`, `*.pem`, `*.key`), tokens, or live server IPs.

## 3. On-Demand Skill Routing (Installed Set Only)
- Load at most **2–3 skills per task** (stay under ~10k tokens total).
- Read a skill's `SKILL.md` from `.ai/skills/<skill-name>/SKILL.md` first; open `references/*.md` only when deeper detail is required.
- Do NOT request or invent skills outside the 12 installed skills below.

| Intent / Task | Primary Skill | Also Load (If Needed) |
| --- | --- | --- |
| Handle errors, sentinel errors, wrap/unwrap | `golang-error-handling` | `golang-safety` (nil/bounds/overflow) |
| Prevent panics, nil deref, slice aliasing, int overflow | `golang-safety` | `golang-error-handling` |
| Write goroutines, channels, mutexes, atomics, NAT maps | `golang-concurrency` | `golang-context`, `golang-safety` |
| Pass deadlines, cancel sessions/quotas, graceful shutdown | `golang-context` | `golang-concurrency` |
| Write unit tests, table tests, fuzz tests, `goleak` | `golang-testing` | `golang-error-handling` |
| SQLite WAL schema, queries, transactions, migrations | `golang-database` *(follow `SPEC.md` SQLite rules)* | `golang-error-handling`, `golang-safety` |
| Audit SSRF, DNS rebinding, auth/crypto, rate limits, TLS | `golang-security` | `golang-safety`, `golang-error-handling` |
| Optimize hot paths, `sync.Pool`, buffers, `GOMEMLIMIT` | `golang-performance` | `golang-troubleshooting`, `golang-testing` |
| Debug panics, races, deadlocks, FD/goroutine leaks, `pprof` | `golang-troubleshooting` | `golang-concurrency`, `golang-safety` |
| Build `vextunnel` CLI commands, exit codes, signals, `doctor` | `golang-cli` | `golang-error-handling`, `golang-context` |
| Configure GitHub Actions CI / cross-compile releases | `golang-continuous-integration` | `golang-testing`, `golang-security` |
| Build subscription portal dark-slate UI (`portal/static`) | `frontend-design` | — |

## 4. Skill Boundary Lines
- **Correctness vs Threat:** `golang-safety` (internal bugs, panics, overflow) · `golang-security` (external threats, SSRF, auth, crypto).
- **Concurrency vs Lifecycle:** `golang-concurrency` (goroutines, locks, atomics) · `golang-context` (deadlines, cancellation, shutdown).
- **Diagnostics vs Optimization:** `golang-troubleshooting` (root cause of bugs/leaks/races) · `golang-performance` (optimize after measuring).
- **Database Override:** Use `golang-database` for query/transaction discipline, but ALWAYS enforce `modernc.org/sqlite`, WAL mode, `SetMaxOpenConns(1)` on writes, and read-only URI pools per `docs/SPEC.md`.

## 5. Verification Gate
Before finishing any phase or edit:
1. Implement ONLY the requested phase/scope in `docs/SPEC.md`.
2. Keep Go files focused and modular (< 400 lines where practical).
3. Run `go vet ./...` and `CGO_ENABLED=0 go build ./...`.
4. Run `go test -race -count=1 ./...` (requires CGO/`gcc`; if running on a local machine without `gcc`, run `go test -count=1 ./...` and verify `-race` in Linux CI).
