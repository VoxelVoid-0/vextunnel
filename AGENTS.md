# AGENTS.md — VexTunnel v2

## 1. Source of Truth & Precedence
1. `docs/SPEC.md` ALWAYS wins.
2. This `AGENTS.md` enforces project invariants, skill routing, and verification gates.
3. Installed skills are advisory. Whenever any skill conflicts with `docs/SPEC.md`, **`docs/SPEC.md` ALWAYS overrides that skill**.

## 2. Hard Invariants (Never Violate)
- **Static Release Builds:** Production binaries MUST build with `CGO_ENABLED=0` using pure Go (`modernc.org/sqlite`).
- **Zero OS Users:** Never create Linux OS users (`/etc/passwd`, `/etc/shadow`, `useradd`, `passwd`, PAM) for VPN clients.
- **Zero Daemon Exec:** Never import or call `os/exec` inside the 24/7 VPN daemon (`serve` mode). Clients get zero shell, SFTP, or reverse-tunnel (`-R`) access.
- **Zero `iptables` Accounting:** No `mangle`/`CONNMARK` byte accounting and never run `netfilter-persistent save`.
- **Network Safety (`tcp4`/`udp4`):** Every listener MUST disable MPTCP (`SetMultipathTCP(false)`). Every `Listen`, `Dial`, and `ListenUDP` MUST explicitly use `"tcp4"`/`"udp4"` (for `RestrictAddressFamilies=AF_INET AF_UNIX`). Outbound TCP dials MUST pass `Dialer.Control`, and unconnected UDPGW `WriteToUDP` MUST pass `isBlockedCIDR` + amplification-port checks.
- **CLI-Only Sysops:** Keep `internal/sysops/` strictly CLI-triggered — never imported by daemon packet paths.
- **Zero Trust Portal:** Web portal (`127.0.0.1:8088`) is exposed ONLY via Cloudflare Zero Trust; trust `CF-Connecting-IP` only on loopback requests (and on public ingress ONLY from official Cloudflare IPv4 CIDRs).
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
| SQLite WAL schema, queries, transactions, migrations | `golang-database` *(see Override below)* | `golang-error-handling`, `golang-safety` |
| Audit SSRF, DNS rebinding, auth/crypto, rate limits, TLS | `golang-security` | `golang-safety`, `golang-error-handling` |
| Optimize hot paths, `sync.Pool`, buffers, `GOMEMLIMIT` | `golang-performance` | `golang-troubleshooting`, `golang-testing` |
| Debug panics, races, deadlocks, FD/goroutine leaks, `pprof` | `golang-troubleshooting` | `golang-concurrency`, `golang-safety` |
| Build `vextunnel` CLI commands, exit codes, signals, `doctor` | `golang-cli` *(see Override below)* | `golang-error-handling`, `golang-context` |
| Configure GitHub Actions CI / cross-compile releases | `golang-continuous-integration` | `golang-testing`, `golang-security` |
| Build subscription portal dark-slate UI (`portal/static`) | `frontend-design` *(see Override below)* | — |

## 4. Explicit Skill Overrides & Boundary Lines
- **Database Override (`golang-database`):** Use stdlib `database/sql` + `modernc.org/sqlite` ONLY (NO `sqlx`, `pgx`, `golang-migrate`, or `SELECT ... FOR UPDATE`). DO write embedded SQLite WAL schema & migrations in `internal/store/migrations.go` with `SetMaxOpenConns(1)` on writes and read-only URI pools per `docs/SPEC.md`.
- **CLI Override (`golang-cli`):** Use stdlib `flag` + `os.Args` ONLY (NO Cobra, Viper, Bubbletea, or `fatih/color`).
- **UI Override (`frontend-design`):** Sub Portal UI MUST be single-file embedded HTML/CSS/JS (`embed.FS`), zero external CDNs or Google Fonts, with strict CSP.
- **Correctness vs Threat:** `golang-safety` (internal bugs, panics, overflow) · `golang-security` (external threats, SSRF, auth, crypto).
- **Concurrency vs Lifecycle:** `golang-concurrency` (goroutines, locks, atomics) · `golang-context` (deadlines, cancellation, shutdown).

## 5. Verification Gate
Before finishing any phase or edit:
1. Implement ONLY the requested phase/scope in `docs/SPEC.md`.
2. Keep Go files focused and modular (`< 350` lines where practical).
3. Run `go vet ./...` and `CGO_ENABLED=0 go build ./...`.
4. Run `go test -race -count=1 ./...` (requires CGO/`gcc`; if running locally without `gcc`, run `go test -count=1 ./...` and verify `-race` in Linux CI).
