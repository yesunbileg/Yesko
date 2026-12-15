# Yesko Readiness Remediation Plan

> Superpowers: apply test-driven-development, systematic-debugging, verification-before-completion per task.

**Goal:** Harden personal local-first read-only MCP, close verified release/security gaps, and keep full remote production gated by evidence.

**Architecture:** Explicit, narrow workspace root. No unexpected service or privileged web mutations. Preserve existing integrations and stable wire contracts.

**Tech stack:** Rust 1.100, Cargo, Python release packaging, OpenCode TypeScript, GitHub CI.
**Spec:** Current AUDIT.md and user's complete-readiness request.

Constraints: Main-only branch convention; no X11, no automatic service start, no access to real secrets, no destructive cleanup of user files, no force push.

## Tasks
### 1. Local root admission
- [ ] Write failing unit tests: absent root, HOME root and / reject; explicit normal project root accepted.
- [ ] Implement canonical rooted admission in yesko-mcp and Yesko CLI.
- [ ] Run targeted tests, format, workspace suite, commit.

### 2. Credentialed subprocess safety
- [ ] Write failing test for relative PATH executables.
- [ ] Fix Codex PATH selection and ETXTBSY timeout.
- [ ] Run tests and Clippy; commit.

### 3. Inert systemd template
- [ ] Confirm stdio EOF behavior and inactive service.
- [ ] Remove nonfunctional service template without touching installed service.
- [ ] Run release source snapshot and packaging tests; commit.

### 4. SQLite advisory
- [ ] Verify libsqlite3-sys patched versions and rusqlite + Rust MSRV compatibility.
- [ ] Upgrade dependencies only after full tests; record blocked issues otherwise.

### 5. OpenCode launcher
- [ ] Write failing test for repo-local binary fallback.
- [ ] Remove unsafe cwd binary fallback; prevent silent home-root fallback.
- [ ] Verify plugin tests; commit.

### 6. Production gates and integration
- [ ] Run full workspace tests, Clippy, Android tests, release packaging, and local MCP smoke.
- [ ] Record unverified provider OAuth/refresh, remote TLS/ingress, performance, UX, unused code.
- [ ] Push main fast-forward when green; inspect GitHub CI and branch state.

**Review:** Files readable via too-wide roots, relative PATH command execution, hanging FIFO, false READY, untested web OAuth cutover.

## Verification outcome (2026-12-15)
- Verified: explicit local MCP workspace-root admission; no-argument, HOME, and filesystem root are denied.
- Verified: Codex executable discovery rejects relative PATH directories; ETXTBSY retries respect deadline.
- Verified: inert source systemd template removed; no installed service changed.
- Verified: SQLite dependency updated to rusqlite 0.41.1 / libsqlite3-sys 0.39.1 with API compatibility changes.
- Verified: OpenCode no longer resolves target/debug or target/release from a caller-controlled current directory.
- Verified: workspace tests, strict Clippy, Bun, Android, release tests, and local synthetic stdio MCP smoke.
- **Not shipped:** Codex-like unrestricted/approval-bypass execution; the existing user-facing server remains read-only.
- **Not production-qualified:** external TLS/ingress, live OAuth client interoperability, credential refresh flows, deployment and service operations, all unused-module cleanup.
- Operator policy: no additional automated security layers or approval prompts created. A future opt-in privileged mode needs a dedicated tested design before release.
