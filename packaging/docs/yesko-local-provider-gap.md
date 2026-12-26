# Yesko Phase 3: local OpenCode / Codex provider gap

**Decision: no production registration or provider launch in this integration.** OpenCode's retained adapter is real but disconnected; Codex is an MCP client, not a server-side provider adapter. This proposal is not a claim that either provider was invoked or authenticated.

## Evidence in the integrated tree

| Slice | What works now | What is missing |
| --- | --- | --- |
| OpenCode JSON adapter | `crates/yesko-core/src/integrations/opencode.rs:131–136,186–214` defines the host Runner/artifact requirements and builds literal argv, then reads worker-scoped output. `tests/integrations_opencode_parity.rs:12–25` supplies a fake Worker. | No production Worker implementation or call site for `opencode::execute_wire`, `opencode.run`, or the legacy facade. The facade accepts optional auto-approval, which must not be imported into the new surface. |
| OpenCode packaging | `packaging/opencode/src/index.ts:28–42,216–232` accepts an injected adapter and reports unavailable if absent. `packaging/opencode/tests/plugin.test.ts:102–155` injects a fixture. | Plugin presence, `tools/list`, and that fixture do not prove outbound provider delegation. |
| Codex | `packaging/codex/yesko/.mcp.json` registers Yesko stdio as a tool server. Official Codex CLI supports a fresh read-only exec run, stdin prompt, and structured stdout. | No native Codex exec plan/runner, parsed completion receipt, or provider-specific job ownership here. The plugin runs in the opposite direction. |
| Shared exec | `yesko-core/src/exec/command.rs:383–398` separates stdout/stderr for the workspace profile but passes null stdin. `jobs/native_runtime.rs:37–46` and `jobs/native_worker.rs:373–390,496–507` provide durable direct-argv jobs with null child stdin, merged logs, and a 4,096-character-per-argument limit. | No provider stdin handoff, independent stdout/stderr in a durable job, provider deadline or job-owned artifact handle. A bridge that just calls `run_long_command` would lose these guarantees and put the prompt in argv. |
| Registry | `yesko-daemon/src/server.rs:104–137` binds fixed Local/Web profiles. The daemon reuses these, not the old provider worker facade. | No permission-gated provider capability; do not add one to either MCP registry or advertise it through UTCP. |

Working directories are not an OS containment boundary. OpenCode standalone mode separates its server, not its filesystem/tool permissions; official defaults allow many actions. A Codex read-only shell sandbox also does not by itself authorize project-defined MCP servers, hooks, or outgoing work. Keep this lane disabled until an owner-controlled isolated runner exists.

## Proposed opt-in interface (not implemented)

One fresh, read-only task from an explicitly authorized local entrypoint. No automatic retry, provider fallback, thread reuse, arbitrary flags, network/tool permissions escalation, or public launch endpoint. The existing shared process supervisor owns lifecycle; the provider module only plans and interprets. A private, validated job capability—not a submitted path—scopes output and cancellation.

```rust
enum LocalProvider { OpenCode, CodexExec }

struct ProviderRequest {
    provider: LocalProvider,
    workspace: PathBuf,
    prompt: Box<str>,
    timeout: Duration, // proposal: 1 s ..= 10 min
}

// Opaque/private-constructor types. The host creates ApprovedProviderRun
// after checking explicit owner opt-in, workspace scope, and runner policy.
struct ApprovedProviderRun { /* private fields including request + authority */ }
struct ProviderTicket { /* private authority-bound job handle */ }

trait LocalProviderService {
    fn start(&self, run: ApprovedProviderRun) -> Result<ProviderTicket, ProviderFault>;
    fn output(&self, ticket: &ProviderTicket, cursor: Option<Cursor>)
        -> Result<ProviderPage, ProviderFault>;
    fn request_stop(&self, ticket: &ProviderTicket) -> Result<StopReceipt, ProviderFault>;
}
```

1. Owner config supplies a pinned absolute executable and independently approved isolated workspace. Do not discover an executable from cwd/relative PATH, read credential stores, import login state, auto-install tools, or weaken provider policy. Existing authenticated CLI is the provider's concern, not Yesko's.
2. Host accepts only a fresh bounded prompt, named provider enum, validated cwd under its approved root, and bounded timeout. New native worker input must deliver prompt via private stdin, never shell, argv, journal, or a public temp path. Codex supports this path. OpenCode's current literal-argv adapter is only a fixture until a pinned safe prompt transport and containment are verified; do not silently fall back to it.
3. Keep provider stdout structured and separate from stderr. Require observed terminal success and complete bounded output for a successful reply; `started`, a plain exit receipt, partial JSON, or answer text alone are not proof. Treat answer events as data, never authority to take actions. Deliver purpose-specific private pages instead of introducing public status tools.
4. No provider contact in default use, CI, startup, or adapter discovery. The first live test, if ever requested, should be a separately authorized harmless prompt on a synthetic workspace, after all offline cases pass.

## Required offline acceptance cases

- Disabled/unapproved invocation and any Web invocation produce typed denial before runner enqueue. Both MCP inventories remain unchanged; no ChatGPT agent or direct API.
- Relative/out-of-root directory, replaced workspace identity, caller-controlled executable, out-of-range timeout, missing trusted runner, or missing provider dependency fails closed with zero jobs.
- A leading dash, multiline text, quotes, and shell metacharacters reach the fixture stdin byte-for-byte, never argv or logs. This assertion uses an inert capture fixture; it does not invoke a provider.
- Codex fixtures: one valid terminal success and bounded text; failed turn with text; exit-zero but no completion event; stdout truncation; malformed stdout; stderr resembling JSON; disconnect, foreign ticket access, and cancel-before-exit. Failures and cancellation are not rendered as task success.
- OpenCode fixture reuses existing adapter transcript parsing, explicitly rejects the legacy auto-approval and resume inputs for this entrypoint, and stays unavailable without a verified private prompt transport.
- End-to-end synthetic fixture traverses owner opt-in → shared supervisor → bounded result → verified stop/exit. No network, real credentials, UI control, or host service start.

Primary CLI references: [Codex non-interactive](https://developers.openai.com/codex/noninteractive), [Codex CLI flags](https://developers.openai.com/codex/cli/reference), [OpenCode CLI commands](https://opencode.ai/docs/cli/commands/), [OpenCode permission defaults](https://opencode.ai/docs/permissions/).
