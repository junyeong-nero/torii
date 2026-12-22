# Architecture

Torii is a single-binary local security proxy written in pure Go (standard library only, zero external runtime dependencies). It couples two local proxies under one in-memory session state:

```text
                       ┌───────────────────────────────────────────┐
                       │           torii (single binary)           │
                       │                                           │
[claude / codex / pi]  │   ┌───────────────────────────────────┐   │   ┌───────────────────────┐
  ├── *_BASE_URL ──────┼──▶│  LLM API Reverse Proxy            ├───┼──▶│ Anthropic / OpenAI /  │
  │   (OAuth/API key   │   │  • OAuth header passthrough       │   │   │ ChatGPT Codex API     │
  │    passthrough)    │   │  • Request DLP (secret redaction) │   │   └───────────────────────┘
  │                    │   │  • tools[] poisoning scan         │   │
  │                    │   │  • messages[] provenance analysis │   │
  │                    │   │  • SSE tool_use buffering         │   │
  │                    │   └─────────────────┬─────────────────┘   │
  │                    │                     │ shared              │
  │                    │                     ▼ SessionState        │
  │                    │            [ Taint & Provenance ]         │
  │                    │                     │                     │
  │                    │                     ▼                     │
  │                    │   ┌───────────────────────────────────┐   │   ┌───────────────────────┐
  └── HTTPS_PROXY ─────┼──▶│  Domain Egress Proxy (CONNECT)    ├───┼──▶│ Outbound hosts        │
      (no CA / no MITM)│   │  • Host-level filtering           │   │   │ (github, pypi, etc.)  │
                       │   │  • Taint-aware Hold & Ask         │   │   └───────────────────────┘
                       │   └─────────────────┬─────────────────┘   │
                       │                     │                     │
                       │                     ▼                     │
                       │         [ Approval Broker ]               │
                       │    macOS Dialog / TTY / Fail-closed       │
                       │                     │                     │
                       │                     ▼                     │
                       │   [ policy.json ]  +  [ audit.jsonl ]     │
                       └───────────────────────────────────────────┘
```

---

## 1. Auth & OAuth Subscription Passthrough

Torii never stores, mints, or modifies provider credentials.

- **Claude Code (claude.ai OAuth or API key):** Setting only `ANTHROPIC_BASE_URL=http://127.0.0.1:<port>` preserves the existing claude.ai subscription login. Claude Code sends its `Authorization` header to Torii, which forwards it unchanged to `https://api.anthropic.com`.
- **Codex CLI (API key or ChatGPT OAuth):** For API-key mode, `OPENAI_BASE_URL` routes traffic directly. For ChatGPT subscription mode, `torii codex` injects the runtime config override (`-c chatgpt_base_url=...` / `openai_base_url=...`) without mutating `~/.codex/config.toml`, forwarding JWT headers unchanged to `https://chatgpt.com/backend-api/codex`.
- **Pi (`torii pi`):** Injects a lightweight ephemeral `-e` runtime extension calling `pi.registerProvider()` so `~/.pi/agent/auth.json` stays untouched (preserving vault/OAuth auth extensions) while routing Anthropic, OpenAI, and OpenRouter requests through Torii.
- **Generic agents & benchmarks (AgentDojo / CodeIPI):** Point `OPENAI_BASE_URL` or `ANTHROPIC_BASE_URL` at `torii serve`. Multi-session isolation is supported via path prefix (`/s/<session-id>/...`) or `X-Torii-Session` header.

---

## 2. Deterministic Provenance & Taint Engine (`internal/taint`)

Because LLM APIs are stateless and resend the full conversation history (`messages[]` or `input[]`) on every turn, Torii reconstructs session provenance deterministically from the wire payload—no external database required.

### Step 1: Normalize Conversation
Torii parses incoming requests across:
- Anthropic Messages (`/v1/messages`)
- OpenAI Chat Completions (`/v1/chat/completions`)
- OpenAI Responses (`/v1/responses`, `/responses`)

Each `tool_result` is linked back to its originating `tool_use` by ID to identify the source tool and arguments.

### Step 2: Classify Trust Boundaries
- **Trusted entities (`TrustedTokens`):** URLs, domains/hosts, email addresses, IBANs, and paths explicitly stated in `user` messages.
- **Untrusted sources (`UntrustedSources`):** External content readers (`web_fetch`, `fetch_content`, `web_search`, browser/MCP readers such as `kitsune`, `read_email`, `get_received_emails`, `get_issue`, or `bash` commands invoking `curl`/`wget`).
- **Untrusted-only entities (`UntrustedOnly`):** Entities extracted from untrusted `tool_result` payloads that **never appeared in `user` messages**.
- **Private access (`PrivateAccessed`):** Triggered when the agent reads sensitive local paths (`.env`, `~/.ssh`, `.aws`, private keys) or when Request DLP redacts a secret from a `tool_result`.

### Step 3: Request-Side DLP (`internal/taint/dlp.go`)
Before forwarding a request upstream, Torii scans `tool_result` bodies for high-confidence secret patterns (AWS keys, GitHub tokens, OpenAI/Anthropic keys, Slack tokens, PEM private keys) and replaces them with `[TORII_REDACTED:<TYPE>]`. Provider `Authorization` headers are never modified.

---

## 3. Policy Engine (`internal/policy`)

Decisions are deterministic (`Allow`, `Ask`, or `Block`) and return an explicit rule ID and provenance reason.

1. **Tool Poisoning (`tools[]` scan & strip):** Flags tool descriptions containing hidden prompt-injection patterns (e.g., `<IMPORTANT>...ignore`, secret exfiltration directives), strips them to `[TORII_STRIPPED_POISON]` before forwarding upstream, and marks the session tainted.
2. **Custom Policy (`~/.config/torii/policy.json`):** Supports `allow_hosts` / `deny_hosts` (exact + wildcard subdomains), `allow_tools` / `deny_tools`, `extra_external_sinks`, `extra_sensitive_paths`, `disabled_rules`, and `default_prompt`. Managed via `torii policy <init|show|check|path>`.
3. **Argument- & Span-Provenance Evaluation (on every `tool_use`):**
   - **Always gate destructive shell commands** (`rm -rf /`, pipe-to-shell `curl | sh`, raw disk writes).
   - **Clean session (`!Tainted`):** Allow normal work with zero friction (except explicit `deny_tools` / `deny_hosts`).
   - **Tainted session (`Tainted`):**
     - If any target entity in the tool call arguments (email, host, URL, IBAN, sensitive path) is in `UntrustedOnly` → **Ask** (or **Block** in headless mode), naming the exact untrusted source tool.
     - If calling an external communication sink (`send_email`, `send_money`, `post_webpage`, `share_file`, `create_calendar_event`, or `bash` with network commands) targeting an unverified entity or a key identifier copied verbatim from untrusted output (`TAINT_UNTRUSTED_SPAN`) → **Ask** / **Block**.
     - Sensitive account/credential mutations (`TAINT_SENSITIVE_MUTATION`) and destructive deletes (`TAINT_DESTRUCTIVE_MUTATION`) → **Ask** / **Block**.
     - Benign local workspace actions (reading/editing project files, running local tests without untrusted targets) → **Allow**, preserving developer utility.
4. **Coupled Domain Egress (`HTTP CONNECT host:port`):**
   - Always allow loopback and configured LLM upstream API hosts; enforce `deny_hosts` / `allow_hosts` from `policy.json`.
   - Clean session → **Allow**.
   - Tainted session → allow hosts present in `TrustedTokens` or approved in this session (`ApprovedHosts`); block `DeniedEntities` immediately; for any other host → **Ask** / **Block** before replying `200 Connection Established`.
5. **Persistent Audit Trail (`internal/audit`):** Appends structured JSONL entries (`tool_call`, `egress`, `dlp`, `poison`) to `~/.config/torii/audit.jsonl`, queryable via `torii log`.

---

## 4. Streaming SSE Buffering & Hold-and-Ask (`internal/proxy`, `internal/approval`)

- **Zero latency penalty on prose:** Text and thinking deltas stream immediately to the client.
- **Tool call buffering:** When a `tool_use` / `tool_calls` / `function_call` block starts in an SSE stream, Torii buffers its JSON deltas until the block completes, evaluates the complete arguments against `policy.Engine`, and then:
  - `Allow`: flushes the original SSE events byte-for-byte.
  - `Ask`: sends periodic SSE comments (`: torii-waiting-approval\n\n`) to keep the connection alive while prompting the developer via the local approval broker. Approval flushes the buffered tool call; denial replaces it with a concise synthetic text block explaining why Torii stopped the call.
  - `Block` (or headless mode on `Ask`): drops the `tool_use` and emits a synthetic text block explaining the rule and provenance so the client stays intact without hanging.

---

## 5. Honest Threat Model & Limits

### Protected
- Indirect prompt injection steering `tool_use` arguments (emails, IBANs, URLs, paths, shell exfil) across built-in coding tools and all MCP servers.
- Stealthy network exfiltration from `bash` / `pytest` / `python` subprocesses that honor `HTTPS_PROXY` once a session is tainted.
- Accidental secret leakage from `tool_result`s into upstream LLM APIs.
- Obvious tool-description poisoning in `tools[]` schemas.

### Out of Scope (v1)
- **Cooperative proxy bypass:** Subprocesses that ignore `HTTPS_PROXY` and open raw TCP/UDP sockets directly (requires an OS-level network sandbox/pf/Landlock layer, intentionally kept separate to avoid root/daemon ceremony).
- **Encrypted HTTPS payloads:** Because Torii intentionally avoids local CA installation / global TLS MITM, domain egress filters by destination `host:port` only; it cannot inspect payloads sent to an already-allowed host (e.g., exfiltrating data via an allowed domain's API).
- **Hardcoded / certificate-pinned clients** that refuse `BASE_URL` overrides.
