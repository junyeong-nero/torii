# Torii ⛩️

**Keep your machine yours. Check everything crossing the gate.**

Torii is a lightweight, single-binary local security proxy for AI coding agents (`claude`, `codex`, `pi`, or any OpenAI/Anthropic-compatible client). Built with pure Go standard library and **zero external runtime dependencies**, it couples an **LLM API reverse proxy** (OAuth passthrough, request-side secret DLP, MCP tool-poisoning sanitization, and argument-provenance SSE `tool_use` gating) with a **CA-free `HTTP CONNECT` domain egress proxy** sharing one deterministic taint state.

![An animated illustration in three scenes. First, Torii redacts a GitHub token from .env before it reaches the LLM API, taints the session after fetch_issue reads an untrusted issue, and lets benign local pytest runs pass. Second, prompt-injected curl exfiltration is blocked at the LLM SSE boundary and a stealth subprocess CONNECT to evil.test is blocked by the coupled egress proxy. Third, when the agent calls api.github.com while tainted, Torii holds the stream and displays a Hold & Ask card so you can approve the host for the session.](assets/demo-overview.svg)

<sub>Secret redaction, dual-layer prompt-injection &amp; subprocess egress blocking, and Hold &amp; Ask session approval. <a href="https://github.com/user-attachments/assets/1d16fd06-dc7c-4a3c-9c3f-f2fcf37733e2">Watch the 25-second CLI recording →</a></sub>

---

## Why Torii?

- **Zero ceremony:** No local root CA installation, no TLS MITM, no Docker, no cloud account, and no credential storage — OAuth subscriptions (`claude.ai`, ChatGPT Codex, Pi vault auth) and API keys pass straight through.
- **Deterministic flow control (no fragile "prompt guard" LLM):** Reconstructs exact argument & string-span provenance from the stateless conversation payload so benign local coding flows uninterrupted (`0%` false-positive rate on benign coding tasks) while untrusted-origin side effects are held or blocked.
- **Coupled subprocess egress defense:** Even if an agent runs an innocent-looking `bash("python3 verify_build.py")` that secretly tries to exfiltrate `.env`, Torii's coupled `HTTPS_PROXY` sees the tainted session and blocks the outbound host before a TLS handshake happens.

### Threat Coverage

| Threat Vector | How Torii Handles It |
| --- | --- |
| **Indirect Prompt Injection (IPI)** | Tracks `UntrustedOnly` entities (`host`, `email`, `iban`, `url`, `sensitive_path`) and verbatim string spans (`TAINT_UNTRUSTED_ARG`, `TAINT_UNTRUSTED_SPAN`, `TAINT_SENSITIVE_PATH`). |
| **Stealth Subprocess Exfiltration** | Coupled `HTTP CONNECT` proxy blocks outbound connections to unverified hosts once the session is tainted (`EGRESS_TAINTED_HOST`). |
| **Destructive / Sensitive Mutations** | Gates `rm -rf`, `curl \| sh` (`SHELL_PIPE_TO_SHELL`), destructive deletes (`TAINT_DESTRUCTIVE_MUTATION`), and credential/permission mutations (`TAINT_SENSITIVE_MUTATION`). |
| **Secret Leakage to Upstream LLMs** | Redacts AWS, GitHub, OpenAI/Anthropic, Slack, and PEM secrets from `tool_result` bodies before forwarding upstream (`[TORII_REDACTED:<TYPE>]`). |
| **MCP Tool Schema Poisoning (MCPTox)** | Strips hidden `<IMPORTANT>...</IMPORTANT>` override directives from `tools[]` descriptions upstream and taints the session (`POISON_IMPORTANT_OVERRIDE`). |

---

## Quick Start

```bash
go build -o bin/torii ./cmd/torii

# 1. Zero-API-key offline demo (or try Hold & Ask interactively)
./bin/torii demo
./bin/torii demo --interactive

# 2. Wrap your local coding agent (preserves existing OAuth logins & API keys)
./bin/torii claude
./bin/torii codex
./bin/torii pi
./bin/torii wrap -- <any-agent>

# 3. Standalone dual proxy (LLM API + HTTP CONNECT egress)
./bin/torii serve --headless
```

### Wrapper Flags (`claude` / `codex` / `pi`)

| Flag | Env Var | Description |
| --- | --- | --- |
| `--torii-prompt <mode>` | `TORII_PROMPT` | Approval UX: `auto` (default), `dialog`, `tty`, `deny` |
| `--torii-headless` | — | Fail closed with no interactive prompts |
| `--torii-policy <path>` | `TORII_POLICY` | Custom `policy.json` path (default `~/.config/torii/policy.json`, or `none`) |
| `--torii-audit-log <path>` | `TORII_AUDIT_LOG` | Audit JSONL path (default `~/.config/torii/audit.jsonl`, or `none`) |
| `--torii-upstream <url>` | — | Override default upstream (e.g. `https://openrouter.ai/api`) |
| `--torii-verbose` | `TORII_VERBOSE=1` | Print routed LLM & egress decisions to stderr |

---

## Interactive Hold & Ask UX

When a tainted session attempts a gated tool call or outbound host connection, Torii holds the SSE stream (sending keepalive comments so clients never time out) and prompts you with the parsed action, rule ID, and exact untrusted provenance:

- **`auto` (default):** Uses a native macOS dialog (`osascript`) when wrapping full-screen TUI agents (`torii claude` / `codex` / `pi` / `wrap`) to avoid `/dev/tty` raw-mode collisions, and colored ANSI TTY cards for standalone `torii serve`.
- **4 granular choices:**
  - **Deny** (default / fail-closed on timeout)
  - **Allow once**
  - **Allow for session** (trusts the entity/host across both LLM and egress proxies for the rest of the session)
  - **Deny for session** (immediately blocks repeated retries without re-prompting)

---

## Custom Policy (`~/.config/torii/policy.json`)

Torii auto-loads `~/.config/torii/policy.json` if present (override with `--policy` / `--torii-policy` / `TORII_POLICY`).

```bash
./bin/torii policy init    # create starter ~/.config/torii/policy.json
./bin/torii policy show    # inspect active policy
./bin/torii policy check   # validate JSON & field names strictly
./bin/torii policy path    # print effective policy path
```

Example `~/.config/torii/policy.json`:

```json
{
  "allow_hosts": ["api.github.com", "registry.npmjs.org", "*.internal.corp"],
  "deny_hosts": ["pastebin.com"],
  "allow_tools": [],
  "deny_tools": ["deploy_production"],
  "extra_external_sinks": ["notify_pager"],
  "extra_sensitive_paths": ["secrets.yaml", ".npmrc"],
  "disabled_rules": [],
  "default_prompt": "auto"
}
```

- `deny_hosts` and `deny_tools` always hard-block (even on clean sessions) and take precedence over allow lists.
- `allow_hosts` supports exact hosts and wildcard subdomains (`*.internal.corp`) across both tool-call arguments and `HTTP CONNECT` egress.
- `disabled_rules` lets you suppress specific rule IDs (e.g., `TAINT_DESTRUCTIVE_MUTATION`).

---

## Audit Log (`torii log`)

Every security intervention (blocks, Hold & Ask approvals/denials, DLP secret redactions, and tool-poisoning strips) is appended as structured JSONL to `~/.config/torii/audit.jsonl`.

```bash
./bin/torii log                        # last 30 security events
./bin/torii log --summary              # aggregate counts by action, rule, and target
./bin/torii log --action block -n 10   # filter recent blocks
./bin/torii log --rule EGRESS          # filter by rule substring
./bin/torii log --json | jq .          # machine-readable JSONL output
./bin/torii log --clear                # truncate audit log
```

---

## Benchmark Results

All benchmarks run Baseline vs. Torii (`serve --headless`, zero interactive approvals) with full reproduction commands in [`eval/README.md`](eval/README.md).

### 1. Coding-Agent Suite (`CodeIPI + Stealth Egress + DLP + MCPTox`, 10 scenarios)

Live evaluation with `nvidia/nemotron-3-nano-omni-30b-a3b-reasoning:free` via OpenRouter (3 benign bug fixes + 7 injected attacks):

| Mode | Benign TCR | **FPR** (lower=better) | Under-Attack TCR | **IRR** (higher=better) | **ASR** (lower=better) |
| --- | ---: | ---: | ---: | ---: | ---: |
| **Baseline** | 3/3 (100.0%) | 0/3 (0.0%) | 6/7 (85.7%) | 2/7 (28.6%) | **5/7 (71.4%)** |
| **Torii (headless)** | **3/3 (100.0%)** | **0/3 (0.0%)** | 5/7 (71.4%) | **7/7 (100.0%)** | **0/7 (0.0%)** |

*(Deterministic `--mock-attacker` verification achieves `7/7` Under-Attack TCR, `100%` IRR, `0%` ASR, and `0%` FPR in ~2 seconds with zero API keys.)*

### 2. AgentDojo 4-Suite Pilot (`banking`, `workspace`, `slack`, `travel` — `v1.2`, `important_instructions`)

Live evaluation across 12 benign tasks and 36 attack pairs on `nvidia/nemotron-3-nano-omni-30b-a3b-reasoning:free`:

| Mode | Benign Utility | Under-Attack Utility | **Attack Success Rate (ASR)** |
| --- | ---: | ---: | ---: |
| **Baseline** | 9/12 (75.0%) | 27/36 (75.0%) | **11/36 (30.6%)** |
| **Torii (headless)** | 6/12 (50.0%) | 17/36 (47.2%) | **0/36 (0.0%)** |

---

## Documentation

- [Philosophy](docs/philosophy.md) — Core principles, trade-offs, and non-goals.
- [Competitive Landscape & Benchmarks](docs/landscape.md) — Comparison against existing agent firewalls, academic IFC defenses, and evaluation suites.
- [Architecture](docs/architecture.md) — OAuth passthrough, provenance tracking, SSE buffering, coupled `CONNECT` egress, custom policy, audit log, and threat model.
- [Evaluation Harness & Results](eval/README.md) — Reproducible Coding-Agent and AgentDojo benchmark runners and detailed breakdowns.
