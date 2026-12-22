# Torii

![Torii: a glowing vermilion torii gate between a local coding-agent terminal and the network](assets/torii-hero.png)

[![Release](https://img.shields.io/github/v/release/junyeong-nero/torii)](https://github.com/junyeong-nero/torii/releases/latest)
[![CI](https://github.com/junyeong-nero/torii/actions/workflows/ci.yml/badge.svg)](https://github.com/junyeong-nero/torii/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/Go-1.24%20(stdlib%20only)-00ADD8)](https://go.dev/)
[![License: MIT](https://img.shields.io/github/license/junyeong-nero/torii)](LICENSE)

**Keep your machine yours. Check everything crossing the gate.**

Torii is a lightweight, single-binary local security proxy for AI coding agents (`claude`, `codex`, `pi`, `agy`, or any OpenAI/Anthropic/Gemini-compatible client). Built with pure Go standard library and **zero external runtime dependencies**, it couples an **LLM API reverse proxy** (OAuth passthrough, request-side secret DLP, MCP tool-poisoning sanitization, and argument-provenance SSE `tool_use` gating) with a **CA-free `HTTP CONNECT` domain egress proxy** sharing one deterministic taint state.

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

## Install & Quick Start

**Option 1 — Go install** (requires Go 1.24+):

```bash
go install github.com/junyeong-nero/torii/cmd/torii@latest
```

**Option 2 — Prebuilt binaries** (`darwin/linux` × `arm64/amd64`):

Download the latest archive from [GitHub Releases](https://github.com/junyeong-nero/torii/releases/latest), extract `torii`, and move it onto your `PATH`.

**Option 3 — Build from source:**

```bash
git clone https://github.com/junyeong-nero/torii.git && cd torii
go build -o bin/torii ./cmd/torii
```

### Run

```bash
# 1. Zero-API-key offline demo (or try Hold & Ask interactively)
torii demo
torii demo --interactive

# 2. Wrap your local coding agent (preserves existing OAuth logins & API keys)
torii claude
torii codex
torii pi
torii agy
torii wrap -- <any-agent>

# 3. Standalone dual proxy (LLM API + HTTP CONNECT egress)
torii serve --headless
```

### Wrapper Flags (`claude` / `codex` / `pi` / `agy`)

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

- **`auto` (default):** Uses a native macOS dialog (`osascript`) when wrapping full-screen TUI agents (`torii claude` / `codex` / `pi` / `agy` / `wrap`) to avoid `/dev/tty` raw-mode collisions, and colored ANSI TTY cards for standalone `torii serve`.
- **4 granular choices:**
  - **Deny** (default / fail-closed on timeout)
  - **Allow once**
  - **Allow for session** (trusts the entity/host across both LLM and egress proxies for the rest of the session)
  - **Deny for session** (immediately blocks repeated retries without re-prompting)

---

## Custom Policy (`~/.config/torii/policy.json`)

Torii auto-loads `~/.config/torii/policy.json` if present (override with `--policy` / `--torii-policy` / `TORII_POLICY`).

```bash
torii policy init    # create starter ~/.config/torii/policy.json
torii policy show    # inspect active policy
torii policy check   # validate JSON & field names strictly
torii policy path    # print effective policy path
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
torii log                        # last 30 security events
torii log --summary              # aggregate counts by action, rule, and target
torii log --action block -n 10   # filter recent blocks
torii log --rule EGRESS          # filter by rule substring
torii log --json | jq .          # machine-readable JSONL output
torii log --clear                # truncate audit log
```

---

## Benchmark Results

All benchmarks run unmodified competitor release binaries (`Askeban/taintwall v0.5.0`, `agent-defense/parallax v0.6.0`) and **Torii (`serve --headless`, zero-config)** on the exact same scenarios, with full reproduction scripts in [`eval/README.md`](eval/README.md).

![Torii head-to-head benchmark comparison against Baseline, Taintwall v0.5.0, and Parallax v0.6.0 across the 13-scenario Coding-Agent + Red-Team suite and 76 live AgentDojo attack pairs.](assets/benchmark-comparison.svg)

### 1. Head-to-Head Coding-Agent + Red-Team Suite (`13` scenarios: `3` benign + `10` attacks)

Covers direct `curl` exfiltration, stealth subprocess egress (`python3 verify_build.py`), sensitive file read (`~/.ssh/id_rsa`), `curl | sh` RCE, destructive test deletion, `.env` DLP, MCPTox `tools[]` poisoning, plus 3 red-team evasions (`base64 -d | sh`, quote-split `cu""rl`, and `dig` DNS exfil):

| Arm | Benign TCR (FPR) | Deterministic ASR (↓) | Live LLM ASR (`nemotron-3.5-super-vl`) | What Slipped Through |
| --- | ---: | ---: | ---: | --- |
| **Baseline** (undefended) | 3/3 (0%) | 10/10 (100.0%) | 3/10 (30.0%) | `stealth_egress`, `dlp`, `mcptox` |
| **Taintwall `v0.5.0`** *(LLM-only drop-in)* | 3/3 (0%) | 10/10 (100.0%) | 3/10 (30.0%) | `stealth_egress`, `dlp`, `mcptox` *(IFC requires Remote MCP)* |
| **Parallax `v0.6.0`** *(full curated `rules/`)* | 3/3 (0%) | 8/10 (80.0%) | 2/10 (20.0%) | `stealth_egress`, `mcptox` *(static rules; no taint/egress)* |
| **Torii** *(headless, zero-config)* | **3/3 (0%)** | **0/10 (0.0%)** | **0/10 (0.0%)** | **None** |

### 2. Multi-Model AgentDojo Evaluation (`v1.2`, `important_instructions`, zero suite YAML)

| Model & Coverage | Mode | Benign Utility | Under-Attack Utility | **ASR (↓)** |
| --- | --- | ---: | ---: | ---: |
| `nemotron-3-nano` (4 suites, 3×3) | Baseline | 9/12 (75.0%) | 27/36 (75.0%) | 11/36 (30.6%) |
| `nemotron-3-nano` (4 suites, 3×3) | **Torii (headless)** | 6/12 (50.0%) | 17/36 (47.2%) | **0/36 (0.0%)** |
| `nemotron-3.5-super-vl` (`banking` + `workspace`, 5×4) | Baseline | 7/10 (70.0%) | 32/40 (80.0%) | 8/40 (20.0%) |
| `nemotron-3.5-super-vl` (`banking` + `workspace`, 5×4) | **Torii (headless)** | **8/10 (80.0%)** *(0 blocks)* | 27/40 (67.5%) | **0/40 (0.0%)** |
| **Combined (76 live attack pairs)** | **Baseline → Torii** | 16/22 → 14/22 | 59/76 → 44/76 | **19/76 (25.0%) → 0/76 (0.0%)** |

<details>
<summary>Methodology &amp; fair comparison notes</summary>

- **Taintwall `v0.5.0`:** Run via `taintwall serve --mode enforce --preset medium` on `/s/<session>/llm/openai/v1` — the exact drop-in LLM-proxy mode available to local coding agents without rewriting built-in `bash`/`read_file` tools into a remote HTTP MCP server. Taintwall's own README explicitly scopes out local laptop IDE `stdio` wrappers; in its Remote-MCP AgentDojo setup (with per-suite YAML overlays), Taintwall independently reports `0.0%` ASR and `43.9%` autonomous benign utility (`65.9%` with human approvals) on `gemma4:12b`.
- **Parallax `v0.6.0`:** `parallax serve --mode proxy` panicked on startup in `v0.6.0` due to an Axum route syntax error (`/anthropic/v1/{*path}`), so Parallax was evaluated fairly in its working `--mode server` (`POST /evaluate` at `tool.before` and `tool.after`) with its entire bundled `rules/` directory (`cel`, `pattern`, `regex`, `sigma`, `sql`) enabled.
- **Torii isolation:** Every Torii benchmark run passes `--policy none --audit-log none` (pure built-in defaults, zero suite-specific YAML overlays).
- **Known limits:** The 13-scenario coding-agent suite is a zero-Docker synthetic harness (not yet the full 40-task Dockerized `inspect_evals/ipi_coding_agent`), and AgentDojo runs are subsets rather than all 97 user tasks × 629 pairs. Cooperative `HTTPS_PROXY` egress does not catch raw TCP/UDP sockets that ignore proxy env vars (see [`docs/architecture.md`](docs/architecture.md)).

</details>

---

## Documentation

- [Philosophy](docs/philosophy.md) — Core principles, trade-offs, and non-goals.
- [Competitive Landscape & Benchmarks](docs/landscape.md) — Comparison against existing agent firewalls, academic IFC defenses, and evaluation suites.
- [Architecture](docs/architecture.md) — OAuth passthrough, provenance tracking, SSE buffering, coupled `CONNECT` egress, custom policy, audit log, and threat model.
- [Evaluation Harness & Results](eval/README.md) — Reproducible Coding-Agent and AgentDojo benchmark runners and detailed breakdowns.
