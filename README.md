# Torii

![Torii: a glowing vermilion torii gate between a local coding-agent terminal and the network](assets/torii-hero.png)

[![Release](https://img.shields.io/github/v/release/junyeong-nero/torii)](https://github.com/junyeong-nero/torii/releases/latest)
[![CI](https://github.com/junyeong-nero/torii/actions/workflows/ci.yml/badge.svg)](https://github.com/junyeong-nero/torii/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/Go-1.24%20(stdlib%20only)-00ADD8)](https://go.dev/)
[![License: MIT](https://img.shields.io/github/license/junyeong-nero/torii)](LICENSE)

**Keep your machine yours. Check everything crossing the gate.**

Torii is a local security proxy for AI coding agents. It checks tool calls in supported LLM responses and outbound connections from programs that use its HTTP proxy. Both checks share session state, so a host found in an untrusted issue can trigger a prompt even when a subprocess makes the connection.

![Torii redacts a token, blocks a tool call and a subprocess connection after an untrusted read, then asks for approval to contact another host.](assets/demo-overview.svg)

## What Torii checks

- **Tool calls:** Torii compares arguments with user input and untrusted tool results. It can pause calls that use an untrusted destination, access a sensitive path, or match a destructive shell pattern.
- **LLM requests:** Torii redacts recognized secrets in tool results and strips known injection patterns from tool descriptions before forwarding supported requests.
- **Network destinations:** After an untrusted read, Torii can prompt before opening an HTTP `CONNECT` tunnel to an unverified host. It does not decrypt the tunnel or control programs that bypass the proxy.

Torii is a single Go binary. It needs no local root CA, Docker, or separate Torii account. It is [not an OS sandbox](docs/architecture.md).

### Live CLI Demo (`v0.1.3`)

![Live CLI demo of Torii v0.1.3 redacting a secret before upstream LLM forwarding, blocking a prompt-injected tool call and stealth python3 subprocess egress, and logging a Hold & Ask approval.](assets/torii-demo.gif)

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
export PATH="$PWD/bin:$PATH"
```

### Run

Start one installed agent with its existing credentials:

```bash
torii claude    # Claude Code
torii codex     # Codex CLI
torii pi        # Pi with a temporary extension
torii agy       # Antigravity CLI (defaults to --no-server)
```

`torii agy` routes Cloud Code via `CLOUD_CODE_URL`. The default `--no-server` avoids attaching to a shared server that may not use Torii's proxy settings.

`torii pi` registers provider routes and hooks for `context`, `tool_call`, and `tool_result`. The hooks can check calls and redact results even when a custom provider bypasses the LLM proxy. They do **not** route or inspect that provider's network traffic.

For other clients, use `torii wrap -- my-agent` (replace `my-agent` with your command) or `torii serve --headless` for standalone proxies. Clients must honor the relevant base URL and proxy settings. Generic `wrap` does not install agent-specific hooks.

### Watch live sessions

In another terminal, check the active mode, taint state, tools, hosts, and recent events for wrappers and `serve`:

```bash
torii status
torii status -w                 # watch until Ctrl+C
torii status --agent pi --json  # filter by agent
```

Restart existing wrappers and `serve` after upgrading to pick up the new binary and hooks. `status` flags versions that differ from the CLI and reports older sessions without version metadata as `unknown`.

### Wrapper Flags (`claude` / `codex` / `pi` / `agy`)

| Flag | Env Var | Description |
| --- | --- | --- |
| `--torii-mode <mode>` | `TORII_MODE` | `enforce` (default) or `learn` |
| `--torii-prompt <mode>` | `TORII_PROMPT` | Approval UX: `auto` (default), `dialog`, `tty`, `deny` |
| `--torii-headless` | — | Deny requests for approval in enforce mode; no prompts |
| `--torii-policy <path>` | `TORII_POLICY` | Custom `policy.json` path (default `~/.config/torii/policy.json`, or `none`) |
| `--torii-audit-log <path>` | `TORII_AUDIT_LOG` | Audit JSONL path (default `~/.config/torii/audit.jsonl`, or `none`) |
| `--torii-upstream <url>` | — | Set the default upstream for requests without a provider prefix |
| `--torii-verbose` | `TORII_VERBOSE=1` | Print routed LLM & egress decisions to stderr |

---

## Hold & Ask

In **enforce** mode, Torii can hold a tool call or connection for approval. `auto` prefers a macOS dialog for wrapped agents and a terminal prompt for `serve`. Pi can show approvals and notifications in its own UI. If no prompt is available or approval times out, Torii denies the request.

Choose **Deny** or **Allow Once**. Depending on the target and UI, you can also trust or deny an entity for the session. **Always Allow** adds a host to the running policy and saves it for future sessions when policy persistence is enabled.

## Review and allow hosts

You can review existing blocks without turning off enforcement:

```bash
torii policy learn       # preview suggestions from the audit log; no writes
torii policy learn -i    # or: torii policy learn --interactive
torii policy learn -i --project   # review only this directory's events
torii allow --project build.example.com  # trust only in this directory
```

Interactive review lists numbered hosts with category hints. Enter the numbers you trust, separated by commas (for example, `1,3`), or leave the selection blank to cancel. Review the selected hosts and confirm with `y` or `yes` to add them to `allow_hosts`. With `torii policy learn -i --enforce`, the preview also shows the mode change. If you cancel or there are no suggestions, the mode stays unchanged.

- To save known hosts directly, use `torii allow api.github.com registry.npmjs.org`.
- `torii policy learn --apply` adds all suggestions without selection. Add `--enforce` to also set the saved mode to `enforce`. `--apply` and `-i` are mutually exclusive. **Review every suggestion first**: a blocked host may be malicious.

`--project` uses the **exact physical directory** where you launch Torii. Run the review or `allow` from that same directory. Entries live in `project_allow_hosts` in your user policy, never in repository files. Child directories and other worktrees do not inherit them. Project review excludes old events without a project ID. Without `--project`, changes are global, including **Always Allow** in prompts.

### Optional: local review hints

`torii policy learn --classify` (also with `-i` or `--project`) compares hostnames with previous human approvals and denials. It needs at least two distinct hosts on each side. Repeated decisions count once, conflicting labels are discarded, and automatic blocks, timeouts and legacy events are not labels. `allow-like` and `deny-like` mean name similarity, **not safety**. The classifier runs locally during review only, never preselects hosts or changes policy decisions, and cannot be combined with `--apply`.

### Optional: observe a trusted workflow

**Learn mode lets actions through.** Tool calls and connections that would prompt or be blocked, including explicit denies, proceed without approval even in headless mode. Torii records `would_block` instead. Secret redaction and tool-description filtering still run on supported requests. Keep auditing enabled to review the results.

```bash
torii policy mode          # show the saved mode (default: enforce)
torii policy mode learn    # change the default for new processes
torii pi                   # run a trusted task, then exit
torii policy mode enforce  # also updates running sessions unless pinned
torii policy learn -i      # review the audit log and confirm selected hosts
```

For one run, use `torii pi --torii-mode learn` instead of changing the file. Mode flags (`--mode` for `serve` and `wrap`) override `TORII_MODE`, which overrides the file. Wrappers and `serve` check the policy file every second. Rule and allowlist changes apply to subsequent checks. Switching from `learn` to `enforce` applies live unless the mode was explicitly pinned. **An enforcing process never switches to learn mode automatically.** Restart to opt into a downgrade or change the prompt backend or audit destination. Invalid or removed files leave the last valid policy active; check `torii status` for `invalid`, `override` or `restart_required`.

---

## Custom Policy (`~/.config/torii/policy.json`)

Torii auto-loads `~/.config/torii/policy.json` if present (override with `--policy` / `--torii-policy` / `TORII_POLICY`).

```bash
torii policy init    # optional starter file with sample allowed hosts
torii policy show    # inspect the saved policy
torii policy check   # validate JSON & field names strictly
torii policy path    # print effective policy path
```

Example `~/.config/torii/policy.json`:

```json
{
  "mode": "enforce",
  "allow_hosts": ["api.github.com", "registry.npmjs.org", "*.example.com"],
  "deny_hosts": ["pastebin.com"],
  "allow_tools": [],
  "deny_tools": ["deploy_production"],
  "extra_external_sinks": ["notify_pager"],
  "extra_sensitive_paths": ["secrets.yaml", ".npmrc"],
  "disabled_rules": [],
  "default_prompt": "auto"
}
```

- In enforce mode, explicit denies take precedence over allow lists. Egress checks exempt loopback and built-in upstream hosts before consulting host lists.
- `allow_hosts` accepts exact hosts and wildcard subdomains (`*.example.com`). It trusts a host, not a URL path or repository. Other tool rules can still apply.
- `disabled_rules` lets you suppress specific rule IDs (e.g., `TAINT_DESTRUCTIVE_MUTATION`).

---

## Audit Log (`torii log`)

By default, Torii writes decisions requiring intervention, `would_block` events, redactions, and tool-description filtering events to `~/.config/torii/audit.jsonl`. New events identify the wrapper instance, PID, agent, version, project name and ID, active mode and event source. Tool events include the call ID when available. `decision_source` distinguishes human decisions from automatic blocks, timeouts, cancellations and UI failures. `approval_latency_ms` records broker time. Status and audit details can contain sensitive command arguments. Review them before sharing.

```bash
torii log                        # last 30 security events
torii log --summary              # aggregate counts by action, rule, and target
torii log --action block -n 10   # filter recent blocks
torii log --action would_block   # review learn-mode events
torii log --rule EGRESS          # filter by rule substring
torii log --json                 # machine-readable JSONL output
torii log --clear                # truncate audit log
```

---

## Benchmark Results

These results cover the scenarios below, not all workloads. See [`eval/README.md`](eval/README.md) for the harness and reproduction steps.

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
- [Architecture](docs/architecture.md) — Agent routing, Pi hooks, policy decisions, session state, and limits.
- [Evaluation Harness & Results](eval/README.md) — Reproducible Coding-Agent and AgentDojo benchmark runners and detailed breakdowns.
