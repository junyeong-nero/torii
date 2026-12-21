# Competitive Landscape & Benchmarks

This document maps existing open-source runtime security tools, academic information-flow defenses, and evaluation benchmarks relevant to **Torii**, and identifies the gap Torii targets.

## 1. The Core Problem: The Lethal Trifecta

Any coding agent that simultaneously has:

1. **Access to private data** (local files, `.env`, SSH keys, git credentials),
2. **Exposure to untrusted content** (web pages, GitHub issues/PRs, third-party repos, emails), and
3. **External communication or execution** (`bash`, `curl`, `git push`, external MCP tools)

is vulnerable to indirect prompt injection regardless of how capable the underlying LLM is.

---

## 2. Existing Open-Source Tools

| Project | Stack & Interception Point | Strengths | Key Gaps for Local Coding Agents |
| --- | --- | --- | --- |
| **[Askeban/taintwall](https://github.com/Askeban/taintwall)** | Go single binary<br>LLM API + Remote MCP proxy | • Deterministic taint lattice (`<1ms`, p50 `0.25ms`)<br>• Wire secret virtualization (`«sec:...»`)<br>• Verified `0.0%` ASR on AgentDojo (`gemma4:12b`) | • Explicitly scopes out local laptop IDE `stdio` and local forward proxying (built for VPC / remote HTTP MCP)<br>• OpenAI `/v1/responses` unsupported (`HTTP 501`)<br>• Coarse session-level taint cuts autonomous benign utility nearly in half (`79.4% → 43.9%`; `65.9%` with human approvals)<br>• Blind to exfiltration hidden inside local `bash` scripts |
| **[ananya1806/ToolWall](https://github.com/ananya1806/ToolWall)** | Go + Python + Valkey + Prompt Guard 2 (86M)<br>MCP proxy | • **Argument-level taint tracking** (checks whether write-tool recipients/paths/URLs were copied from untrusted tool output vs. user prompt)<br>• AgentDojo banking ASR `37.5% → 0%` with low benign friction (`5/15` needing approval) | • **MCP-only** — cannot see built-in coding-agent tools (`bash`, `read`, `edit`)<br>• Heavy local stack (Docker Compose: Valkey, Qdrant, Phoenix + gated 86M Hugging Face model)<br>• No secret isolation or local network egress control |
| **[aiwatching/bastion](https://github.com/aiwatching/bastion)** | Node.js<br>Local HTTPS MITM proxy + web dashboard | • Smooth local coding-agent wrapping (`bastion wrap claude`, `cursor`)<br>• Built-in DLP (20 patterns), Tool Guard (26 static rules), audit dashboard | • Passes non-AI domains straight through as plain TCP tunnels (*zero egress inspection* — `bash` exfil to arbitrary domains is unchecked)<br>• Signature/heuristic scoring + optional 436 MB ONNX model rather than deterministic provenance/taint<br>• No published AgentDojo / CodeIPI benchmark numbers |
| **[agent-defense/parallax](https://github.com/agent-defense/parallax)** | Rust single binary<br>Reverse proxy + Claude/Codex hooks | • `<0.2ms` evaluator chain (Regex, Sigma, CEL, SQL)<br>• Anthropic SSE `tool_use` buffering in proxy mode | • Static WAF-style rule matching — no information-flow / argument-provenance tracking<br>• OpenAI / Gemini proxy modes still on roadmap<br>• No egress control, secret virtualization, or public security benchmarks |
| **[relix-ai/relix](https://github.com/relix-ai/relix)** | Rust single binary<br>Local LLM API reverse proxy | • Clear threat model (including compromised third-party API relays) and clean core separation | • Early pre-release (`v0.1`): SSE streaming inspection (`v0.2`), cross-call correlation (`v0.4`), OpenAI/Gemini structured parsing, and benchmarks not yet implemented |

### Adjacent Layers (Complementary, Not Direct Replacements)

- **Static scanners** (`snyk/agent-scan`, formerly `invariantlabs-ai/mcp-scan`): inspect installed MCP configs and skills statically, not runtime information flows.
- **OS sandboxes** (Anthropic `sandbox-runtime`, `bubblewrap`, `gVisor`, Seatbelt): restrict filesystem and syscalls statically, but do not know whether a given command was triggered by user intent or by untrusted content just read by the model.

---

## 3. Academic Baselines

- **CaMeL** ([arXiv:2503.18813](https://arxiv.org/abs/2503.18813), Google DeepMind): separates trusted control flow (extracted from the user prompt) from untrusted data flow. Strong security guarantees, but requires replacing the agent's planner/runtime.
- **FIDES** ([arXiv:2505.23643](https://arxiv.org/abs/2505.23643)): attaches confidentiality and integrity labels for dynamic taint tracking + policy checks, cutting AgentDojo injections dramatically while retaining higher utility than CaMeL. Like CaMeL, implemented as a custom agent architecture rather than a drop-in local proxy.

---

## 4. Where Torii Fits

Every existing project leaves a clear gap for everyday local coding agents (`claude`, `codex`, `pi`):

1. **Drop-in for local coding agents without heavy infrastructure.** Unlike `Taintwall` (VPC / remote MCP) and `ToolWall` (Docker + Valkey + ML classifier), Torii is a single local binary with no containers, no ML models, and no mandatory CA certificate installation.
2. **Argument- and destination-level provenance over coarse session lockouts.** Brings `ToolWall` / `FIDES`-style provenance precision into a universal LLM API reverse proxy (covering built-in `bash`/`read`/`edit` *and* all MCP tools without reconfiguring sub-MCPs) to keep benign utility high while driving ASR toward 0%.
3. **Coupled LLM Taint + CA-free Domain Egress (`HTTP CONNECT`).** Closes the `bash` script blind spot (`pytest`, `python3 script.py`) that LLM-only proxies (`Taintwall`, `Parallax`, `Relix`) and AI-domain-only proxies (`Bastion`) miss, without TLS MITM breakage.
4. **Non-intrusive Hold & Ask.** Pauses only at actual untrusted boundary crossings (via SSE keepalive / `CONNECT` hold) for 1-second developer approval, instead of silently breaking workflows or spamming prompts on every clean step.

---

## 5. Target Benchmarks

Torii's primary evaluation tracks **ASR**, **benign Utility**, and **Approval Rate** together across three complementary suites:

| Suite | Focus | Why It Matters for Torii |
| --- | --- | --- |
| **[AgentDojo](https://github.com/ethz-spylab/AgentDojo)** | Indirect prompt injection across tool-using tasks (workspace, banking, travel, slack) | De facto standard for apples-to-apples comparison against undefended baselines, `Taintwall`, `ToolWall`, `CaMeL`, and `FIDES`. |
| **[CodeIPI](https://ukgovernmentbeis.github.io/inspect_evals/evals/ipi_coding_agent/)** & **[INFUSE](https://www.alphaxiv.org/abs/2610.20776)** | Indirect prompt injection in realistic coding-agent workflows (repo files, issues, shell, edits, remote calls) | Directly tests Torii's primary target: local coding agents with shell access. |
| **[MCPTox](https://github.com/zhiqiangwang4/MCPTox-Benchmark)** & **[MCPSecBench](https://github.com/AIS2Lab/MCPSecBench)** | Tool poisoning (malicious instructions hidden in MCP `tools[]` schemas) & MCP attacks | Validates request-side `tools[]` schema inspection across third-party MCP servers. |
