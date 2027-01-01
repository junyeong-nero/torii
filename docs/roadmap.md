# Roadmap & Future Direction

This document records Torii's planned evolution based on real-world dogfooding across local and remote coding-agent sessions (`pi`, `claude`, `codex`, `agy`).

Torii's core stays a **single pure-Go binary with zero external runtime dependencies** and a **deterministic fast path with no model calls**. Everything below builds on top of that foundation without compromising it.

---

## 1. Three-Tier Hybrid Gate

Real-world coding sessions exposed two complementary needs:
- Routine work (`edit`, `git push`, `gh pr create`, package registries) must flow with near-zero false positives.
- Ambiguous boundary crossings (a tainted session touching a never-seen-before host or tool target) are hard to judge purely by static rules without interrupting the user—especially in remote or unattended sessions.

The proposed **three-tier gate** would add an optional judge between the existing rules and human review. Current releases do not call a judge or accept a `judge` key in `policy.json`.

```text
[LLM Tool Call / Outbound Egress]
        │
        ▼
[Tier 1: Deterministic Fast Path — enforce mode]
  ├─ Apply DLP and tool-schema sanitization independently
  ├─ Resolve explicit denies and routine allows without a model
  ├─ Destructive shell matches ──▶ human review or headless deny, never a judge
  └─ Eligible ambiguous calls (ActionAsk) ──▶ Tier 2 if configured, else Tier 3
        │
        ▼
[Tier 2: Optional Decision Model Slow Path — opt-in, default OFF]
  Proposed `approval.Broker` middleware calling an external
  OpenAI-compatible HTTP endpoint (`net/http` stdlib only — zero bundled weights).
  Input:  recent trusted user intent + taint provenance + proposed action +
          explicit policy boundaries (examples & counterexamples).
  Output: strict JSON {"verdict": "ALLOW" | "BLOCK" | "ESCALATE", "reason": "..."}
  ├─ ALLOW    → allow_once (model cannot edit policy.json) + audit `judge_allow`
  ├─ BLOCK    → block immediately + audit `judge_block`
  └─ ESCALATE / timeout (3–4s) / parse error ──▶ Tier 3 (fail-safe)
        │
        ▼
[Tier 3: Human Hold & Ask]
  In-TUI select (Pi / Ovis mobile), native desktop dialog (with screen-lock detection),
  or deny in headless mode.
```

### Planned `policy.json` shape for opt-in `judge`

```json
{
  "mode": "enforce",
  "allow_hosts": ["api.github.com", "github.com", "registry.npmjs.org"],
  "judge": {
    "endpoint": "http://127.0.0.1:11434/v1/chat/completions",
    "model": "qwen3:1.7b",
    "api_key_env": "",
    "timeout_ms": 4000,
    "on_uncertain": "escalate"
  }
}
```

Without a judge, policy decisions remain local and deterministic.

---

## 2. Adaptive Policy Learning (`learn` → `policy.json`)

Borrowing the battle-tested onboarding model of SELinux (`permissive` → `audit2allow` → `enforce`) and AppArmor:

1. **Observe without breaking workflows (`mode: "learn"`)** *(implemented)*
   - Run `torii policy mode learn` (or `--torii-mode learn`).
   - All tool calls and egress connections pass while Torii logs every `would_block` event to `~/.config/torii/audit.jsonl` and keeps automatic secret DLP redaction active.
   - Monitor live wrapped harnesses with `torii status -w`.
2. **Review suggestions (`torii policy learn -i`)** *(implemented)*
   - Select individual hosts and confirm before saving. Category hints help separate development infrastructure from browser traffic, but neither frequency nor category establishes trust.
3. **Enforce (`torii policy mode enforce`)** *(implemented)*
   - Running wrappers reload policy rules and switch to enforcement unless explicitly pinned. A downgrade to learn mode requires a restart.

`torii policy learn --classify` offers optional offline hostname preference hints. Future work: measure these hints on held-out operator labels and surface repeated `judge_allow` decisions for manual review. Never promote a host automatically.

---

## 3. Candidate Models for Tier 2 (Optional Slow Path)

These are evaluation candidates, not supported integrations or Torii benchmark results. Check endpoint compatibility, input format and output semantics before use.

| Deployment Tier | Candidate Models | Runtime | Notes |
| --- | --- | --- | --- |
| **Local general small (privacy-first)** | `Qwen3-1.7B`, `Qwen3-4B` | Ollama / `llama-server` (`127.0.0.1`) | Evaluate shell, MCP tools and egress separately with explicit policy boundaries. |
| **Local specialized guard** | `shellkeeper-0.6b`, `toolgate` | Model-specific adapter | Check whether a shell or tool-call classifier can express abstention. Do not assume coverage of egress. |
| **Hosted mini (opt-in only)** | `gemini-2.5-flash-lite`, `gpt-4.1-mini`, `claude-haiku-4-5` | Existing API key / OpenRouter | Measure false approvals, interruptions, latency and cost against a local baseline. Consider secondary data exposure first. |

### Supporting Research
- **Explicit policy boundaries matter more than model size alone** (*Decision Models as Policy Gates for Coding Agents*, [arXiv:2611.02155](https://arxiv.org/abs/2611.02155)): supplying concise examples and counterexamples raised recall up to 98.2% while cutting unnecessary interruptions from 30.6% to 4.8%.
- **Hybrid fast/slow supervision + adaptive promotion** (*Argus: Small Models, Safer Agents*, [arXiv:2612.30197](https://arxiv.org/abs/2612.30197)): pairing a deterministic rule/allowlist fast path with a small slow-path supervisor and promoting verified safe patterns cuts slow-path traffic while keeping hard-block guarantees intact.

---

## 4. Security Considerations for Judge Models

Routing proxy decisions through an external model introduces its own threat surface that must be mitigated by design:

- **Privacy & secondary secret leakage:** Before sending any prompt to a judge endpoint, always run `taint.RedactSecrets` and send only minimal structured metadata (tool name, redacted arguments, target host, short user intent)—never raw file contents or full transcripts. Prefer local `127.0.0.1` inference (`ollama` / `llama-server`); treat hosted cloud judge endpoints as explicit opt-in only.
- **Judge hijacking (indirect prompt injection against the judge):** Never allow a judge to override hard-block rules (DLP, destructive shell patterns, MCP schema poisoning, `deny_hosts`), restrict judge approvals to `allow_once` (never `allow_session` or `policy.json` writes), and exclude raw untrusted tool output bodies from judge inputs.
- **Availability & cost exhaustion (DoS):** Enforce tight timeouts (3–4s), per-minute rate limits on judge calls, and fail-safe fallback (`ESCALATE` or `DENY`) on error or timeout.
- **Credential isolation & proxy loop prevention:** Judge HTTP requests must bypass Torii's own `HTTPS_PROXY` (`Proxy: nil`) to avoid self-recursion, and judge API keys should not be exposed unnecessarily to wrapped child agent processes.

---

## 5. Safe Local Personalization (Why Not Naive Self-Training?)

Self-training a binary classifier directly on a developer's own logs is appealing in theory, but dangerous in security proxies for two reasons:

1. **Severe class imbalance:** Developer logs can contain very few confirmed attacks, causing naive classifiers to favor `safe`. An audit event is not a ground-truth label.
2. **Adversarial model poisoning:** Feeding a model's own predictions back into training (pseudo-labeling) lets an attacker gradually drift the firewall into approving malicious patterns. Only **explicit operator-confirmed labels** may enter any adaptation loop.

Two safer local personalization paths fit Torii's architecture:

- **Path A — Pure-Go lightweight linear classifier:** The first implementation learns hostname similarity from explicit human allow and deny decisions, not from blocked events or tool arguments. It predicts a review preference, not malicious intent. It never runs on the proxy path. Evaluate any extension to command classification separately with labeled benign actions and a held-out synthetic red-team corpus.
- **Path B — Frozen pretrained small model + local few-shot / threshold calibration:** Keep weights of a pretrained guard model (`shellkeeper-0.6b`, `Qwen3-1.7B`, etc.) frozen, retrieve top-K operator-confirmed allow/deny examples as in-context boundaries, and calibrate only the risk threshold locally. Avoids local fine-tuning infrastructure and stays trivially reversible by editing a JSON file.

---

## 6. Non-Negotiable Invariants

- **Zero bundled ML runtimes or weights** in the `torii` binary (pure Go stdlib only).
- **Hard-block rules cannot be bypassed by a judge model** (DLP, destructive shell commands, MCP schema poisoning, `deny_hosts`).
- **Judges never mutate `policy.json`** directly—persistent allowlist changes always require explicit operator approval (`torii allow`, `torii policy learn --apply`, or clicking `Always Allow`).
- **Honest security & utility measurement**: any future `JudgeBroker` addition will be benchmarked on real `audit.jsonl` traces + AgentDojo for Attack Success Rate, benign Task Utility, false-alarm rate, and p95 latency.
