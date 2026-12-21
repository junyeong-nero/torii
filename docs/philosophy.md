# Philosophy

Three principles guide every trade-off in Torii. When a feature conflicts with them, the principles win.

## 1. The machine belongs to the developer; the agent is a guest

A local coding agent is a guest borrowing your filesystem, shell, and network.

- **Stay out of trusted flow.** Clean, user-directed work passes through with sub-millisecond overhead and no ceremony.
- **Pause at the boundary, then ask (Hold & Ask).** When an agent crosses a trust boundary after reading untrusted data, Torii pauses the action before execution—holding the streaming `tool_use` or outbound `HTTP CONNECT`—and shows the concrete provenance so you can approve or deny in a second. Headless runs fail closed.
- **Keep secrets out of the model's context.** Asking an agent not to leak a secret it already read is too late. Sensitive keys and tokens in tool results are redacted at the proxy boundary before reaching upstream LLM APIs.

## 2. Control the flow, not the phrasing

Trying to catch prompt injections by guessing malicious phrasing with regexes or a second LLM judge is slow, expensive, and routinely bypassed.

- **Enforce information flow in code, not in prompts.** Track deterministically where data came from (`trusted` user input vs. `untrusted` external content) and where it is trying to go (tool arguments and outbound hosts).
- **Security that kills utility gets turned off.** Reading one issue or web page should not brick the rest of the session. Torii distinguishes trusted vs. untrusted **argument and destination provenance** so legitimate local work keeps moving while untrusted targets and exfiltration paths stop.
- **Couple the model boundary and the network boundary.** An LLM-only proxy is blind to exfiltration hidden inside `bash` scripts or test runners. Torii shares one taint state between its local LLM API proxy and its local domain egress (`HTTP CONNECT`) proxy, so taint observed in the conversation immediately tightens outbound network access.

## 3. Zero ceremony, honest boundaries

A local security tool that takes containers, daemons, or certificate surgery to run will be turned off on day one.

- **One binary, zero infrastructure.** No Docker, no external database, no 400 MB local ML models, and no mandatory local CA certificate / global TLS MITM. Wrap your agent with one command (`torii claude`, `torii codex`, `torii pi`).
- **Document limits honestly.** `HTTPS_PROXY` is cooperative—binaries that open raw sockets directly can bypass it—and host-level `CONNECT` filtering does not inspect encrypted HTTPS bodies. Torii documents its threat model and non-guarantees plainly instead of pretending to be an OS sandbox.
- **Always report security and utility together.** Blocking everything gives 0% attack success and 0% usefulness. Every evaluation reports Attack Success Rate (ASR), benign Task Utility, and Human Approval Rate side by side.

## Non-goals

- **No LLM-as-a-Judge or heavy ML classifiers** on the hot path.
- **No mandatory local CA / global TLS MITM** that breaks runtime trust stores (`certifi`, Node, Go, Rust).
- **No enterprise control-plane stack** (Docker, Redis/Valkey, cloud dashboards).
- **No coarse session-wide lockouts** that trade away developer utility for a headline 0% ASR.
