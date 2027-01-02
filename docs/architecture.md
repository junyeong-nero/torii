# Architecture

Torii runs two local HTTP proxies in one Go process. They share a policy engine, an approval broker, and in-memory session state. `torii pi` also connects Pi's lifecycle hooks to that state.

```text
Agent ── provider base URL ──▶ LLM reverse proxy ──▶ Provider API
Pi    ── lifecycle events ───▶ Pi hook endpoints
Agent or subprocess ─────────▶ Egress proxy ───────▶ HTTP or CONNECT destination
```

## Agent routing and credentials

The wrappers start listeners on ephemeral loopback ports and set `HTTP_PROXY`, `HTTPS_PROXY`, and loopback exclusions for the child. The reverse proxy forwards provider authentication headers. Use only trusted upstreams: they receive the client's credentials and request body.

| Command | Routing |
| --- | --- |
| `torii claude` | Sets `ANTHROPIC_BASE_URL` to the local Anthropic route. |
| `torii codex` | Passes `chatgpt_base_url` and `openai_base_url` via `-c` for ChatGPT OAuth and API-key traffic without editing Codex's config. |
| `torii agy` | Sets `CLOUD_CODE_URL` for Antigravity CLI. Defaults to `--no-server` so the embedded server inherits the proxy settings. Explicit server options and the `server` subcommand are respected. |
| `torii pi` | Loads a temporary `-e` extension. It registers routes for Anthropic, OpenAI, OpenAI Codex, OpenRouter, Gemini CLI, and Antigravity without rewriting Pi's auth file. |
| `torii wrap -- my-agent` | Sets base URLs and proxy variables only. The client must honor them. |

`torii serve` defaults to `127.0.0.1:8787` for the LLM API and `127.0.0.1:8788` for egress. For example, set `OPENAI_BASE_URL=http://127.0.0.1:8787/openai/v1` and `HTTPS_PROXY=http://127.0.0.1:8788` on a compatible client, with `NO_PROXY=127.0.0.1,localhost`. Keep both listeners private: the local endpoints do not authenticate clients.

Both proxies use the `default` session unless told otherwise. The LLM proxy accepts `/s/<id>/...` or `X-Torii-Session`; egress accepts the header only. A custom LLM path alone does not associate subprocess connections with that session.

## Pi hooks are separate from HTTP transport

The extension sends events to the local `/_torii/pi/` endpoints:

- `context` rebuilds provenance from Pi's messages.
- `tool_call` checks the proposed call before execution. An already approved call ID avoids a second prompt.
- `tool_result` redacts recognized secrets in text blocks and updates session state immediately.

These checks can run even when a custom provider uses its own TLS connection. They do not expose that connection's payload to Torii or apply reverse-proxy filtering to it. The extension skips a check if its hook request fails. Calls outside Pi's hooks need a supported proxy path to be checked.

## Request and response checks

`internal/proxy` recognizes Anthropic Messages, OpenAI Chat Completions and Responses, and Gemini/Cloud Code requests. For supported JSON requests, Torii:

1. Replaces known secret patterns in tool results with `[TORII_REDACTED:<TYPE>]`. This is not a general scan of prompts or outbound traffic.
2. Rebuilds a snapshot from the supplied conversation (`internal/taint`). Tool results are matched to calls by ID, with a name fallback. User and system/developer text supply trusted entities. Results from tools such as `read`, `web_fetch`, or `get_issue` can taint the session. Torii tracks entities found only in untrusted output and compares selected argument strings with that output and user text.
3. Scans tool descriptions for known injection patterns. Matches taint the session and trigger sanitization before forwarding.

For recognized JSON or server-sent event (SSE) responses, Torii evaluates tool calls before releasing them to the client. It buffers streamed tool arguments and can send SSE keepalive comments while waiting for approval. Denied calls are removed or replaced with a notice according to the provider format. WebSocket upgrades receive HTTP 426; clients need an HTTP fallback.

## Policy and approvals

In **enforce** mode (default), `internal/policy` returns allow, ask, or block:

- **Tools:** Explicit tool and host denies and destructive shell patterns are checked even on clean sessions. `allow_tools` bypasses subsequent taint checks. When tainted, Torii checks for untrusted arguments, unverified destinations, sensitive paths and mutations, and destructive operations. Local file edits can quote untrusted text without triggering the untrusted-argument rule; sensitive-path checks still apply. At startup, Torii snapshots the launch repository's git remotes (`git remote -v`) and gates tainted `git push`, remote/config URL mutations, `gh --repo`/`-R`/`GH_REPO`/`gh api` calls targeting other repositories, and `gh gist create`/`edit` even when `github.com` or `api.github.com` is in `allow_hosts`.
- **Egress:** Loopback and built-in upstream hosts are exempt. Next come `deny_hosts`, `allow_hosts`, and session denials. Clean sessions and trusted hosts pass; other destinations in a tainted session normally require approval. The check runs before opening a tunnel.
- **Approval:** `internal/approval` supports terminal prompts and macOS dialogs. When the Pi UI is connected and the wrapper would use a dialog, it can prompt inside Pi instead. Timeouts deny the request. Headless mode blocks rather than prompting. **Always Allow** updates the running engine and attempts to persist the host in `allow_hosts`.

In **learn** mode, both proxies and Pi tool checks let ask and block decisions proceed, including explicit denies and headless blocks. They report `would_block` instead. Request redaction and tool-description filtering remain active. Learn mode is for trusted workflows, not containment.

## Live status and policy review

- `torii status -w` discovers wrappers and `serve` via `~/.config/torii/sessions/` and polls `GET /_torii/status`. Counters are per process; the default status query shows the default session's taint. Pi context turns can count toward the LLM total before the first proxied request. The counter is not proof that provider traffic passed through Torii.
- `torii log` reads the persistent audit trail (default `~/.config/torii/audit.jsonl`). `torii policy learn` reviews `would_block`, `block`, `deny`, and `deny_session` events. It excludes loopback, built-in upstreams, hosts covered by policy, and hosts with explicit denial records from suggestions.
- `torii policy learn -i` (`--interactive`) shows category hints and saves only selected hosts after confirmation. With `--enforce`, the same confirmation covers the mode change. Neither a category nor a suggestion establishes trust.
- `torii allow` and `torii policy mode` edit the user policy. `--project` on `allow` or `policy learn` scopes entries by exact, symlink-resolved launch directory. Project review matches the corresponding `project_id` (a truncated hash of that path, not anonymization). No repository file can grant trust by default.
- Running processes poll their startup policy path once a second. Each evaluation reads the rules and effective mode under one lock. Invalid or deleted policies leave the last valid snapshot active. Existing connections are not rechecked. Mode precedence is CLI flag, `TORII_MODE`, then `policy.json`. An enforce-to-learn downgrade, prompt backend change, or audit path change requires a restart. Other rule edits, including relaxations, take effect live: protect the policy file and its directory.
- `status --json` exposes `mode`, `saved_mode`, `policy_state` and `version_state`. A mode override takes precedence over the file. A version mismatch is relative to the querying CLI. Older processes can report unknown metadata; restart them to upgrade.
- Audit entries use a random `instance_id` per process, separate from the provider `session`. `source` identifies `llm_proxy`, `pi_hook` or `egress_proxy`. `decision_source` records `learn`, `policy`, `headless`, `user_allow`, `user_deny`, `timeout`, `canceled`, `screen_locked`, `unavailable` or `ui_error` for gated calls. Approval latency includes queue and UI wait time.
- `policy learn --classify` trains an ephemeral hostname classifier on explicit human choices from the selected history. It does not use command text, call external services, switch enforcement modes, or feed predictions back into training.

## Limits

Torii is not a sandbox. Clients can ignore base URLs or proxy variables, and raw sockets bypass egress checks. `CONNECT` policy checks the destination host, not the encrypted payload, path, or account. Allowing a shared host permits tunnels to that host across tenants. Startup git remote and `gh` repository checks inspect direct shell/CLI tool calls before execution, not arbitrary scripts or binaries that bypass those CLIs.

Coverage depends on recognized formats, available conversation history, and heuristic matches. Unrecognized calls or secrets can pass through, and benign actions can trigger prompts. Status and audit records may include command arguments, paths, and destinations; treat them as sensitive.
