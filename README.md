# Torii

**Keep your machine yours. Check everything crossing the gate.**

Torii is a lightweight, single-binary local security proxy for AI coding agents (`claude`, `codex`, `pi`). It couples an LLM API reverse proxy (with OAuth passthrough, request-side secret DLP, and argument-provenance SSE `tool_use` gating) with a CA-free `HTTP CONNECT` domain egress proxy sharing one deterministic taint state.

## Quick Start

```bash
go build -o bin/torii ./cmd/torii

# 1. Run the zero-API-key offline demo (or pass --interactive to try Hold & Ask UX)
./bin/torii demo
./bin/torii demo --interactive

# 2. Wrap your local coding agent (works with OAuth subscriptions OR API keys / OpenRouter)
./bin/torii claude
./bin/torii codex
./bin/torii pi
./bin/torii wrap -- <any-agent>

# 3. Or run standalone proxies (e.g., for AgentDojo / CodeIPI evaluation)
./bin/torii serve --headless
```

## Documentation & Benchmarks

- [Philosophy](docs/philosophy.md) — Core principles, trade-offs, and non-goals.
- [Competitive Landscape & Benchmarks](docs/landscape.md) — Comparison against existing agent firewalls, academic IFC defenses, and target evaluation suites.
- [Architecture](docs/architecture.md) — OAuth passthrough, provenance tracking, SSE buffering, coupled `CONNECT` egress, and threat model.
- [Evaluation Harness & Results](eval/README.md) — Reproducible Baseline vs Torii benchmarks (Coding-Agent CodeIPI/Egress/DLP/MCPTox + 4-suite AgentDojo).
