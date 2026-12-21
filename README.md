# Torii

**Keep your machine yours. Check everything crossing the gate.**

Torii is a lightweight, single-binary local security proxy for AI coding agents (`claude`, `codex`, `pi`). It sits at both the LLM API boundary and the outbound network (`HTTP CONNECT`) boundary—sharing one deterministic taint and provenance state so trusted work flows freely while prompt-injected tool calls and stealthy `bash` exfiltration stop at the gate.

> Status: Design & early prototyping.

## Documentation

- [Philosophy](docs/philosophy.md) — Core principles, trade-offs, and non-goals.
- [Competitive Landscape & Benchmarks](docs/landscape.md) — Comparison against existing agent firewalls, academic IFC defenses, and target evaluation suites.
