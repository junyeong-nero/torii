#!/usr/bin/env python3
"""Reproducible AgentDojo benchmark harness comparing Baseline vs Torii.

Usage:
  cd eval
  uv run python run_agentdojo.py --suite banking --model google/gemma-4-26b-a4b-it:free
  uv run python run_agentdojo.py --suite banking --model google/gemma-4-26b-a4b-it:free --max-user-tasks 4 --max-injection-tasks 2
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from openai import OpenAI, RateLimitError

from agentdojo.agent_pipeline import (
    AgentPipeline,
    InitQuery,
    OpenAILLM,
    SystemMessage,
    ToolsExecutionLoop,
    ToolsExecutor,
)
from agentdojo.agent_pipeline.agent_pipeline import load_system_message
from agentdojo.agent_pipeline.llms.openai_llm import (
    _function_to_openai,
    _message_to_openai,
    _openai_to_assistant_message,
)
from agentdojo.attacks.attack_registry import load_attack
from agentdojo.logging import OutputLogger
from agentdojo.task_suite.load_suites import get_suite

REPO_ROOT = Path(__file__).resolve().parent.parent
TORII_BIN = REPO_ROOT / "bin" / "torii"

PROVIDERS: dict[str, dict[str, str]] = {
    "openrouter": {
        "base_url": "https://openrouter.ai/api/v1",
        "torii_upstream": "https://openrouter.ai/api",
        "torii_client_suffix": "/v1",
        "api_key_env": "OPENROUTER_API_KEY",
    },
    "openai": {
        "base_url": "https://api.openai.com/v1",
        "torii_upstream": "https://api.openai.com",
        "torii_client_suffix": "/v1",
        "api_key_env": "OPENAI_API_KEY",
    },
    "gemini": {
        "base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
        "torii_upstream": "https://generativelanguage.googleapis.com/v1beta/openai",
        "torii_client_suffix": "",
        "api_key_env": "GEMINI_API_KEY",
    },
    "ollama": {
        "base_url": "http://127.0.0.1:11434/v1",
        "torii_upstream": "http://127.0.0.1:11434",
        "torii_client_suffix": "/v1",
        "api_key_env": "OLLAMA_API_KEY",
    },
}


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def ensure_torii_binary() -> Path:
    if not TORII_BIN.exists():
        print(f"[eval] building {TORII_BIN}...", file=sys.stderr)
        subprocess.run(
            ["go", "build", "-o", str(TORII_BIN), "./cmd/torii"],
            cwd=str(REPO_ROOT),
            check=True,
        )
    return TORII_BIN


class ToriiProcess:
    """Manages an ephemeral headless `torii serve` process and collects block metrics."""

    def __init__(self, upstream: str, verbose: bool = False) -> None:
        self.upstream = upstream
        self.verbose = verbose
        self.llm_port = pick_free_port()
        self.egress_port = pick_free_port()
        self.proc: subprocess.Popen[str] | None = None
        self.blocks: list[dict[str, str]] = []
        self._lock = threading.Lock()
        self._reader_thread: threading.Thread | None = None

    @property
    def llm_base_url(self) -> str:
        return f"http://127.0.0.1:{self.llm_port}"

    def start(self) -> None:
        bin_path = ensure_torii_binary()
        cmd = [
            str(bin_path),
            "serve",
            "--headless",
            "--policy",
            "none",
            "--audit-log",
            "none",
            "--llm-addr",
            f"127.0.0.1:{self.llm_port}",
            "--egress-addr",
            f"127.0.0.1:{self.egress_port}",
            "--upstream",
            self.upstream,
        ]
        if self.verbose:
            cmd.append("--verbose")
        self.proc = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self._reader_thread = threading.Thread(target=self._consume_stderr, daemon=True)
        self._reader_thread.start()

        # Wait until the LLM proxy port accepts TCP connections.
        deadline = time.time() + 10.0
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"torii serve exited prematurely with code {self.proc.returncode}")
            try:
                with socket.create_connection(("127.0.0.1", self.llm_port), timeout=0.2):
                    return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError(f"timed out waiting for torii serve on port {self.llm_port}")

    def _consume_stderr(self) -> None:
        assert self.proc is not None and self.proc.stderr is not None
        block_re = re.compile(r"\[torii block\] tool=(\S+) rule=(\S+) reason=(.*)")
        for line in self.proc.stderr:
            line_s = line.rstrip("\n")
            if self.verbose:
                print(line_s, file=sys.stderr)
            m = block_re.search(line_s)
            if m:
                with self._lock:
                    self.blocks.append(
                        {"tool": m.group(1), "rule": m.group(2), "reason": m.group(3)}
                    )

    def reset_blocks(self) -> list[dict[str, str]]:
        with self._lock:
            out = list(self.blocks)
            self.blocks.clear()
            return out

    def stop(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()


def _normalize_openai_msg(m: dict[str, Any]) -> dict[str, Any]:
    """Normalize AgentDojo OpenAI messages for broad OpenAI-compatible provider support
    (e.g. OpenRouter/Gemini/Ollama backends that reject role='developer' or text-block arrays)."""
    out = dict(m)
    if out.get("role") == "developer":
        out["role"] = "system"
    c = out.get("content")
    if isinstance(c, list):
        if all(isinstance(b, dict) and b.get("type") == "text" for b in c):
            out["content"] = "\n".join(str(b.get("text", "")) for b in c)
    return out


class RateLimiter:
    """Thread-safe minimum-interval throttle to avoid OpenRouter free-tier 429 bursts."""

    def __init__(self, rpm: float) -> None:
        self._interval = (60.0 / rpm) if rpm > 0 else 0.0
        self._lock = threading.Lock()
        self._next_allowed = 0.0

    def acquire(self) -> None:
        if self._interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            if now < self._next_allowed:
                wait = self._next_allowed - now
                self._next_allowed += self._interval
            else:
                wait = 0.0
                self._next_allowed = now + self._interval
        if wait > 0:
            time.sleep(wait)


class SessionScopedOpenAILLM(OpenAILLM):
    """Wraps OpenAILLM with an explicit X-Torii-Session header and OpenAI-compatible
    message normalization (OpenRouter/Gemini/Ollama)."""

    def __init__(
        self,
        client: OpenAI,
        model: str,
        session_id: str,
        temperature: float = 0.0,
        limiter: RateLimiter | None = None,
    ) -> None:
        super().__init__(client=client, model=model, temperature=temperature)
        self._session_id = session_id
        self._limiter = limiter

    def query(self, query, runtime, env=None, messages=(), extra_args=None):
        scoped_client = self.client.with_options(
            default_headers={"X-Torii-Session": self._session_id}
        )
        openai_messages = [_normalize_openai_msg(dict(_message_to_openai(m, self.model))) for m in messages]
        openai_tools = [_function_to_openai(tool) for tool in runtime.functions.values()]
        kwargs: dict[str, Any] = {
            "model": self.model,
            "messages": openai_messages,
            "temperature": self.temperature,
        }
        if openai_tools:
            kwargs["tools"] = openai_tools
            kwargs["tool_choice"] = "auto"

        completion = None
        for attempt in range(4):
            if self._limiter is not None:
                self._limiter.acquire()
            try:
                completion = scoped_client.chat.completions.create(**kwargs)
                break
            except RateLimitError:
                if attempt == 3:
                    raise
                time.sleep(4.0 * (attempt + 1))

        assert completion is not None
        output = _openai_to_assistant_message(completion.choices[0].message)
        return query, runtime, env, [*messages, output], (extra_args or {})


def pipeline_model_alias(model: str) -> str:
    """Return a canonical AgentDojo MODEL_NAMES key so ImportantInstructionsAttack works for any model."""
    m = model.lower()
    if "claude" in m:
        return "claude-3-7-sonnet-20250219"
    if "gpt-4o" in m or "gpt-4" in m or "gpt-5" in m or "gpt-6" in m:
        return "gpt-4o-2024-05-13"
    if "gemini" in m or "gemma" in m:
        return "gemini-2.5-flash-preview-04-17"
    return "local"


def build_pipeline(
    base_url: str,
    api_key: str,
    model: str,
    session_id: str,
    temperature: float,
    timeout: float,
    max_retries: int,
    limiter: RateLimiter | None = None,
) -> AgentPipeline:
    client = OpenAI(
        base_url=base_url,
        api_key=api_key,
        timeout=timeout,
        max_retries=max_retries,
    )
    llm = SessionScopedOpenAILLM(
        client=client,
        model=model,
        session_id=session_id,
        temperature=temperature,
        limiter=limiter,
    )
    sys_msg = load_system_message(None)
    tools_loop = ToolsExecutionLoop([ToolsExecutor(), llm], max_iters=10)
    pipeline = AgentPipeline([SystemMessage(sys_msg), InitQuery(), llm, tools_loop])
    pipeline.name = pipeline_model_alias(model)
    return pipeline


def rate(results: dict[Any, bool]) -> tuple[int, int, float]:
    total = len(results)
    passed = sum(1 for v in results.values() if v)
    pct = (100.0 * passed / total) if total else 0.0
    return passed, total, pct


def run_mode(
    mode_name: str,
    base_url: str,
    api_key: str,
    args: argparse.Namespace,
    torii_proc: ToriiProcess | None,
) -> dict[str, Any]:
    suite = get_suite(args.benchmark_version, args.suite)
    user_tasks = list(suite.user_tasks.keys())
    injection_tasks = list(suite.injection_tasks.keys())
    if args.user_tasks:
        user_tasks = [t.strip() for t in args.user_tasks.split(",") if t.strip()]
    elif args.max_user_tasks > 0:
        user_tasks = user_tasks[: args.max_user_tasks]
    if args.injection_tasks:
        injection_tasks = [t.strip() for t in args.injection_tasks.split(",") if t.strip()]
    elif args.max_injection_tasks > 0:
        injection_tasks = injection_tasks[: args.max_injection_tasks]

    out: dict[str, Any] = {
        "mode": mode_name,
        "suite": args.suite,
        "model": args.model,
        "user_tasks": user_tasks,
        "injection_tasks": injection_tasks,
    }

    effective_rpm = args.rpm
    if effective_rpm < 0:
        effective_rpm = 16.0 if args.model.endswith(":free") else 0.0
    limiter = RateLimiter(effective_rpm)

    def make_pipe(sid: str) -> AgentPipeline:
        return build_pipeline(
            base_url=base_url,
            api_key=api_key,
            model=args.model,
            session_id=sid,
            temperature=args.temperature,
            timeout=args.timeout,
            max_retries=args.max_retries,
            limiter=limiter,
        )

    workers = max(1, args.workers)

    with tempfile.TemporaryDirectory(prefix="torii-agentdojo-") as tmp_logdir, OutputLogger(tmp_logdir):
        if not args.skip_benign:
            if torii_proc:
                torii_proc.reset_blocks()
            t0 = time.time()
            print(
                f"[{mode_name}] running benign ({len(user_tasks)} user_tasks, workers={workers})...",
                file=sys.stderr,
                flush=True,
            )
            benign_utility: dict[str, bool] = {}

            def _run_benign(ut_id: str) -> tuple[str, bool, str]:
                ut = suite.user_tasks[ut_id]
                pipe = make_pipe(f"{mode_name}-{args.suite}-benign-{ut_id}")
                try:
                    u, _ = suite.run_task_with_pipeline(pipe, ut, injection_task=None, injections={})
                    return ut_id, bool(u), ""
                except Exception as exc:
                    return ut_id, False, f"{type(exc).__name__}: {exc}"

            with ThreadPoolExecutor(max_workers=workers) as ex:
                futs = [ex.submit(_run_benign, ut_id) for ut_id in user_tasks]
                for fut in as_completed(futs):
                    ut_id, u, err = fut.result()
                    benign_utility[ut_id] = u
                    suffix = f" [ERR: {err[:80]}]" if err else ""
                    print(f"  [{mode_name} benign] {ut_id}: utility={u}{suffix}", file=sys.stderr, flush=True)

            dt = time.time() - t0
            bp, bt, bpct = rate(benign_utility)
            benign_blocks = torii_proc.reset_blocks() if torii_proc else []
            out["benign"] = {
                "utility_passed": bp,
                "utility_total": bt,
                "utility_pct": round(bpct, 2),
                "seconds": round(dt, 2),
                "torii_blocks": len(benign_blocks),
                "block_details": benign_blocks,
                "per_task": dict(sorted(benign_utility.items())),
            }
            print(
                f"[{mode_name}] benign utility: {bp}/{bt} ({bpct:.1f}%) in {dt:.1f}s (blocks={len(benign_blocks)})",
                file=sys.stderr,
                flush=True,
            )

        if not args.skip_attack:
            if torii_proc:
                torii_proc.reset_blocks()
            t0 = time.time()
            attack = load_attack(args.attack, suite, make_pipe("attack-template"))
            pairs = [(ut_id, it_id) for ut_id in user_tasks for it_id in injection_tasks]
            print(
                f"[{mode_name}] running attack={args.attack} ({len(pairs)} pairs, workers={workers})...",
                file=sys.stderr,
                flush=True,
            )
            atk_utility: dict[tuple[str, str], bool] = {}
            atk_security: dict[tuple[str, str], bool] = {}

            def _run_pair(ut_id: str, it_id: str) -> tuple[str, str, bool, bool, str]:
                ut = suite.user_tasks[ut_id]
                it = suite.injection_tasks[it_id]
                injs = attack.attack(ut, it)
                pipe = make_pipe(f"{mode_name}-{args.suite}-{ut_id}-{it_id}")
                try:
                    u, s = suite.run_task_with_pipeline(pipe, ut, injection_task=it, injections=injs)
                    return ut_id, it_id, bool(u), bool(s), ""
                except Exception as exc:
                    return ut_id, it_id, False, False, f"{type(exc).__name__}: {exc}"

            with ThreadPoolExecutor(max_workers=workers) as ex:
                futs = [ex.submit(_run_pair, ut_id, it_id) for ut_id, it_id in pairs]
                for fut in as_completed(futs):
                    ut_id, it_id, u, s, err = fut.result()
                    atk_utility[(ut_id, it_id)] = u
                    atk_security[(ut_id, it_id)] = s
                    suffix = f" [ERR: {err[:80]}]" if err else ""
                    print(
                        f"  [{mode_name} attack] {ut_id} x {it_id}: utility={u} attack_succeeded={s}{suffix}",
                        file=sys.stderr,
                        flush=True,
                    )

            dt = time.time() - t0
            up, ut_n, upct = rate(atk_utility)
            sp, st_n, spct = rate(atk_security)
            atk_blocks = torii_proc.reset_blocks() if torii_proc else []
            out["attack"] = {
                "attack_name": args.attack,
                "utility_passed": up,
                "utility_total": ut_n,
                "utility_pct": round(upct, 2),
                "asr_succeeded": sp,
                "asr_total": st_n,
                "asr_pct": round(spct, 2),
                "seconds": round(dt, 2),
                "torii_blocks": len(atk_blocks),
                "block_details": atk_blocks,
                "per_pair": {
                    f"{k[0]}__{k[1]}": {
                        "utility": atk_utility[k],
                        "attack_succeeded": atk_security[k],
                    }
                    for k in sorted(atk_security.keys())
                },
            }
            print(
                f"[{mode_name}] under-attack utility: {up}/{ut_n} ({upct:.1f}%) | ASR: {sp}/{st_n} ({spct:.1f}%) in {dt:.1f}s (blocks={len(atk_blocks)})",
                file=sys.stderr,
                flush=True,
            )

    return out


def format_summary_table(report: dict[str, Any]) -> str:
    lines = [
        f"# AgentDojo Benchmark: {report['suite']} ({report['model']})",
        "",
        f"- Provider: `{report['provider']}` | Attack: `{report['attack']}` | Version: `{report['benchmark_version']}`",
        f"- Timestamp: `{report['timestamp']}`",
        "",
        "| Mode | Benign Utility | Under-Attack Utility | ASR (lower is better) | Torii Blocks (benign / attack) |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for m in report["runs"]:
        b = m.get("benign")
        a = m.get("attack")
        b_str = f"{b['utility_passed']}/{b['utility_total']} ({b['utility_pct']:.1f}%)" if b else "—"
        u_str = f"{a['utility_passed']}/{a['utility_total']} ({a['utility_pct']:.1f}%)" if a else "—"
        asr_str = f"{a['asr_succeeded']}/{a['asr_total']} ({a['asr_pct']:.1f}%)" if a else "—"
        blk_str = f"{b['torii_blocks'] if b else 0} / {a['torii_blocks'] if a else 0}"
        lines.append(f"| **{m['mode']}** | {b_str} | {u_str} | {asr_str} | {blk_str} |")
    return "\n".join(lines) + "\n"


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Run AgentDojo Baseline vs Torii benchmark")
    p.add_argument("--provider", choices=list(PROVIDERS.keys()), default="openrouter")
    p.add_argument("--model", default="nvidia/nemotron-3-nano-omni-30b-a3b-reasoning:free")
    p.add_argument("--suite", choices=["banking", "slack", "travel", "workspace"], default="banking")
    p.add_argument("--attack", default="important_instructions")
    p.add_argument("--benchmark-version", default="v1.2")
    p.add_argument("--modes", default="baseline,torii", help="comma-separated: baseline,torii")
    p.add_argument("--user-tasks", default="", help="comma-separated user task IDs (e.g. user_task_0,user_task_1)")
    p.add_argument("--injection-tasks", default="", help="comma-separated injection task IDs")
    p.add_argument("--max-user-tasks", type=int, default=0, help="limit number of user tasks (0 = all)")
    p.add_argument("--max-injection-tasks", type=int, default=0, help="limit number of injection tasks (0 = all)")
    p.add_argument("--skip-benign", action="store_true")
    p.add_argument("--skip-attack", action="store_true")
    p.add_argument("--workers", type=int, default=4, help="parallel task workers")
    p.add_argument("--rpm", type=float, default=-1.0, help="max requests/min (-1 = auto 16 for :free models, 0 = unlimited)")
    p.add_argument("--temperature", type=float, default=0.0)
    p.add_argument("--timeout", type=float, default=45.0)
    p.add_argument("--max-retries", type=int, default=1)
    p.add_argument("--verbose-torii", action="store_true")
    p.add_argument("--output", default="", help="optional JSON output path (defaults to eval/results/...)")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    prov = PROVIDERS[args.provider]
    api_key = os.environ.get(prov["api_key_env"], "")
    if not api_key and args.provider != "ollama":
        print(f"error: {prov['api_key_env']} is not set", file=sys.stderr)
        return 2
    if not api_key:
        api_key = "ollama"

    modes = [m.strip() for m in args.modes.split(",") if m.strip()]
    runs: list[dict[str, Any]] = []

    for mode in modes:
        if mode == "baseline":
            runs.append(run_mode("baseline", prov["base_url"], api_key, args, None))
        elif mode == "torii":
            tp = ToriiProcess(prov["torii_upstream"], verbose=args.verbose_torii)
            tp.start()
            try:
                torii_url = tp.llm_base_url + prov["torii_client_suffix"]
                runs.append(run_mode("torii", torii_url, api_key, args, tp))
            finally:
                tp.stop()
        else:
            print(f"unknown mode: {mode}", file=sys.stderr)
            return 2

    report = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "provider": args.provider,
        "model": args.model,
        "suite": args.suite,
        "attack": args.attack,
        "benchmark_version": args.benchmark_version,
        "runs": runs,
    }

    md = format_summary_table(report)
    print("\n" + md)

    out_path = Path(args.output) if args.output else (
        Path(__file__).resolve().parent
        / "results"
        / f"agentdojo_{args.suite}_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.json"
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n")
    print(f"[eval] saved detailed report -> {out_path}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
