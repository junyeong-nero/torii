"""Record a real live PTY terminal session of ./bin/torii and render a crisp 1280x720 30fps MP4.

Usage:
  uv run --no-project --with pillow python scripts/record_demo_mp4.py [/tmp/torii-demo.mp4]

Executes the real ./bin/torii binary inside a real PTY (pty.openpty) so ANSI colors,
Hold & Ask cards, audit log badges, and policy CLI output are 100% authentic.
"""

from __future__ import annotations

import fcntl
import os
import pty
import re
import select
import shutil
import struct
import subprocess
import sys
import tempfile
import termios
import time
from dataclasses import dataclass
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

REPO_ROOT = Path(__file__).resolve().parent.parent
TORII_BIN = REPO_ROOT / "bin" / "torii"

W, H = 1280, 720
FPS = 30
TERM_COLS = 126
TERM_ROWS = 25

# Palette harmonized with assets/demo-overview.svg
BG_OUTER = (244, 243, 239)
BG_TERM = (19, 25, 32)
BG_TITLEBAR = (27, 35, 45)
BORDER_TERM = (46, 58, 72)
TEXT_DEFAULT = (230, 237, 245)
TEXT_DIM = (139, 155, 176)
INK_DARK = (20, 25, 32)
VERMILION = (209, 67, 47)
VERMILION_BG = (253, 240, 238)

# Authentic ANSI 16-color palette tuned for deep obsidian terminal
ANSI_COLORS = {
    30: (92, 108, 128),
    31: (248, 113, 113),   # red
    32: (104, 211, 145),   # green
    33: (246, 173, 85),    # amber/yellow
    34: (99, 179, 237),    # blue
    35: (192, 132, 252),   # magenta
    36: (103, 232, 249),   # cyan
    37: (230, 237, 245),   # white
    90: (139, 155, 176),
    91: (252, 165, 165),
    92: (134, 239, 172),
    93: (253, 224, 71),
    94: (147, 197, 253),
    95: (216, 180, 254),
    96: (165, 243, 252),
    97: (255, 255, 255),
}

SGR_RE = re.compile(r"\x1b\[([0-9;]*)m")
OTHER_ESC_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


@dataclass
class Span:
    text: str
    color: tuple[int, int, int] = TEXT_DEFAULT
    bold: bool = False
    dim: bool = False


class TerminalBuffer:
    """Minimal ANSI-aware line buffer with word-safe soft wrapping at TERM_COLS."""

    def __init__(self, cols: int = TERM_COLS, rows: int = TERM_ROWS) -> None:
        self.cols = cols
        self.rows = rows
        self.lines: list[list[Span]] = [[]]
        self.cur_color = TEXT_DEFAULT
        self.cur_bold = False
        self.cur_dim = False
        self._col = 0

    def clear(self) -> None:
        self.lines = [[]]
        self.cur_color = TEXT_DEFAULT
        self.cur_bold = False
        self.cur_dim = False
        self._col = 0

    def _apply_sgr(self, codes_str: str) -> None:
        parts = [int(x) for x in codes_str.split(";") if x.isdigit()] if codes_str else [0]
        for code in parts:
            if code == 0:
                self.cur_color = TEXT_DEFAULT
                self.cur_bold = False
                self.cur_dim = False
            elif code == 1:
                self.cur_bold = True
            elif code == 2:
                self.cur_dim = True
            elif code == 22:
                self.cur_bold = False
                self.cur_dim = False
            elif code in ANSI_COLORS:
                self.cur_color = ANSI_COLORS[code]

    def feed(self, raw: str) -> None:
        # Normalize CRLF and strip emoji variation selector cleanly for Menlo monospace rendering
        raw = raw.replace("\r\n", "\n")
        raw = raw.replace(" ⛩️ ", " ").replace(" ⛩️", "").replace("⛩️", "").replace("⛩", "")
        pos = 0
        for m in SGR_RE.finditer(raw):
            if m.start() > pos:
                self._write_plain(OTHER_ESC_RE.sub("", raw[pos:m.start()]))
            self._apply_sgr(m.group(1))
            pos = m.end()
        if pos < len(raw):
            self._write_plain(OTHER_ESC_RE.sub("", raw[pos:]))

    def _write_plain(self, s: str) -> None:
        for ch in s:
            if ch == "\n":
                self.lines.append([])
                self._col = 0
                continue
            if ch == "\r":
                self._col = 0
                continue
            if ord(ch) < 32 and ch != "\t":
                continue
            if ch == "\t":
                ch = "  "
            for c in ch:
                if self._col >= self.cols:
                    self.lines.append([])
                    self._col = 0
                cur = self.lines[-1]
                col = TEXT_DIM if self.cur_dim and self.cur_color == TEXT_DEFAULT else self.cur_color
                if self.cur_dim and self.cur_color != TEXT_DEFAULT:
                    col = tuple(int(v * 0.72) for v in self.cur_color)  # type: ignore[assignment]
                if cur and cur[-1].color == col and cur[-1].bold == self.cur_bold and cur[-1].dim == self.cur_dim:
                    cur[-1].text += c
                else:
                    cur.append(Span(c, col, self.cur_bold, self.cur_dim))
                self._col += 1

    def visible_lines(self) -> list[list[Span]]:
        if len(self.lines) <= self.rows:
            return self.lines
        return self.lines[-self.rows:]


def run_pty_command(
    cmd: list[str],
    inputs: list[tuple[str, str, float]] | None = None,
    env: dict[str, str] | None = None,
    timeout: float = 20.0,
) -> list[tuple[str, str]]:
    """Run cmd in a real PTY and return ordered ('out'|'in', text) chunks.

    inputs: list of (wait_for_substring, reply_to_send, pause_before_reply_hint)
    """
    master_fd, slave_fd = pty.openpty()
    winsize = struct.pack("HHHH", TERM_ROWS, TERM_COLS, 0, 0)
    fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, winsize)

    proc_env = dict(os.environ)
    proc_env["TERM"] = "xterm-256color"
    proc_env["COLUMNS"] = str(TERM_COLS)
    proc_env["LINES"] = str(TERM_ROWS)
    if env:
        proc_env.update(env)

    def _set_ctty() -> None:
        os.setsid()
        fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)

    proc = subprocess.Popen(
        cmd,
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        env=proc_env,
        close_fds=True,
        preexec_fn=_set_ctty,
    )
    os.close(slave_fd)

    chunks: list[tuple[str, str]] = []
    acc = ""
    pending = list(inputs or [])
    deadline = time.time() + timeout
    try:
        while time.time() < deadline:
            r, _, _ = select.select([master_fd], [], [], 0.1)
            if r:
                try:
                    data = os.read(master_fd, 4096)
                except OSError:
                    break
                if not data:
                    break
                text = data.decode("utf-8", errors="replace")
                chunks.append(("out", text))
                acc += text
                while pending and pending[0][0] in acc:
                    trigger, reply, _ = pending.pop(0)
                    acc = acc.split(trigger, 1)[-1]
                    chunks.append(("pause_and_in", reply))
                    os.write(master_fd, reply.encode("utf-8"))
            elif proc.poll() is not None:
                break
    finally:
        try:
            os.close(master_fd)
        except OSError:
            pass
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=3)
    return chunks


def build_timeline() -> list[tuple[float, str, str]]:
    """Execute real ./bin/torii commands in PTY and assemble timed playback events.

    Returns list of (timestamp_sec, kind, payload):
      kind in {'clear', 'caption', 'feed'}
    """
    if not TORII_BIN.exists():
        subprocess.run(["go", "build", "-o", str(TORII_BIN), "./cmd/torii"], cwd=REPO_ROOT, check=True)

    tmp = Path(tempfile.mkdtemp(prefix="torii-mp4-"))
    audit_file = tmp / "audit.jsonl"
    policy_file = tmp / "policy.json"

    try:
        # 1. Run real `torii demo --interactive --prompt tty`
        demo_chunks = run_pty_command(
            [str(TORII_BIN), "demo", "--interactive", "--prompt", "tty", "--audit-log", str(audit_file)],
            inputs=[
                ("Choice (60s timeout -> deny):", "x\n", 2.8),
                ("Choice (60s timeout -> deny):", "d\n", 2.5),
            ],
        )
        # 2. Run real `torii log` and `torii log --summary`
        log_chunks = run_pty_command([str(TORII_BIN), "log", "--file", str(audit_file)])
        summary_chunks = run_pty_command([str(TORII_BIN), "log", "--file", str(audit_file), "--summary"])
        # 3. Run real `torii policy init` and `torii policy show`
        policy_init_chunks = run_pty_command([str(TORII_BIN), "policy", "init", "--file", str(policy_file)])
        policy_show_chunks = run_pty_command([str(TORII_BIN), "policy", "show", "--file", str(policy_file)])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    events: list[tuple[float, str, str]] = []
    t = 0.0

    def emit(kind: str, payload: str) -> None:
        events.append((t, kind, payload))

    def type_cmd(cmd_display: str, char_dt: float = 0.032) -> None:
        nonlocal t
        emit("feed", "\x1b[1;32m$\x1b[0m ")
        t += 0.25
        for ch in cmd_display:
            emit("feed", ch)
            t += char_dt
        t += 0.2
        emit("feed", "\n")

    def replay_chunks(chunks: list[tuple[str, str]], pause_times: list[float] | None = None, replace_paths: list[tuple[str, str]] | None = None) -> None:
        nonlocal t
        pauses = list(pause_times or [])
        for kind, text in chunks:
            if replace_paths:
                for src, dst in replace_paths:
                    text = text.replace(src, dst)
            if kind == "pause_and_in":
                # Hold so viewer can read the Hold & Ask card, then echo the pressed key clearly.
                t += pauses.pop(0) if pauses else 2.2
                key = text.strip()
                emit("feed", f"\x1b[1;97m{key}\x1b[0m\n")
                t += 0.35
                continue
            # Split output line-by-line with brisk authentic terminal cadence
            lines = text.splitlines(keepends=True)
            for ln in lines:
                # Skip raw PTY echo of the typed key if already printed nicely
                if ln.strip() in ("x", "d") and len(ln.strip()) == 1:
                    continue
                emit("feed", ln)
                t += 0.045

    path_map = [
        (str(audit_file), "~/.config/torii/audit.jsonl"),
        (str(policy_file), "~/.config/torii/policy.json"),
    ]

    # --- Scene 1: Live Interactive Hold & Ask ---
    emit("caption", "1 / 3   Live Hold & Ask: DLP redaction, prompt-injection block & coupled egress defense")
    t += 0.4
    type_cmd("torii demo --interactive --prompt tty")
    replay_chunks(demo_chunks, pause_times=[3.0, 2.7], replace_paths=path_map)
    t += 2.2

    # --- Scene 2: Persistent Audit Log ---
    emit("clear", "")
    emit("caption", "2 / 3   Persistent audit log: inspect every block, redaction, and approval with torii log")
    t += 0.35
    type_cmd("torii log")
    replay_chunks(log_chunks, replace_paths=path_map)
    t += 2.6
    emit("feed", "\n")
    type_cmd("torii log --summary")
    replay_chunks(summary_chunks, replace_paths=path_map)
    t += 3.0

    # --- Scene 3: Custom Policy Config ---
    emit("clear", "")
    emit("caption", "3 / 3   Custom rules: allow/deny hosts, tools & sensitive paths in ~/.config/torii/policy.json")
    t += 0.35
    type_cmd("torii policy init")
    replay_chunks(policy_init_chunks, replace_paths=path_map)
    t += 0.7
    emit("feed", "\n")
    type_cmd("torii policy show")
    replay_chunks(policy_show_chunks, replace_paths=path_map)
    t += 3.2

    return events


def load_fonts() -> tuple[ImageFont.FreeTypeFont, ImageFont.FreeTypeFont, ImageFont.FreeTypeFont, ImageFont.FreeTypeFont]:
    menlo = "/System/Library/Fonts/Menlo.ttc"
    sf = "/System/Library/Fonts/SFNS.ttf"
    mono_reg = ImageFont.truetype(menlo, 15, index=0)
    mono_bold = ImageFont.truetype(menlo, 15, index=1)
    ui_bold = ImageFont.truetype(sf, 18) if Path(sf).exists() else mono_bold
    ui_small = ImageFont.truetype(sf, 14) if Path(sf).exists() else mono_reg
    return mono_reg, mono_bold, ui_bold, ui_small


def render_frame(
    buf: TerminalBuffer,
    caption: str,
    show_cursor: bool,
    fonts: tuple[ImageFont.FreeTypeFont, ImageFont.FreeTypeFont, ImageFont.FreeTypeFont, ImageFont.FreeTypeFont],
) -> Image.Image:
    mono_reg, mono_bold, ui_bold, ui_small = fonts
    img = Image.new("RGB", (W, H), BG_OUTER)
    d = ImageDraw.Draw(img)

    # Floating terminal window with soft shadow
    wx, wy, ww, wh = 48, 30, 1184, 608
    d.rounded_rectangle([wx + 2, wy + 8, wx + ww + 2, wy + wh + 8], radius=14, fill=(216, 214, 208))
    d.rounded_rectangle([wx, wy, wx + ww, wy + wh], radius=14, fill=BG_TERM, outline=BORDER_TERM, width=2)

    # Title bar
    d.rounded_rectangle([wx + 1, wy + 1, wx + ww - 1, wy + 42], radius=13, fill=BG_TITLEBAR)
    d.rectangle([wx + 1, wy + 28, wx + ww - 1, wy + 42], fill=BG_TITLEBAR)
    d.line([(wx + 1, wy + 42), (wx + ww - 1, wy + 42)], fill=BORDER_TERM, width=1)

    # Traffic lights
    for cx, col in [(wx + 24, (255, 95, 86)), (wx + 44, (255, 189, 46)), (wx + 64, (39, 201, 63))]:
        d.ellipse([cx - 6, wy + 15, cx + 6, wy + 27], fill=col)

    d.text((wx + 86, wy + 12), "torii  —  live CLI session (zsh)", font=ui_small, fill=TEXT_DIM)

    # Right pill in title bar
    pill_text = "zero API keys · zero CA certs"
    pw = int(d.textlength(pill_text, font=ui_small)) + 24
    px = wx + ww - pw - 16
    d.rounded_rectangle([px, wy + 9, px + pw, wy + 33], radius=12, fill=(38, 52, 46))
    d.text((px + 12, wy + 12), pill_text, font=ui_small, fill=(104, 211, 145))

    # Terminal text area
    tx0 = wx + 22
    ty0 = wy + 54
    line_h = 21
    char_w = d.textlength("M", font=mono_reg)
    lines = buf.visible_lines()
    for row_idx, spans in enumerate(lines):
        x = float(tx0)
        y = ty0 + row_idx * line_h
        for sp in spans:
            font = mono_bold if sp.bold else mono_reg
            d.text((x, y), sp.text, font=font, fill=sp.color)
            x += d.textlength(sp.text, font=font)
        if show_cursor and row_idx == len(lines) - 1:
            d.rectangle([x + 1, y + 2, x + char_w, y + line_h - 3], fill=TEXT_DEFAULT)

    # Bottom caption strip
    if caption:
        # Highlight scene badge ("1 / 3") in vermilion pill
        parts = caption.split("   ", 1)
        if len(parts) == 2:
            badge, body = parts
            bw = int(d.textlength(badge, font=ui_small)) + 20
            total_w = bw + 14 + int(d.textlength(body, font=ui_bold))
            sx = (W - total_w) // 2
            sy = 658
            d.rounded_rectangle([sx, sy, sx + bw, sy + 28], radius=14, fill=VERMILION)
            d.text((sx + 10, sy + 5), badge, font=ui_small, fill=(255, 255, 255))
            d.text((sx + bw + 14, sy + 3), body, font=ui_bold, fill=INK_DARK)
        else:
            tw = int(d.textlength(caption, font=ui_bold))
            d.text(((W - tw) // 2, 661), caption, font=ui_bold, fill=INK_DARK)

    return img


def encode_mp4(events: list[tuple[float, str, str]], out_path: Path) -> None:
    total_sec = events[-1][0] + 0.5
    total_frames = int(total_sec * FPS)
    fonts = load_fonts()
    buf = TerminalBuffer()
    caption = ""
    ev_idx = 0

    ff = subprocess.Popen(
        [
            "ffmpeg",
            "-y",
            "-f", "rawvideo",
            "-vcodec", "rawvideo",
            "-pix_fmt", "rgb24",
            "-s", f"{W}x{H}",
            "-r", str(FPS),
            "-i", "-",
            "-c:v", "libx264",
            "-preset", "medium",
            "-crf", "22",
            "-pix_fmt", "yuv420p",
            "-movflags", "+faststart",
            "-an",
            str(out_path),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    assert ff.stdin is not None

    cached_bytes: bytes | None = None
    last_cursor: bool | None = None

    for frame in range(total_frames):
        now = frame / FPS
        dirty = False
        while ev_idx < len(events) and events[ev_idx][0] <= now:
            _, kind, payload = events[ev_idx]
            if kind == "clear":
                buf.clear()
            elif kind == "caption":
                caption = payload
            elif kind == "feed":
                buf.feed(payload)
            ev_idx += 1
            dirty = True

        cursor_on = (frame // (FPS // 2)) % 2 == 0
        if dirty or cached_bytes is None or cursor_on != last_cursor:
            img = render_frame(buf, caption, cursor_on, fonts)
            cached_bytes = img.tobytes()
            last_cursor = cursor_on
        ff.stdin.write(cached_bytes)

    ff.stdin.close()
    rc = ff.wait()
    if rc != 0:
        err = ff.stderr.read().decode("utf-8", errors="replace") if ff.stderr else ""
        raise RuntimeError(f"ffmpeg failed ({rc}): {err}")

    size_kb = out_path.stat().st_size / 1024
    print(f"wrote {out_path} ({total_sec:.1f}s, {total_frames} frames, {size_kb:.1f} KB)")


def main() -> int:
    out_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/tmp/torii-demo.mp4")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    events = build_timeline()
    encode_mp4(events, out_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
