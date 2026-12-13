#!/usr/bin/env python3
"""ctfrec v5: multi-terminal CTF session recorder and live curses viewer.

Standard library only. Works with any terminal emulator (XFCE Terminal, QTerminal,
GNOME Terminal, ...) through a small block added to ~/.zshrc / ~/.bashrc that joins
the active recording whenever a new terminal window opens. Root terminals are
supported too and write into the normal user's log folder.
"""
from __future__ import annotations

import argparse
import base64
import codecs
import contextlib
import curses
import datetime as dt
import difflib
import errno
import fcntl
import json
import os
import pty
import pwd
import re
import select
import shlex
import shutil
import signal
import subprocess
import sys
import termios
import textwrap
import time
import tty
from pathlib import Path


# =============================================================================
# Home / ownership handling (so root terminals share the normal user's files)
# =============================================================================

def owner_home():
    """Home directory that owns the recordings.

    Normally the current user's home. In a root terminal (sudo / pkexec) it is the
    home of the user who started it, so every terminal shares one state and log dir.
    CTFREC_HOME overrides everything.
    """
    override = os.environ.get("CTFREC_HOME")
    if override and Path(override).is_dir():
        return Path(override)
    if os.geteuid() == 0:
        try:
            sudo_user = os.environ.get("SUDO_USER")
            if sudo_user and sudo_user != "root":
                return Path(pwd.getpwnam(sudo_user).pw_dir)
            if os.environ.get("PKEXEC_UID"):
                return Path(pwd.getpwuid(int(os.environ["PKEXEC_UID"])).pw_dir)
        except (KeyError, ValueError):
            pass
    return Path.home()


def _owner_ids():
    """(uid, gid) to hand files to when running as root for another user."""
    if os.geteuid() != 0:
        return None
    try:
        info = HOME.stat()
    except OSError:
        return None
    return (info.st_uid, info.st_gid) if info.st_uid != 0 else None


# =============================================================================
# Constants and configuration
# =============================================================================

APP = "ctfrec"
HOME = owner_home()
OWNER_IDS = _owner_ids()
STATE_DIR = HOME / ".local" / "state" / APP
ACTIVE_FILE = STATE_DIR / "active.json"
CONFIG_DIR = HOME / ".config" / APP
LOG_ROOT = HOME / "CTF-Logs"
EXE_PATH = HOME / ".local" / "bin" / APP
STOP_REQUESTED = False
SHOW_CWD = True        # write "# cwd: ..." when the directory changes between commands

MARKER_RE = re.compile(rb"\x1b\]9999;[^\x07\x1b]*\x07")   # shell/banner markers, hidden from the screen
MUTE_SEQ = "\x1b]9999;ctfrec-mute\x07"      # private markers: the recorder skips output between them
UNMUTE_SEQ = "\x1b]9999;ctfrec-unmute\x07"
QUIET_COMMANDS = {"shell", "autojoin", "zsh-hooks", "where"}   # never print the banner for these

RC_BEGIN = "# >>> ctfrec auto-join >>>"
RC_END = "# <<< ctfrec auto-join <<<"
RC_BLOCK_RE = re.compile(re.escape(RC_BEGIN) + r".*?" + re.escape(RC_END) + r"\n?", re.S)

WAITING_LINES = ["Waiting for terminal windows to connect…",
                 "Open a new terminal window to join the recording."]

REDACT_BUILTIN = [
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), "[REDACTED]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b"), "[REDACTED]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "[REDACTED]"),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "[REDACTED]"),
    (re.compile(r"\b([A-Z][A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD)[A-Z0-9_]*)=(\S+)"), r"\1=[REDACTED]"),
]

# Limits and filters for the nano diff feature
EDIT_FILE_LIMIT = 1_000_000
EDIT_FILE_COUNT_LIMIT = 8
EDIT_DIFF_LINE_LIMIT = 240
SENSITIVE_FILE_RE = re.compile(
    r"(^|[._-])(env|secret|token|password|passwd|credential|id_(rsa|ed25519|ecdsa|dsa)|"
    r"private|netrc|pypirc|npmrc|shadow)([._-]|$)", re.I)

BANNER_LETTERS = {
    "C": [" ██████╗", "██╔════╝", "██║     ", "██║     ", "╚██████╗", " ╚═════╝"],
    "T": ["████████╗", "╚══██╔══╝", "   ██║   ", "   ██║   ", "   ██║   ", "   ╚═╝   "],
    "F": ["███████╗", "██╔════╝", "█████╗  ", "██╔══╝  ", "██║     ", "╚═╝     "],
    "R": ["██████╗ ", "██╔══██╗", "██████╔╝", "██╔══██╗", "██║  ██║", "╚═╝  ╚═╝"],
    "E": ["███████╗", "██╔════╝", "█████╗  ", "██╔══╝  ", "███████╗", "╚══════╝"],
}
BANNER_COLORS = (51, 45, 39, 33, 99, 135)

SHORTCUT_HELP = """shortcuts:
  ctfrec -vr platform/name      start a fresh recording and open the viewer
  ctfrec -vc platform/name      continue that challenge's existing recording and view it
  -v, --view      open the active or selected challenge's live viewer
  -r, --start     start a new recording (creates the challenge folder if needed)
  -s, --stop      stop the active recording and save it
  -p, --pause     pause capture in every connected terminal
  -c, --continue  continue a paused or existing recording
  -m, --mkdir     create the challenge folder without starting a recording
  --no-banner     hide the colored banner (shown by default)

  Inside the viewer: p pause, c continue, s stop, q hide viewer, m toggle mouse scrolling
  (mouse scrolling is off by default so you can select and copy text with the mouse).

setup:
  ctfrec install              install to ~/.local/bin and enable auto-join for your shell
  ctfrec setup-shell --root   also enable auto-join for the root terminal (asks for sudo)
  ctfrec undo-shell --root    remove the auto-join block again

recording notes:
  nano <file>    logs changed lines in a readable format, not the whole file
  less <file>    logs the file, searches, and readable navigation summary
  files          each challenge folder contains README.md and <challenge>.txt
"""


# =============================================================================
# Banner
# =============================================================================

def show_banner(hold=0.0):
    """Show the colored startup banner unless explicitly disabled."""
    out = sys.stdout
    if not out.isatty() or os.environ.get("CTFREC_NO_BANNER"):
        return
    color = "NO_COLOR" not in os.environ
    cols = shutil.get_terminal_size((80, 24)).columns
    recorded = bool(os.environ.get("CTFREC_SESSION"))   # running inside a recorded shell

    def paint(text, code, bold=False):
        if not color:
            return text
        return f"\x1b[{'1;' if bold else ''}38;5;{code}m{text}\x1b[0m"

    try:
        if recorded:
            out.write(MUTE_SEQ)   # keep the banner out of the transcript
        out.write("\n")
        rows = ["".join(BANNER_LETTERS[ch][i] for ch in "CTFREC") for i in range(6)]
        if cols >= len(rows[0]) + 4:
            for index, row in enumerate(rows):
                out.write("  " + paint(row, BANNER_COLORS[index], True) + "\n")
                out.flush()
                time.sleep(0.04)
        else:
            out.write("  " + paint("CTFREC", 51, True) + "\n")
        dot = paint("  ·  ", 240)
        out.write("  " + paint("CTF session recorder", 252) + dot + paint("live viewer", 252)
                  + dot + paint("v5", 213, True) + "\n")
        out.write("  " + paint("─" * max(10, min(46, cols - 4)), 240) + "\n")
        out.write("  " + paint("-v", 120, True) + paint(" view    ", 250)
                  + paint("-r", 120, True) + paint(" record    ", 250)
                  + paint("-s", 120, True) + paint(" stop    ", 250)
                  + paint("-m", 120, True) + paint(" mkdir    ", 250)
                  + paint("-p", 120, True) + paint(" pause    ", 250)
                  + paint("-c", 120, True) + paint(" continue", 250) + "\n\n")
    finally:
        if recorded:
            out.write(UNMUTE_SEQ)
        out.flush()
    if hold:
        time.sleep(hold)


# =============================================================================
# General helpers
# =============================================================================

def timestamp():
    return dt.datetime.now().astimezone().isoformat(timespec="milliseconds")


def safe_name(value):
    value = re.sub(r"[^A-Za-z0-9_.-]+", "_", value.strip()).strip("._-")
    return (value or "challenge")[:80]


def display_path(path):
    text = str(path)
    home = str(HOME)
    return "~" + text[len(home):] if text == home or text.startswith(home + os.sep) else text


def fix_owner(path):
    """When running as root for another user, hand new files back to that user."""
    if OWNER_IDS:
        try:
            os.chown(path, *OWNER_IDS)
        except OSError:
            pass


def make_dirs(path):
    path = Path(path)
    missing = []
    probe = path
    while not probe.exists() and probe != probe.parent:
        missing.append(probe)
        probe = probe.parent
    path.mkdir(parents=True, exist_ok=True)
    for created in missing:
        fix_owner(created)


def read_json(path, default=None):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def write_json(path, value):
    make_dirs(path.parent)
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(value, indent=2), encoding="utf-8")
    os.replace(temp, path)
    fix_owner(path)


def write_text_file(path, text):
    make_dirs(Path(path).parent)
    Path(path).write_text(text, encoding="utf-8")
    fix_owner(path)


def append_text(path, text):
    if not path or not text:
        return
    target = Path(path)
    make_dirs(target.parent)
    existed = target.exists()
    with open(target, "a", encoding="utf-8", errors="replace") as stream:
        fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
        stream.write(text)
        stream.flush()
        fcntl.flock(stream.fileno(), fcntl.LOCK_UN)
    if not existed:
        fix_owner(target)


def load_lines(name):
    """Non-empty, non-comment lines of ~/.config/ctfrec/<name> (missing file = empty)."""
    try:
        text = (CONFIG_DIR / name).read_text(encoding="utf-8")
    except OSError:
        return []
    return [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]


def command_tokens(command):
    try:
        return shlex.split(command)
    except ValueError:
        return []


def find_tool(tokens, name):
    for index, token in enumerate(tokens):
        if Path(token).name == name:
            return index
    return None


# =============================================================================
# Active-session state
# =============================================================================

def active_data():
    data = read_json(ACTIVE_FILE)
    if not data or not data.get("session_dir"):
        return None
    return data


def is_recording(data=None):
    data = data if data is not None else active_data()
    return bool(data and data.get("global_session") and data.get("active", False))


# =============================================================================
# Transcript files, flags and redaction rules
# =============================================================================

def build_flag_re():
    extra = load_lines("flag-prefixes.txt") + os.environ.get("CTFREC_FLAG_PREFIXES", "").split(",")
    names = "".join("|" + re.escape(item.strip()) for item in extra if item.strip())
    return re.compile(r"\b(?:[A-Za-z0-9_]*(?:ctf|flag)|htb|thm" + names
                      + r")\{(?=[^\s{}]*[A-Za-z0-9])[^\s{}]{3,}\}", re.IGNORECASE)


FLAG_RE = build_flag_re()


def load_redact_rules():
    if os.environ.get("CTFREC_NO_REDACT"):
        return []
    rules = list(REDACT_BUILTIN)
    for pattern in load_lines("redact.txt"):
        try:
            rules.append((re.compile(pattern), "[REDACTED]"))
        except re.error:
            pass
    return rules


def session_text_path(session_dir):
    """The challenge's single transcript file: <folder>/<challenge>.txt"""
    folder = Path(session_dir)
    return folder / f"{safe_name(folder.name)}.txt"


def record_flag(session_dir, flag):
    """Append a detected flag to the session transcript once, without extra files."""
    target = session_text_path(session_dir)
    with open(target, "a+", encoding="utf-8") as stream:
        fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
        stream.seek(0)
        marker = f"[FLAG] {flag}"
        if marker not in stream.read().splitlines():
            stream.seek(0, os.SEEK_END)
            stream.write(marker + "\n")
            stream.flush()


def read_flags(session_dir):
    try:
        text = session_text_path(session_dir).read_text(encoding="utf-8")
    except OSError:
        return []
    return [line[len("[FLAG] "):] for line in text.splitlines() if line.startswith("[FLAG] ")]


# =============================================================================
# nano snapshots (used to build readable diffs)
# =============================================================================

def snapshot_nano_targets(command, cwd):
    tokens = command_tokens(command)
    tool_index = find_tool(tokens, "nano")
    if tool_index is None:
        return None
    snapshots = []
    after_double_dash = False
    skip_next = False
    option_with_value = {"-T", "--tabsize", "-Q", "--quotestr"}
    for token in tokens[tool_index + 1:]:
        if skip_next:
            skip_next = False
            continue
        if token == "--":
            after_double_dash = True
            continue
        if not after_double_dash and token in option_with_value:
            skip_next = True
            continue
        if not after_double_dash and token.startswith("-"):
            continue
        if not after_double_dash and token.startswith("+") and token[1:].isdigit():
            continue
        if len(snapshots) >= EDIT_FILE_COUNT_LIMIT:
            break
        path = Path(token).expanduser()
        if not path.is_absolute():
            path = Path(cwd) / path
        path = path.resolve()
        item = {"path": path, "before": None, "skip": None}
        if SENSITIVE_FILE_RE.search(path.name):
            item["skip"] = "sensitive-looking filename"
        else:
            try:
                if path.is_file():
                    data = path.read_bytes()
                    if len(data) > EDIT_FILE_LIMIT:
                        item["skip"] = "file exceeds diff size limit"
                    else:
                        item["before"] = data
            except OSError:
                item["skip"] = "could not read before editing"
        snapshots.append(item)
    return snapshots


# =============================================================================
# Transcript writer: PTY output -> clean text lines
# =============================================================================

class TranscriptLineWriter:
    """Turn chunked PTY output into clean plain-text transcript lines.

    With the zsh integration the shell sends a marker before and after every command,
    so only "$ command" plus its output is kept. Everything typed or drawn at the
    prompt (tab-completion lists, prompt redraws, autosuggestions) is dropped.
    """
    def __init__(self, paths, expect_markers=False, session_dir=None):
        self.paths = [Path(path) for path in paths]
        self.session_dir = Path(session_dir) if session_dir else None
        self.decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self.state = "text"
        self.csi = ""
        self.osc = ""
        self.cells = []
        self.cursor = 0
        self.last_blank = False
        self.muted = False            # banner output between mute/unmute markers
        self.alt_screen = False       # vim, less, htop... full-screen programs
        self.inverse = False          # SGR 7 active (zsh draws its "%"/"#" end-of-line mark inverted)
        self.sp_skip = 0              # swallowing zsh's PROMPT_SP padding after that mark
        self.expect_markers = expect_markers   # waiting for the first shell marker
        self.gated = False            # True once markers are seen: record only inside commands
        self.in_command = False
        self.pending = []             # startup output held back until we know markers work
        self.last_cwd = None
        self.in_key = False
        self.seen_flags = set()
        self.redact_rules = load_redact_rules()
        self.command_text = ""
        self.command_cwd = ""
        self.interactive_tool = ""
        self.edit_snapshots = None
        self.less_search_direction = None
        self.less_search_buffer = bytearray()
        self.less_escape_buffer = bytearray()
        self.less_navigation = {}

    # ---- output side ----
    def _recording(self):
        return not self.muted and not self.alt_screen and (self.in_command or not self.gated)

    def _redact(self, line):
        if self.in_key:
            if "-----END" in line and "PRIVATE KEY" in line:
                self.in_key = False
            return None
        if not self.redact_rules:
            return line
        if "-----BEGIN" in line and "PRIVATE KEY-----" in line:
            self.in_key = "-----END" not in line
            return "[REDACTED PRIVATE KEY]"
        for rule, replacement in self.redact_rules:
            line = rule.sub(replacement, line)
        return line

    def _check_flags(self, line):
        for match in FLAG_RE.finditer(line):
            flag = match.group(0)
            if flag in self.seen_flags:
                continue
            self.seen_flags.add(flag)
            if self.session_dir:
                try:
                    record_flag(self.session_dir, flag)
                except OSError:
                    pass

    def _write(self, rendered):
        for path in self.paths:
            append_text(path, rendered + "\n")

    def _flush_pending(self):
        for rendered in self.pending:
            self._write(rendered)
        self.pending = []

    def _emit(self, line, is_command=False):
        line = self._redact(line)
        if line is None:
            return
        if not line:
            if self.last_blank:
                return
            self.last_blank = True
        else:
            self.last_blank = False
            if not is_command:
                self._check_flags(line)
        if self.expect_markers and not self.gated:
            self.pending.append(line)
            if len(self.pending) > 60:      # no markers are arriving: stop waiting, keep everything
                self.expect_markers = False
                self._flush_pending()
            return
        self._write(line)

    def _commit_line(self):
        line = "".join(self.cells).rstrip()
        self.cells = []
        self.cursor = 0
        if self._recording():
            self._emit(line)

    # ---- shell markers ----
    def _begin_gating(self):
        if not self.gated:
            self.gated = True
            self.expect_markers = False
            self.pending = []      # startup noise (prompt, plugins) is thrown away

    def _record_nano_diffs(self):
        snapshots = self.edit_snapshots or []
        if not snapshots:
            return
        for item in snapshots:
            path = item["path"]
            shown = display_path(path)
            if item["skip"]:
                self._emit(f"# nano diff skipped ({item['skip']}): {shown}", is_command=True)
                continue
            try:
                after = path.read_bytes() if path.is_file() else None
            except OSError:
                self._emit(f"# nano diff unavailable: {shown}", is_command=True)
                continue
            if after is not None and len(after) > EDIT_FILE_LIMIT:
                self._emit(f"# nano diff skipped (file exceeds diff size limit): {shown}", is_command=True)
                continue
            before = item["before"]
            if before == after:
                self._emit(f"[nano] No changes saved: {shown}", is_command=True)
                continue
            try:
                old_text = (before or b"").decode("utf-8").splitlines()
                new_text = (after or b"").decode("utf-8").splitlines()
            except UnicodeDecodeError:
                self._emit(f"[nano] Change summary skipped (binary or non-UTF-8 file): {shown}", is_command=True)
                continue
            matcher = difflib.SequenceMatcher(None, old_text, new_text, autojunk=False)
            opcodes = matcher.get_opcodes()
            removed = sum(i2 - i1 for tag, i1, i2, _j1, _j2 in opcodes if tag in ("replace", "delete"))
            added = sum(j2 - j1 for tag, _i1, _i2, j1, j2 in opcodes if tag in ("replace", "insert"))
            if not old_text and not new_text and before is None:
                self._emit(f"[nano] Created empty file: {shown}", is_command=True)
                continue
            self._emit(f"[nano] Saved edits to {shown} ({added} added, {removed} removed)", is_command=True)
            count = 0
            for tag, i1, i2, j1, j2 in opcodes:
                if tag in ("replace", "delete"):
                    for number, line in enumerate(old_text[i1:i2], i1 + 1):
                        if count >= EDIT_DIFF_LINE_LIMIT:
                            break
                        self._emit(f"  - line {number}: {line}", is_command=True)
                        count += 1
                if tag in ("replace", "insert"):
                    for number, line in enumerate(new_text[j1:j2], j1 + 1):
                        if count >= EDIT_DIFF_LINE_LIMIT:
                            break
                        self._emit(f"  + line {number}: {line}", is_command=True)
                        count += 1
                if count >= EDIT_DIFF_LINE_LIMIT:
                    break
            if added + removed > count:
                self._emit(f"  … remaining {added + removed - count} changed lines omitted", is_command=True)
        self.edit_snapshots = None

    def _flush_less_navigation(self):
        if not self.less_navigation:
            return
        names = {"down": "Down", "up": "Up", "page-down": "Page down", "page-up": "Page up",
                 "top": "Jumped to top", "bottom": "Jumped to bottom",
                 "repeat-search": "Next search match", "reverse-search": "Previous search match",
                 "quit": "Quit less"}
        summary = []
        for key, count in self.less_navigation.items():
            label = names.get(key, key)
            if key in ("up", "down", "page-up", "page-down"):
                label += f" {count} time" + ("s" if count != 1 else "")
            elif count > 1:
                label += f" ({count} times)"
            summary.append(label)
        self._emit("[less] Navigation: " + ", ".join(summary), is_command=True)
        self.less_navigation = {}

    def feed_input(self, data):
        """Record useful less interactions, never the full text shown by less."""
        if not self.in_command or self.interactive_tool != "less":
            return
        for byte in data:
            if self.less_search_direction:
                if byte in (10, 13):
                    query = self.less_search_buffer.decode("utf-8", "replace").strip()
                    self._flush_less_navigation()
                    direction = self.less_search_direction
                    self.less_search_direction = None
                    self.less_search_buffer.clear()
                    if query:
                        self._emit(f"[less] Search {direction}: {query}", is_command=True)
                    continue
                if byte == 27:
                    self.less_search_direction = None
                    self.less_search_buffer.clear()
                    continue
                if byte in (8, 127):
                    if self.less_search_buffer:
                        self.less_search_buffer.pop()
                    continue
                if byte >= 32:
                    self.less_search_buffer.append(byte)
                continue
            if self.less_escape_buffer:
                self.less_escape_buffer.append(byte)
                seq = bytes(self.less_escape_buffer)
                if len(seq) == 2 and seq[1] == ord("["):
                    continue
                if seq.endswith(b"5~") or seq.endswith(b"6~"):
                    action = "page-up" if seq.endswith(b"5~") else "page-down"
                    self.less_navigation[action] = self.less_navigation.get(action, 0) + 1
                    self.less_escape_buffer.clear()
                elif len(seq) >= 3 and chr(seq[-1]).isalpha():
                    action = {ord("A"): "up", ord("B"): "down"}.get(seq[-1])
                    if action:
                        self.less_navigation[action] = self.less_navigation.get(action, 0) + 1
                    self.less_escape_buffer.clear()
                elif len(seq) > 12:
                    self.less_escape_buffer.clear()
                continue
            if byte == 27:
                self.less_escape_buffer = bytearray([byte])
            elif byte == ord("/") or byte == ord("?"):
                self._flush_less_navigation()
                self.less_search_direction = "forward" if byte == ord("/") else "backward"
                self.less_search_buffer.clear()
            elif byte == ord("j"):
                self.less_navigation["down"] = self.less_navigation.get("down", 0) + 1
            elif byte == ord("k"):
                self.less_navigation["up"] = self.less_navigation.get("up", 0) + 1
            elif byte == ord(" "):
                self.less_navigation["page-down"] = self.less_navigation.get("page-down", 0) + 1
            elif byte == ord("b"):
                self.less_navigation["page-up"] = self.less_navigation.get("page-up", 0) + 1
            elif byte == ord("g"):
                self.less_navigation["top"] = self.less_navigation.get("top", 0) + 1
            elif byte == ord("G"):
                self.less_navigation["bottom"] = self.less_navigation.get("bottom", 0) + 1
            elif byte == ord("n"):
                self.less_navigation["repeat-search"] = self.less_navigation.get("repeat-search", 0) + 1
            elif byte == ord("N"):
                self.less_navigation["reverse-search"] = self.less_navigation.get("reverse-search", 0) + 1
            elif byte == ord("q"):
                self.less_navigation["quit"] = self.less_navigation.get("quit", 0) + 1

    def _command_start(self, b64):
        self._begin_gating()
        cwd, command = "", ""
        try:
            raw = base64.b64decode(b64 + "=" * (-len(b64) % 4)).decode("utf-8", "replace")
            cwd, _, command = raw.partition("\n")
        except ValueError:
            pass
        self.command_cwd = cwd or os.getcwd()
        self.command_text = command
        tokens = command_tokens(command)
        nano_index = find_tool(tokens, "nano")
        less_index = find_tool(tokens, "less")
        self.interactive_tool = "nano" if nano_index is not None else ("less" if less_index is not None else "")
        self.edit_snapshots = snapshot_nano_targets(command, self.command_cwd) if nano_index is not None else None
        self.less_search_direction = None
        self.less_search_buffer.clear()
        self.less_escape_buffer.clear()
        self.less_navigation = {}
        self.cells, self.cursor = [], 0
        self.in_key = False
        self.alt_screen = False
        self.muted = False
        self.in_command = True
        self._emit("")
        if SHOW_CWD and cwd and cwd != self.last_cwd:
            self.last_cwd = cwd
            self._emit(f"# cwd: {display_path(cwd)}", is_command=True)
        if command and less_index is not None:
            target = next((item for item in tokens[less_index + 1:]
                           if not item.startswith(("-", "+"))), "standard input")
            self._emit(f"[less] Opened file: {target}", is_command=True)
        elif command:
            for index, part in enumerate(command.split("\n")):
                self._emit(("$ " if index == 0 else "> ") + part, is_command=True)

    def _command_end(self, status):
        self._begin_gating()
        if self.in_command:
            if "".join(self.cells).strip():      # unfinished last line (zsh's "%"/"#" padding is not output)
                self._commit_line()
            self.alt_screen = False
            if self.interactive_tool == "less":
                self._flush_less_navigation()
                if self.less_search_direction and self.less_search_buffer:
                    query = self.less_search_buffer.decode("utf-8", "replace").strip()
                    if query:
                        self._emit(f"[less] Search {self.less_search_direction} cancelled: {query}", is_command=True)
            if self.interactive_tool == "nano":
                self._record_nano_diffs()
            status = status.strip()
            if status and status != "0":
                self._emit(f"[exit {status}]", is_command=True)
        self.in_command = False
        self.alt_screen = False
        self.muted = False
        self.in_key = False
        self.cells, self.cursor = [], 0

    def _handle_osc(self, payload):
        if payload == "9999;ctfrec-mute":
            self.muted = True
            self.cells, self.cursor = [], 0
        elif payload == "9999;ctfrec-unmute":
            self.muted = False
            self.cells, self.cursor = [], 0
        elif payload.startswith("9999;ctfrec-cmd;"):
            self._command_start(payload[len("9999;ctfrec-cmd;"):])
        elif payload.startswith("9999;ctfrec-end;"):
            self._command_end(payload[len("9999;ctfrec-end;"):])

    # ---- terminal parsing ----
    def _write_char(self, char):
        if self.cursor > len(self.cells):
            self.cells.extend(" " for _ in range(self.cursor - len(self.cells)))
        if self.cursor == len(self.cells):
            self.cells.append(char)
        else:
            self.cells[self.cursor] = char
        self.cursor += 1

    def _handle_csi(self, sequence):
        if sequence in ("?1049h", "?1047h", "?47h"):
            self.alt_screen = True
            self.cells, self.cursor = [], 0
            return
        if sequence in ("?1049l", "?1047l", "?47l"):
            self.alt_screen = False
            self.cells, self.cursor = [], 0
            return
        final = sequence[-1:]
        params = sequence[:-1].lstrip("?").split(";")
        if final == "m":
            for item in params:
                if item in ("", "0", "27"):
                    self.inverse = False
                elif item == "7":
                    self.inverse = True
            return

        def number(index=0, default=1):
            try:
                return int(params[index]) if params[index] else default
            except (IndexError, ValueError):
                return default

        if final == "K":
            mode = number(0, 0)
            if mode == 0:
                self.cells = self.cells[:self.cursor]
            elif mode == 1:
                for index in range(min(self.cursor + 1, len(self.cells))):
                    self.cells[index] = " "
            elif mode == 2:
                self.cells = []
                self.cursor = 0
        elif final == "G":
            self.cursor = max(0, number(0, 1) - 1)
        elif final == "C":
            self.cursor += number(0, 1)
        elif final == "D":
            self.cursor = max(0, self.cursor - number(0, 1))
        elif final in ("H", "f"):
            self.cursor = max(0, number(1, 1) - 1)
        elif final == "E":
            self._commit_line()

    def feed(self, data):
        for char in self.decoder.decode(data):
            if self.sp_skip and self.state == "text":
                if char == " ":
                    continue
                if char == "\r":
                    self.sp_skip -= 1
                    continue
                if char != "\x1b" and ord(char) > 32:
                    self.sp_skip = 0
            if self.state == "text":
                if char == "\x1b":
                    self.state = "escape"
                elif char == "\r":
                    self.cursor = 0
                elif char == "\n":
                    self._commit_line()
                elif char == "\b":
                    self.cursor = max(0, self.cursor - 1)
                elif char == "\t":
                    target = ((self.cursor // 8) + 1) * 8
                    while self.cursor < target:
                        self._write_char(" ")
                elif ord(char) >= 32 and char != "\x7f":
                    if self.inverse and char in "#%":
                        self.sp_skip = 2       # zsh PROMPT_SP mark: not command output
                    else:
                        self._write_char(char)
            elif self.state == "escape":
                if char == "[":
                    self.state, self.csi = "csi", ""
                elif char == "]":
                    self.state, self.osc = "osc", ""
                elif char in ("P", "^", "_"):
                    self.state = "string"
                else:
                    self.state = "text"
            elif self.state == "csi":
                if "@" <= char <= "~":
                    self._handle_csi(self.csi + char)
                    self.state = "text"
                else:
                    self.csi += char
            elif self.state in ("osc", "string"):
                if char == "\x07" and self.state == "osc":
                    self._handle_osc(self.osc)
                    self.state = "text"
                elif char == "\x1b":
                    self.state = "osc_escape" if self.state == "osc" else "string_escape"
                elif self.state == "osc" and len(self.osc) < 100000:
                    self.osc += char
            elif self.state in ("osc_escape", "string_escape"):
                if char == "\\":
                    if self.state == "osc_escape":
                        self._handle_osc(self.osc)
                    self.state = "text"
                else:
                    self.state = "osc" if self.state == "osc_escape" else "string"

    def finish(self):
        tail = self.decoder.decode(b"", final=True)
        for char in tail:
            if ord(char) >= 32:
                self._write_char(char)
        if self.cells:
            self._commit_line()
        if self.pending:
            self.expect_markers = False
            self._flush_pending()


# =============================================================================
# Terminal recorder (PTY wrapper) and shell launcher
# =============================================================================

def terminal_label(fd):
    try:
        return os.ttyname(fd).replace("/dev/", "")
    except OSError:
        return "terminal"


def terminal_id():
    """Allocate a readable terminal label in private state, not in challenge folders."""
    make_dirs(STATE_DIR)
    counter_path = STATE_DIR / "terminal-id-counter"
    lock_path = STATE_DIR / "terminal-id-counter.lock"
    with open(lock_path, "a+", encoding="utf-8") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        try:
            index = int(counter_path.read_text(encoding="ascii").strip()) + 1
        except (OSError, ValueError):
            index = 1
        counter_path.write_text(str(index), encoding="ascii")
        fcntl.flock(lock.fileno(), fcntl.LOCK_UN)
    fix_owner(lock_path)
    fix_owner(counter_path)
    return f"terminal-{index:02d}"


def set_winsize(src_fd, dst_fd):
    try:
        value = fcntl.ioctl(src_fd, termios.TIOCGWINSZ, b"\0" * 8)
        fcntl.ioctl(dst_fd, termios.TIOCSWINSZ, value)
    except (OSError, AttributeError):
        pass


def stop_handler(_sig, _frame):
    global STOP_REQUESTED
    STOP_REQUESTED = True


ZSH_HOOKS = r"""# Markers around every command: the recorder keeps only "$ command" + its output.
_ctfrec_preexec() {
  [[ -n "$1" ]] || return
  printf '\033]9999;ctfrec-cmd;%s\007' "$(printf '%s\n%s' "$PWD" "$1" | command base64 -w0)"
}
_ctfrec_precmd() {
  local rc=$?
  printf '\033]9999;ctfrec-end;%s\007' "$rc"
}
autoload -Uz add-zsh-hook
add-zsh-hook preexec _ctfrec_preexec
precmd_functions=(_ctfrec_precmd ${precmd_functions:#_ctfrec_precmd})
"""


def ensure_zsh_integration():
    """Create a temporary ZDOTDIR rc which sources the user's rc then logs preexec commands."""
    zdot = STATE_DIR / "zdotdir"
    make_dirs(zdot)
    content = ("# Generated by ctfrec; source the user's normal Zsh configuration first.\n"
               'if [[ -r "$HOME/.zshrc" ]]; then\n  source "$HOME/.zshrc"\nfi\n' + ZSH_HOOKS)
    write_text_file(zdot / ".zshrc", content)
    return zdot


def run_terminal_recorder(session_dir: Path):
    """Run an interactive shell and append cleaned output to the challenge's single .txt file."""
    global STOP_REQUESTED
    STOP_REQUESTED = False
    make_dirs(session_dir)
    terminal_key = terminal_id()
    transcript_path = session_text_path(session_dir)
    raw_path = STATE_DIR / "raw" / f"{safe_name(session_dir.name)}-{terminal_key}.raw"
    shell = os.environ.get("SHELL") or shutil.which("zsh") or shutil.which("bash") or "/bin/sh"
    shell_base = Path(shell).name
    shell_args = [shell, "-i"] if shell_base in ("zsh", "bash", "fish") else [shell]
    env = os.environ.copy()
    env["CTFREC_SESSION"] = str(session_dir)
    env["CTFREC_HOME"] = str(HOME)
    env["CTFREC_TRANSCRIPT_FILE"] = str(transcript_path)
    env["CTFREC_TERMINAL_ID"] = terminal_key
    env["CTFREC_BIN"] = str(EXE_PATH)
    env.setdefault("TERM", "xterm-256color")
    if shell_base == "zsh":
        env["ZDOTDIR"] = str(ensure_zsh_integration())
    if not transcript_path.exists() or transcript_path.stat().st_size == 0:
        append_text(transcript_path, f"# ctfrec transcript v5 — {session_dir.name}\n")
    append_text(transcript_path, f"\n=== Connected: {terminal_key} ({terminal_label(sys.stdin.fileno())}) ===\n")
    transcript_writer = TranscriptLineWriter([transcript_path], expect_markers=(shell_base == "zsh"),
                                             session_dir=session_dir)

    child, master = pty.fork()
    if child == 0:
        try:
            os.execvpe(shell, shell_args, env)
        except Exception as exc:
            os.write(2, f"ctfrec: cannot start shell: {exc}\n".encode())
            os._exit(127)

    signal.signal(signal.SIGTERM, stop_handler)
    signal.signal(signal.SIGHUP, stop_handler)
    stdin_fd = sys.stdin.fileno()
    old_term = None
    try:
        if os.isatty(stdin_fd):
            old_term = termios.tcgetattr(stdin_fd)
            tty.setraw(stdin_fd)
            set_winsize(stdin_fd, master)
        # The raw byte log keeps everything (secrets included), so it is off unless CTFREC_RAW=1.
        if os.environ.get("CTFREC_RAW"):
            make_dirs(raw_path.parent)
            raw_context = open(raw_path, "ab", buffering=0)
        else:
            raw_context = contextlib.nullcontext()
        with raw_context as logfile:
            while True:
                if STOP_REQUESTED:
                    try:
                        os.kill(child, signal.SIGHUP)
                    except ProcessLookupError:
                        pass
                    break
                ready, _, _ = select.select([master, stdin_fd], [], [], 0.15)
                if stdin_fd in ready:
                    try:
                        data = os.read(stdin_fd, 4096)
                    except OSError:
                        data = b""
                    if data:
                        state = active_data()
                        same_session = bool(state and Path(state.get("session_dir", "")).resolve() == session_dir.resolve())
                        if same_session and is_recording(state) and not state.get("paused", False):
                            transcript_writer.feed_input(data)
                        try:
                            os.write(master, data)
                        except OSError:
                            pass
                if master in ready:
                    try:
                        data = os.read(master, 65536)
                    except OSError as exc:
                        data = b"" if exc.errno == errno.EIO else None
                        if data is None:
                            raise
                    if not data:
                        break
                    try:
                        shown = MARKER_RE.sub(b"", data)
                        if shown:
                            os.write(sys.stdout.fileno(), shown)
                    except OSError:
                        pass
                    state = active_data()
                    same_session = bool(state and Path(state.get("session_dir", "")).resolve() == session_dir.resolve())
                    if same_session and is_recording(state) and not state.get("paused", False):
                        if logfile:
                            logfile.write(data)
                        transcript_writer.feed(data)
                set_winsize(stdin_fd, master)
                ended, _status = os.waitpid(child, os.WNOHANG)
                if ended:
                    break
            try:
                os.waitpid(child, 0)
            except ChildProcessError:
                pass
    finally:
        transcript_writer.finish()
        if old_term is not None:
            try:
                termios.tcsetattr(stdin_fd, termios.TCSADRAIN, old_term)
            except termios.error:
                pass
        try:
            os.close(master)
        except OSError:
            pass
        append_text(transcript_path, f"=== Disconnected: {terminal_key} at {timestamp()} ===\n")


def launch_shell():
    """`ctfrec shell`: a recorded shell if a recording is active, otherwise a normal shell."""
    state = active_data()
    if is_recording(state):
        run_terminal_recorder(Path(state["session_dir"]))
        return
    shell = os.environ.get("SHELL") or shutil.which("zsh") or "/bin/sh"
    shell_base = Path(shell).name
    args = [shell, "-i"] if shell_base in ("zsh", "bash", "fish") else [shell]
    os.execvpe(shell, args, os.environ.copy())


def inside_recorder():
    """True if this process already runs below a ctfrec recorder (e.g. `sudo -s` in a recorded shell)."""
    pid = os.getppid()
    for _ in range(64):
        if pid <= 1:
            return False
        try:
            arguments = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
            stat = Path(f"/proc/{pid}/stat").read_text()
            names = [Path(item.decode("utf-8", "replace")).name for item in arguments if item]
            if any(name == APP and nxt in ("shell", "autojoin") for name, nxt in zip(names, names[1:])):
                return True
            pid = int(stat.rsplit(")", 1)[1].split()[1])
        except (OSError, IndexError, ValueError):
            return False
    return False


def autojoin():
    """Called from the shell rc block. Exit 0 = a recorded shell ran (caller should exit),
    3 = nothing to join (caller continues normally), 4 = this shell is nested inside a
    recorded terminal (sudo su, su, ...): the caller loads the zsh hooks so the outer
    recorder gets clean command markers instead of raw screen output."""
    try:
        state = active_data()
        if not is_recording(state) or not sys.stdin.isatty():
            sys.exit(3)
        if inside_recorder():
            sys.exit(4)
        run_terminal_recorder(Path(state["session_dir"]))
    except SystemExit:
        raise
    except Exception:
        sys.exit(3)
    sys.exit(0)


# =============================================================================
# Session management (create / stop / pause / resume)
# =============================================================================

def challenge_dir(challenge):
    """'platform/name' -> ~/CTF-Logs/platform/name (each part sanitized)."""
    parts = [safe_name(part) for part in re.split(r"[\\/]+", str(challenge)) if part.strip(" .")]
    return LOG_ROOT.joinpath(*(parts or ["challenge"]))


def saved_session(base: Path):
    """The challenge folder if it already holds a recording, else None."""
    return base if base.is_dir() and session_text_path(base).exists() else None


def write_readme(folder: Path, with_platform=True):
    readme = folder / "README.md"
    if readme.exists():
        return readme
    platform = folder.parent.name if with_platform and folder.parent != LOG_ROOT else ""
    write_text_file(
        readme,
        f"# {folder.name}\n\n"
        + (f"**Platform:** {platform}\n\n" if platform else "")
        + "## Challenge\n\n<!-- Write the challenge goal here. -->\n\n"
        + "## Notes and approach\n\n<!-- Record clues and explain your steps. -->\n\n"
        + "## Result\n\n<!-- Add the flag or final result if allowed. -->\n")
    return readme


def create_session(challenge):
    base = challenge if isinstance(challenge, Path) else challenge_dir(challenge)
    make_dirs(base)
    try:
        challenge_name = base.relative_to(LOG_ROOT).as_posix()
    except ValueError:
        challenge_name = base.name
    started = timestamp()
    transcript = session_text_path(base)
    if not transcript.exists() or transcript.stat().st_size == 0:
        append_text(transcript, f"# ctfrec transcript v5 — {challenge_name}\n")
    append_text(transcript, f"\n=== Recording started: {started} ===\n")
    readme = write_readme(base)
    append_text(LOG_ROOT / "INDEX.txt", f"{started} | {challenge_name} | {base}\n")
    write_json(ACTIVE_FILE, {"global_session": True, "active": True, "paused": False,
                             "session_dir": str(base), "started": started})
    print(f"Recording challenge: {challenge_name}\nFiles: {readme.name}, {transcript.name}")
    return base


def append_session(folder: Path):
    if not folder.is_dir():
        raise SystemExit(f"Session directory not found: {folder}")
    resumed = timestamp()
    append_text(session_text_path(folder), f"\n=== Recording resumed: {resumed} ===\n")
    write_readme(folder, with_platform=False)
    write_json(ACTIVE_FILE, {"global_session": True, "active": True, "paused": False,
                             "session_dir": str(folder), "started": resumed})


def stop_recording(folder=None):
    data = active_data()
    if not data:
        print("No active recording")
        return
    if folder and data.get("session_dir") != str(folder):
        print("The active recording is for a different session")
        return
    data["active"] = False
    data["paused"] = False
    data["stopped"] = timestamp()
    write_json(ACTIVE_FILE, data)
    append_text(session_text_path(data["session_dir"]), f"\n=== Recording stopped: {data['stopped']} ===\n")
    print("Recording stopped. Open terminal shells remain usable.")


def set_recording_paused(paused, folder=None):
    data = active_data()
    if not data or not data.get("global_session"):
        raise SystemExit("No active global recording")
    if folder and Path(data.get("session_dir", "")).resolve() != Path(folder).resolve():
        raise SystemExit("The active recording is for a different session")
    if not paused:
        resume_recording(folder, announce=True)
        return
    if not data.get("active"):
        raise SystemExit("Recording is stopped; use ctfrec -c to continue it")
    data["paused"] = True
    write_json(ACTIVE_FILE, data)
    print("Recording paused")


def resume_recording(folder=None, announce=True):
    """Resume paused capture or restart capture for the currently saved challenge."""
    data = active_data()
    if not data or not data.get("global_session") or not data.get("session_dir"):
        raise SystemExit("No saved global recording to continue")
    current = Path(data["session_dir"]).expanduser().resolve()
    if folder and current != Path(folder).expanduser().resolve():
        raise SystemExit("The active recording is for a different session")
    resumed = timestamp()
    was_stopped = not data.get("active", False)
    data["active"] = True
    data["paused"] = False
    data["started"] = resumed
    data["resumed"] = resumed
    data.pop("stopped", None)
    if was_stopped:
        append_text(session_text_path(current), f"\n=== Recording resumed: {resumed} ===\n")
    write_json(ACTIVE_FILE, data)
    if announce:
        print("Recording resumed")
    return current


def resume_challenge(target):
    """Continue the existing recording for a challenge; never create a new session."""
    base = challenge_dir(target).resolve()
    state = active_data()
    if state and state.get("global_session") and state.get("active"):
        current = Path(state["session_dir"]).expanduser().resolve()
        if current != base:
            raise SystemExit(f"A different recording is active: {current}\nRun ctfrec -s before switching challenges.")
        if state.get("paused"):
            state["paused"] = False
            write_json(ACTIVE_FILE, state)
            print("Recording resumed")
        return current
    folder = saved_session(base)
    if folder is None:
        raise SystemExit(f"No saved recording for {target}. Start it first with: ctfrec -vr {target}")
    append_session(folder)
    print(f"Continuing recording: {folder}")
    return folder


# =============================================================================
# Live viewer (curses)
# =============================================================================

_LINES_CACHE = {}


def session_lines(session_dir: Path):
    transcript = session_text_path(session_dir)
    try:
        info = transcript.stat()
    except OSError:
        return WAITING_LINES
    key = (info.st_mtime_ns, info.st_size)
    cached = _LINES_CACHE.get(transcript)
    if cached and cached[0] == key:
        return cached[1]
    try:
        lines = transcript.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return WAITING_LINES
    _LINES_CACHE[transcript] = (key, lines)
    return lines


def viewer_line_style(line, search_term=""):
    """Return a curses attribute for readable CTF transcript colors."""
    if search_term and search_term.lower() in line.lower():
        return curses.color_pair(5) | curses.A_BOLD
    if line.startswith("[nano]"):
        return curses.color_pair(1) | curses.A_BOLD
    if line.startswith("  + line"):
        return curses.color_pair(3)
    if line.startswith("  - line"):
        return curses.color_pair(4)
    if line.startswith("[less]"):
        return curses.color_pair(5)
    if line.startswith("# ctfrec transcript"):
        return curses.color_pair(2) | curses.A_BOLD
    if line.startswith("=== "):
        return curses.color_pair(1) | curses.A_BOLD
    if line.startswith("$ "):
        return curses.color_pair(3) | curses.A_BOLD
    if line.startswith("# cwd:"):
        return curses.color_pair(1)
    if line.startswith("[exit "):
        return curses.color_pair(4) | curses.A_BOLD
    if FLAG_RE.search(line):
        return curses.color_pair(7) | curses.A_BOLD
    if re.search(r"\b(error|failed|not found|denied|exception)\b", line, re.IGNORECASE):
        return curses.color_pair(4) | curses.A_BOLD
    if line.startswith("Waiting for ") or line.startswith("Open a new "):
        return curses.color_pair(2)
    return curses.color_pair(6)


def viewer(session_dir: Path):
    status_msg = "q hide | p pause | c continue | s stop | / search | F follow | m mouse-scroll (off = select & copy)"
    follow = True
    offset = 0
    search_term = ""
    wrapped = {"key": None, "lines": []}
    mouse_on = False

    def draw(stdscr):
        nonlocal status_msg, follow, offset, search_term, mouse_on
        curses.curs_set(0)
        stdscr.keypad(True)
        stdscr.timeout(120)
        try:
            curses.set_escdelay(80)
        except (AttributeError, curses.error):
            pass
        curses.start_color()
        try:
            curses.use_default_colors()
            curses.init_pair(1, curses.COLOR_CYAN, -1)
            curses.init_pair(2, curses.COLOR_YELLOW, -1)
            curses.init_pair(3, curses.COLOR_GREEN, -1)
            curses.init_pair(4, curses.COLOR_RED, -1)
            curses.init_pair(5, curses.COLOR_MAGENTA, -1)
            curses.init_pair(6, curses.COLOR_WHITE, -1)
            curses.init_pair(7, curses.COLOR_BLACK, curses.COLOR_YELLOW)
        except curses.error:
            pass
        while True:
            rows, cols = stdscr.getmaxyx()
            body_h = max(1, rows - 2)
            raw_lines = session_lines(session_dir)
            if wrapped["key"] != (id(raw_lines), len(raw_lines), cols):
                wrapped["lines"] = []
                for line in raw_lines:
                    wrapped["lines"].extend(textwrap.wrap(line, max(8, cols - 2), replace_whitespace=False,
                                                          drop_whitespace=False, break_long_words=True) or [""])
                wrapped["key"] = (id(raw_lines), len(raw_lines), cols)
            lines = wrapped["lines"]
            state = active_data() or {}
            if state.get("session_dir") == str(session_dir):
                mode = "PAUSED" if state.get("paused") else ("RECORDING" if is_recording(state) else "STOPPED")
            else:
                mode = "READ ONLY"
            if follow:
                offset = max(0, len(lines) - body_h)
            offset = max(0, min(offset, max(0, len(lines) - body_h)))
            stdscr.erase()
            for row, line in enumerate(lines[offset:offset + body_h]):
                try:
                    stdscr.addnstr(row, 0, line, max(1, cols - 1), viewer_line_style(line, search_term))
                except curses.error:
                    pass
            flag_count = sum(1 for line in raw_lines if line.startswith("[FLAG] "))
            flag_part = f" | FLAGS {flag_count}" if flag_count else ""
            bar = f" {mode}{flag_part} | {status_msg}"
            footer = f"Session: {session_dir} | Search: {search_term}"
            mode_pair = {"RECORDING": 3, "PAUSED": 2, "STOPPED": 4, "READ ONLY": 1}.get(mode, 6)
            try:
                stdscr.attron(curses.color_pair(mode_pair) | curses.A_REVERSE | curses.A_BOLD)
                stdscr.addnstr(rows - 2, 0, bar.ljust(cols - 1), max(1, cols - 1))
                stdscr.attroff(curses.color_pair(mode_pair) | curses.A_REVERSE | curses.A_BOLD)
                stdscr.addnstr(rows - 1, 0, footer, max(1, cols - 1), curses.color_pair(6))
            except curses.error:
                pass
            stdscr.refresh()
            try:
                key = stdscr.get_wch()
            except curses.error:
                continue
            if key in ("q", "Q"):
                return
            elif key in (curses.KEY_UP, "k"):
                follow = False
                offset = max(0, offset - 1)
            elif key in (curses.KEY_DOWN, "j"):
                offset += 1
                if offset >= max(0, len(lines) - body_h):
                    follow = True
            elif key == curses.KEY_PPAGE:
                follow = False
                offset = max(0, offset - body_h)
            elif key == curses.KEY_NPAGE:
                offset = min(max(0, len(lines) - body_h), offset + body_h)
            elif key == curses.KEY_HOME:
                follow = False
                offset = 0
            elif key == curses.KEY_END:
                follow = True
            elif key in ("F", "f"):
                follow = True
            elif key in ("m", "M"):
                mouse_on = not mouse_on
                try:
                    curses.mousemask((curses.ALL_MOUSE_EVENTS | curses.REPORT_MOUSE_POSITION) if mouse_on else 0)
                    status_msg = ("Mouse scroll ON (hold Shift to select text)" if mouse_on
                                  else "Mouse scroll OFF: select text with the mouse and copy as usual")
                except curses.error:
                    status_msg = "Mouse is not supported by this terminal"
            elif key == curses.KEY_MOUSE:
                try:
                    _id, _x, _y, _z, bstate = curses.getmouse()
                    if bstate & getattr(curses, "BUTTON4_PRESSED", 0):
                        follow = False
                        offset = max(0, offset - 3)
                    elif bstate & getattr(curses, "BUTTON5_PRESSED", 0):
                        offset = min(max(0, len(lines) - body_h), offset + 3)
                except curses.error:
                    pass
            elif key in ("p", "P"):
                try:
                    set_recording_paused(True, session_dir)
                    status_msg = "Recording paused"
                except SystemExit as exc:
                    status_msg = str(exc)
            elif key in ("c", "C", "r", "R"):
                try:
                    resume_recording(session_dir, announce=False)
                    status_msg = "Recording resumed"
                except SystemExit as exc:
                    status_msg = str(exc)
            elif key in ("s", "S"):
                stop_recording(session_dir)
                status_msg = "Session stopped; shells remain usable"
            elif key == "/":
                curses.echo()
                try:
                    stdscr.timeout(-1)
                    stdscr.addstr(rows - 1, 0, "/")
                    search_term = stdscr.getstr(rows - 1, 1, max(1, cols - 2)).decode("utf-8", "replace")
                except curses.error:
                    search_term = ""
                finally:
                    curses.noecho()
                    stdscr.timeout(120)
                hit = next((i for i in range(offset, len(lines)) if search_term.lower() in lines[i].lower()), None)
                if hit is not None:
                    offset, follow = hit, False
                status_msg = f"Search: {search_term} | n next | q hide viewer"
            elif key in ("n", "N") and search_term:
                hit = next((i for i in range(offset + 1, len(lines)) if search_term.lower() in lines[i].lower()), None)
                if hit is not None:
                    offset, follow = hit, False

    try:
        curses.wrapper(draw)
    except KeyboardInterrupt:
        pass


# =============================================================================
# Installation and shell auto-join (works with any terminal emulator)
# =============================================================================

def rc_block():
    exe = shlex.quote(str(EXE_PATH))
    home = shlex.quote(str(HOME))
    return "\n".join([
        RC_BEGIN,
        "# Joins the active CTF recording when a terminal window opens (managed by ctfrec).",
        "case $- in",
        "  *i*)",
        f'    if [ -z "$CTFREC_SESSION" ] && [ -t 0 ] && [ -t 1 ] && [ -x {exe} ]; then',
        f"      CTFREC_HOME={home} {exe} autojoin; _ctfrec_rc=$?",
        '      [ "$_ctfrec_rc" = 0 ] && exit',
        '      if [ "$_ctfrec_rc" = 4 ] && [ -n "$ZSH_VERSION" ]; then',
        f'        eval "$({exe} zsh-hooks)"',
        "      fi",
        "      unset _ctfrec_rc",
        "    fi",
        "    ;;",
        "esac",
        RC_END,
    ]) + "\n"


def rc_targets():
    """Shell rc files of the user this process runs as (root's own files when run as root)."""
    home = Path(pwd.getpwuid(os.geteuid()).pw_dir)
    return [home / ".zshrc", home / ".bashrc"]


def setup_shell(root=False):
    if not EXE_PATH.exists():
        print(f"Note: {EXE_PATH} not found yet. Run `python3 ctfrec.py install` first.")
    block = rc_block()
    for rc in rc_targets():
        if not rc.exists() and rc.name != ".zshrc":
            continue
        text = rc.read_text(encoding="utf-8", errors="replace") if rc.exists() else ""
        backup = rc.with_name(rc.name + ".ctfrec-backup")
        if rc.exists() and not backup.exists() and RC_BEGIN not in text:
            shutil.copy2(rc, backup)
        rc.write_text(block + RC_BLOCK_RE.sub("", text), encoding="utf-8")
        print(f"Auto-join enabled in {rc}")
    if root and os.geteuid() != 0:
        print("Enabling auto-join for the root terminal (sudo will ask for your password)...")
        program = str(EXE_PATH) if EXE_PATH.exists() else str(Path(__file__).resolve())
        subprocess.run(["sudo", program, "setup-shell"], check=False)
    elif os.geteuid() != 0:
        print("For the Root Terminal Emulator also run: ctfrec setup-shell --root")
    print("Open a new terminal window after setup.")


def undo_shell(root=False):
    for rc in rc_targets():
        if not rc.exists():
            continue
        text = rc.read_text(encoding="utf-8", errors="replace")
        if RC_BEGIN in text:
            rc.write_text(RC_BLOCK_RE.sub("", text), encoding="utf-8")
            print(f"Removed auto-join block from {rc}")
    if root and os.geteuid() != 0:
        program = str(EXE_PATH) if EXE_PATH.exists() else str(Path(__file__).resolve())
        subprocess.run(["sudo", program, "undo-shell"], check=False)


def install_self(configure=True):
    make_dirs(EXE_PATH.parent)
    source = Path(__file__).resolve()
    script = source.read_bytes().replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    EXE_PATH.write_bytes(script)
    EXE_PATH.chmod(0o755)
    fix_owner(EXE_PATH)
    path_line = 'export PATH="$HOME/.local/bin:$PATH"'
    for rc in (HOME / ".zshrc", HOME / ".bashrc"):
        if rc.exists():
            text = rc.read_text(encoding="utf-8", errors="replace")
            if path_line not in text:
                with rc.open("a", encoding="utf-8") as stream:
                    stream.write("\n# ctfrec command\n" + path_line + "\n")
    print(f"Installed {EXE_PATH}")
    if configure:
        setup_shell()


# =============================================================================
# Command line interface
# =============================================================================

def shortcut_main(argv):
    """ctfrec -vr platform/name starts; -s stops; -vc platform/name continues."""
    parser = argparse.ArgumentParser(prog="ctfrec", description="ctfrec shortcuts",
                                     epilog=SHORTCUT_HELP, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("-v", "--view", action="store_true", help="open the live viewer")
    parser.add_argument("-r", "--start", "--record", dest="start", action="store_true",
                        help="start a new recording session")
    parser.add_argument("-s", "--stop", action="store_true", help="stop the active recording")
    parser.add_argument("-m", "--mkdir", action="store_true", help="create the challenge folder")
    parser.add_argument("-p", "--pause", action="store_true", help="pause the active recording")
    parser.add_argument("-c", "--continue", dest="resume_recording", action="store_true",
                        help="resume the active recording")
    parser.add_argument("target", nargs="?", help="platform/challenge, e.g. platform/name")
    args = parser.parse_args(argv)
    if not (args.view or args.start or args.stop or args.mkdir or args.pause or args.resume_recording):
        parser.error("choose at least one of -v -r -s -m -p -c")
    if args.pause and args.resume_recording:
        parser.error("choose either -p or -c")
    if args.pause and (args.view or args.start or args.mkdir or args.target):
        parser.error("use -p by itself")
    if args.stop and (args.view or args.start or args.mkdir or args.pause or args.resume_recording or args.target):
        parser.error("use -s by itself to stop the active recording")
    if args.resume_recording and args.mkdir:
        parser.error("-c resumes an existing recording; do not combine it with -m")
    if args.resume_recording and args.start:
        parser.error("use -c to continue an existing recording or -r to start a fresh one")
    if (args.start or args.mkdir) and not args.target:
        parser.error("-r and -m need a challenge, e.g. ctfrec -vr platform/name")
    if args.pause:
        set_recording_paused(True)
        return
    if args.stop:
        stop_recording()
        return
    if args.resume_recording:
        if args.view:
            show_banner(hold=0.8)
        if args.target:
            session = resume_challenge(args.target)
        else:
            set_recording_paused(False)
            state = active_data() or {}
            session = Path(state["session_dir"]) if args.view and state.get("session_dir") else None
        if args.view:
            if session is None:
                raise SystemExit("No active session to view")
            viewer(session)
        return
    show_banner(hold=0.8 if args.view else 0)
    base = challenge_dir(args.target) if args.target else None
    if args.mkdir:
        make_dirs(base)
        print(f"Folder ready: {base}")
    session = None
    if args.start:
        existing = active_data()
        if is_recording(existing):
            raise SystemExit(f"A recording is already active: {existing['session_dir']}")
        session = create_session(base)
    if args.view:
        if session is None:
            if base is not None:
                session = saved_session(base)
                if session is None:
                    raise SystemExit(f"No recording in {base}. Start one with -r.")
            else:
                data = active_data()
                if not data:
                    raise SystemExit("No session. Start with: ctfrec -vr platform/name")
                session = Path(data["session_dir"])
        viewer(session)
    elif session is not None:
        print("Recording started. Open the viewer any time with: ctfrec -v")


def main():
    if "--banner" in sys.argv:
        sys.argv.remove("--banner")
        os.environ["CTFREC_SHOW_BANNER"] = "1"
    if "--no-banner" in sys.argv:
        sys.argv.remove("--no-banner")
        os.environ["CTFREC_NO_BANNER"] = "1"
    if len(sys.argv) > 1 and sys.argv[1].startswith("-") and sys.argv[1] not in ("-h", "--help"):
        shortcut_main(sys.argv[1:])
        return
    parser = argparse.ArgumentParser(prog="ctfrec", description="Multi-terminal CTF recorder and live viewer",
                                     epilog=SHORTCUT_HELP, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    install = sub.add_parser("install", help="install ctfrec to ~/.local/bin and enable shell auto-join")
    install.add_argument("--no-shell", action="store_true", help="skip the shell auto-join setup")
    setup = sub.add_parser("setup-shell", help="make new terminal windows join the active recording")
    setup.add_argument("--root", action="store_true", help="also configure the root terminal (uses sudo)")
    undo = sub.add_parser("undo-shell", help="remove the auto-join block from your shell rc files")
    undo.add_argument("--root", action="store_true", help="also remove it for the root user (uses sudo)")
    sub.add_parser("shell", help="open a recorded shell (a normal shell if nothing is recording)")
    sub.add_parser("autojoin", help=argparse.SUPPRESS)
    sub.add_parser("zsh-hooks", help=argparse.SUPPRESS)
    sub.add_parser("pause", help="pause capture across all recorded terminals")
    sub.add_parser("continue", help="resume capture across all recorded terminals")
    sub.add_parser("stop", help="stop capture; shell windows remain usable")
    sub.add_parser("where", help="show current session path")
    flags_cmd = sub.add_parser("flags", help="list flags caught in a session")
    flags_cmd.add_argument("session_dir", nargs="?")
    args = parser.parse_args()

    if args.cmd not in QUIET_COMMANDS:
        show_banner()

    if args.cmd == "install":
        install_self(not args.no_shell)
    elif args.cmd == "setup-shell":
        setup_shell(args.root)
    elif args.cmd == "undo-shell":
        undo_shell(args.root)
    elif args.cmd == "shell":
        launch_shell()
    elif args.cmd == "autojoin":
        autojoin()
    elif args.cmd == "zsh-hooks":
        sys.stdout.write(ZSH_HOOKS)
    elif args.cmd in ("pause", "continue"):
        set_recording_paused(args.cmd == "pause")
    elif args.cmd == "stop":
        stop_recording()
    elif args.cmd == "where":
        data = active_data()
        print(data.get("session_dir", "No active session") if data else "No active session")
    elif args.cmd == "flags":
        if args.session_dir:
            folder = Path(args.session_dir).expanduser().resolve()
        else:
            data = active_data()
            if not data:
                raise SystemExit("No active session; supply a session directory")
            folder = Path(data["session_dir"])
        found = read_flags(folder)
        print("\n".join(found) if found else "No flags caught yet.")


if __name__ == "__main__":
    main()
