"""A small terminal canvas shared by the interactive VPN views."""

from __future__ import annotations

import os
import re
import select
import sys
import termios
import tty
import unicodedata
from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Callable

from rich.cells import cell_len
from rich.console import Console
from rich.text import Text


def safe(value: str) -> str:
    """Render data as inert, single-line text."""
    return "".join(
        " " if char in "\r\n\t" else char
        for char in str(value)
        if char in "\r\n\t" or unicodedata.category(char)[0] != "C"
    )


@dataclass(frozen=True)
class Key:
    name: str
    text: str = ""


_SEQUENCES = {
    b"A": "up", b"B": "down", b"C": "right", b"D": "left",
    b"H": "home", b"F": "end", b"1~": "home", b"4~": "end",
    b"5~": "pageup", b"6~": "pagedown", b"3~": "delete", b"Z": "backtab",
}
_CONTROLS = {
    3: "interrupt", 4: "eof", 8: "backspace", 9: "tab",
    10: "enter", 13: "enter", 21: "clear", 127: "backspace",
}
_PASTE_END = b"\x1b[201~"
_ESCAPE = re.compile(br"\x1b(?:\[|O)([0-?]*[ -/]*[@-~])")


class Keys:
    """Read complete key sequences and keep pasted text out of commands."""

    def __init__(self):
        self.pending = bytearray()
        self.paste: bytearray | None = None
        self.ready: deque[Key] = deque()

    def feed(self, data: bytes, *, flush: bool = False) -> None:
        self.pending.extend(data)
        while self.pending:
            if self.paste is not None:
                index = self.pending.find(_PASTE_END)
                consumed = index if index >= 0 else max(0, len(self.pending) - len(_PASTE_END) + 1)
                self.paste.extend(self.pending[:min(consumed, 8192 - len(self.paste))])
                if index == -1:
                    del self.pending[:consumed]
                    break
                self.ready.append(Key("paste", self.paste.decode("utf-8", "replace")))
                self.paste = None
                del self.pending[:index + len(_PASTE_END)]
            elif self.pending[0] == 27:
                match = _ESCAPE.match(self.pending)
                if match:
                    sequence = match[1]
                    del self.pending[:match.end()]
                    if sequence == b"200~":
                        self.paste = bytearray()
                    elif sequence in _SEQUENCES:
                        self.ready.append(Key(_SEQUENCES[sequence]))
                elif len(self.pending) == 1:
                    if not flush:
                        break
                    self.pending.clear()
                    self.ready.append(Key("escape"))
                elif self.pending[1] in (ord("["), ord("O")):
                    if not flush and len(self.pending) < 64:
                        break
                    self.pending.clear()
                else:
                    # Ignore Alt shortcuts and unknown escapes as a unit.
                    del self.pending[:2]
            elif self.pending[0] < 32 or self.pending[0] == 127:
                code = self.pending.pop(0)
                if code in _CONTROLS:
                    self.ready.append(Key(_CONTROLS[code]))
            else:
                end = next((i for i, value in enumerate(self.pending) if value < 32 or value == 127),
                           len(self.pending))
                try:
                    value = self.pending[:end].decode("utf-8")
                except UnicodeDecodeError as error:
                    if not flush and end == len(self.pending) and error.reason == "unexpected end of data":
                        break
                    value = self.pending[:end].decode("utf-8", "replace")
                self.ready.append(Key("text", value))
                del self.pending[:end]


@dataclass
class Item:
    title: str
    summary: str = ""
    tag: str = ""
    details: tuple[str, ...] = ()
    action: Callable[[], None] | None = None
    enabled: bool = True
    navigates: bool = False


@dataclass
class View:
    page: str
    status: str = ""
    context: str = ""
    subtitle: str = ""
    items: list[Item] = field(default_factory=list)
    body: tuple[str, ...] = ()
    selected: int = 0
    scroll: int = 0
    detail_scroll: int = 0
    notice: str = ""
    keys: tuple[tuple[str, str], ...] = ()
    tabs: tuple[str, ...] = ()
    tab: int = 0
    field_text: str | None = None
    field_cursor: int = 0
    status_tone: str = ""
    path: tuple[str, str] | None = None


@dataclass(frozen=True)
class Frame:
    lines: tuple[Text, ...]
    page_size: int = 1
    scroll_limit: int = 0
    detail_limit: int = 0


def _fit(line: str | Text, width: int, style: str = "") -> Text:
    result = Text(safe(line), style) if isinstance(line, str) else line.copy()
    result.truncate(max(width, 0), overflow="ellipsis")
    return result


def _wrap(lines: tuple[str, ...], width: int, console: Console) -> list[Text]:
    result: list[Text] = []
    for line in lines:
        result.extend(Text(safe(line)).wrap(console, max(1, width), overflow="fold") or [Text()])
    return result


def _join(left: Text, right: Text, width: int) -> Text:
    gap = max(1, width - left.cell_len - right.cell_len)
    return left + Text(" " * gap) + right


ACCENT = "magenta"
_TONES = {
    "ok": "green", "warn": "yellow", "error": "red", "accent": ACCENT, "muted": "dim",
}
# Tags and states read by meaning: what is working, what needs attention, what failed.
_TAG_WORDS = (
    (("fail", "error", "unreachable", "mismatch", "blocked", "not found", "could not", "cannot",
      "denied", "invalid", "refused", "rejected", "unsupported"), "error"),
    (("needs", "pending confirmation", "expired", "stale", "partial", "inconclusive", "warning"), "warn"),
    (("disconnected", "canceled", "cancelled", "paused"), "muted"),
    (("active", "connected", "verified", "ok", "available", "complete"), "ok"),
    (("selected", "next", "saved"), "accent"),
    (("unavailable", "observed", "configured", "pending", "inactive", "off"), "muted"),
)


def tone_of(text: str) -> str:
    lowered = safe(text).lower()
    if lowered.startswith("un") and "unavailable" in lowered:
        return "muted"
    for words, tone in _TAG_WORDS:
        if any(word in lowered for word in words):
            return tone
    return "muted"


def _style(tone: str) -> str:
    return _TONES.get(tone, "")


def _seq(*parts: tuple[str, str]) -> Text:
    """Join styled parts as spans. Text(a, style) + Text(b) would style b as well."""
    text = Text()
    for value, style in parts:
        text.append(value, style or None)
    return text


def _tag_fits(item: Item, width: int) -> bool:
    return bool(item.tag and cell_len(safe(item.title)) + cell_len(safe(item.tag)) + 7 <= width)


def _item(item: Item, width: int, selected: bool, plain: bool) -> Text:
    marker = ("* " if selected else "  ") if plain else ("> " if selected else "  ")
    title_style = "bold" if selected else "dim" if not item.enabled else ""
    tag = Text(safe(item.tag), "" if plain else _style(tone_of(item.tag)))
    head = _seq((marker, f"bold {ACCENT}" if selected and not plain else ""), (safe(item.title), title_style))
    if _tag_fits(item, width):
        left = _fit(head, width - tag.cell_len - 3)
        return _join(left, tag, width - 1) + Text(" ")
    padded = _fit(head, width - 1)
    padded.pad_right(max(0, width - padded.cell_len))
    return padded


_PRIORITY = {"q": -1, "Enter": 0, "Esc": 0, "?": 1, "Tab": 1, "y": 1, "Ctrl+U": 2,
             "Up/Dn": 2, "r": 3, "PgUp/PgDn": 4}


def _footer(keys: tuple[tuple[str, str], ...], size: int) -> Text:
    """Key hints in their order, dropping whole pairs by importance until they fit."""
    pairs = [(key, label, _PRIORITY.get(key, 2), n) for n, (key, label) in enumerate(keys)]

    def build(chosen) -> Text:
        line = Text()
        for key, label, _, _ in chosen:
            if line:
                line.append("   ")
            line.append(key)
            if label:
                line.append(" " + label, "dim")
        return line

    while pairs and build(pairs).cell_len > size:
        pairs.remove(max(pairs, key=lambda pair: (pair[2], pair[3])))
    return build(pairs)


def _connection_path(path: tuple[str, str], size: int) -> Text | None:
    """A small picture of the route: Mac, provider, internet. Broken when not connected."""
    state, provider = path
    link = 10 if size >= 70 else 6
    if size < 2 * link + cell_len(provider) + 24:
        return None
    joined = state in ("connected", "active")
    waiting = state in ("connecting", "checking")
    line_style = "green" if joined else "yellow" if waiting else "dim"
    if joined:
        segment = Text("o" + "─" * link + "o", line_style)
    else:
        half = (link - 2) // 2
        segment = Text("o" + "─" * half + "  " + "─" * (link - 2 - half) + "o", line_style)
    text = _seq(("Mac  ", "dim"))
    text.append_text(segment)
    text.append("  ")
    text.append(safe(provider), "bold" if joined else None)
    text.append("  ")
    text.append_text(segment.copy())
    text.append("  Internet", "dim")
    return text


def layout(view: View, columns: int, height: int, *, plain: bool = False) -> Frame:
    """
    Fit the whole frame in terminal cells. The header is pinned to the top and the
    notice, rule and key hints to the bottom, so moving between pages never moves
    them. The body fills exactly the rows between.
    """
    width = max(1, columns - 1)  # avoid delayed wrap in the last column
    height = max(1, height)
    margin = 2 if width >= 72 else 1 if width >= 12 else 0
    size = width - 2 * margin
    if size < 2 or height == 1:
        return Frame((_fit("vpnctl", width),))
    console = Console(width=size)
    rule = ("-" if plain else "─") * size

    caption = _seq(("vpnctl", "bold"))
    if view.page:
        caption.append("  ·  ", "dim")
        caption.append(safe(view.page))
    status = Text(safe(view.status), "bold" if plain else f"bold {_style(view.status_tone)}".strip())
    header = [_join(caption, status, size)
              if status and caption.cell_len + status.cell_len + 3 <= size
              else _fit(caption, size)]
    if status and status.plain not in header[0].plain and height >= 6:
        header.append(_fit(status, size))
    if view.context and height >= 9:
        header.append(_fit(view.context, size, "dim"))
    if view.path and height >= 16 and not plain:
        picture = _connection_path(view.path, size)
        if picture is not None:
            header.append(_fit(picture, size))
    if height >= 8:
        header.append(Text(rule, "dim"))
    if view.tabs and height >= 10:
        tabs = Text()
        for index, name in enumerate(view.tabs):
            if index:
                tabs.append("   ")
            active = index == view.tab
            tabs.append(safe(name), ("reverse bold" if plain else f"bold {ACCENT}") if active else "dim")
        if tabs.cell_len > size:
            tabs = _seq(("Section  ", "dim"), (view.tabs[view.tab], "bold" if plain else f"bold {ACCENT}"))
        header.append(_fit(tabs, size))
    if view.subtitle and height >= 11:
        subtitle = _wrap((view.subtitle,), size, console)[:2]
        for line in subtitle:
            line.stylize("dim")
        header.extend(subtitle)
    if height >= 15:
        header.append(Text())

    footer = _footer(view.keys, size)
    tail = [footer] if footer.cell_len else []
    if tail and height >= 13:
        tail.insert(0, Text(rule, "dim"))
    if height >= 7:
        # The notice row is always reserved, so a message never pushes the footer.
        tone = tone_of(view.notice) if view.notice else ""
        notice_style = "bold" if plain or tone in ("muted", "") else f"bold {_style(tone)}"
        tail.insert(0, _fit(view.notice, size, notice_style) if view.notice else Text())
    if height == 2 and tail:
        return Frame(tuple(_fit(Text(" " * margin) + row, width) for row in (header[0], *tail[-1:])))
    if len(header) + len(tail) >= height:
        header = header[:1]
        tail = tail[-1:]

    available = max(1, height - len(header) - len(tail))
    body: list[Text] = []
    page_size = available
    scroll_limit = detail_limit = 0
    if view.items:
        index = min(max(0, view.selected), len(view.items) - 1)
        selected = view.items[index]
        wide = size >= 73 and available >= 5
        widest = max(cell_len(safe(item.title)) for item in view.items)
        widest_tag = max((cell_len(safe(item.tag)) for item in view.items), default=0)
        wanted = widest + (widest_tag + 7 if widest_tag else 3)
        label_width = min(48, max(25, size * 42 // 100, wanted)) if wide else size
        detail_width = max(1, size - label_width - (5 if wide else 0))
        if wide:
            detail = [Text(safe(selected.tag), f"bold {_style(tone_of(selected.tag))}".strip()), Text()] \
                if selected.tag and not _tag_fits(selected, label_width) else []
            if selected.summary:
                detail += _wrap((selected.summary,), detail_width, console)
            if selected.details:
                if detail:
                    detail.append(Text())
                detail += _wrap(selected.details, detail_width, console)
            detail_limit = max(0, len(detail) - available)
            start = min(view.detail_scroll, detail_limit)
            detail = detail[start:start + available]
        else:
            # The list comes first. Detail only takes rows the list does not need,
            # and only whole paragraphs, so a sentence is never cut in half.
            spare = min(3, available - len(view.items) - 1)
            detail = []
            for paragraph in ((selected.summary,) if selected.summary else ()) + selected.details[:1]:
                lines = _wrap((paragraph,), size - 2, console)
                if len(detail) + len(lines) > spare:
                    break
                detail += lines
        reserve = (len(detail) + 1) if detail and not wide else 0
        page_size = max(1, available - reserve)
        overflow = len(view.items) > page_size
        if overflow and page_size > 1:
            page_size -= 1  # one row states the position
        start_index = min(max(index - page_size + 1, 0), max(0, len(view.items) - page_size))
        visible = view.items[start_index:start_index + page_size]
        left = [_item(item, label_width, index == start_index + at, plain) for at, item in enumerate(visible)]
        if overflow:
            position = f"{start_index + 1}-{start_index + len(visible)} of {len(view.items)}"
            left.append(Text(position.rjust(label_width - 1), "dim") + Text(" "))
        if wide:
            for at in range(max(len(detail), len(left))):
                listing = left[at] if at < len(left) else Text(" " * label_width)
                body.append(listing + Text("  " + ("|" if plain else "│") + "  ", "dim")
                            + (detail[at] if at < len(detail) else Text()))
        else:
            body += left
            if detail:
                body.extend([Text(), *(Text("  ") + part for part in detail)])
    else:
        wrapped = _wrap(view.body, size, console)
        if view.field_text is not None:
            field = safe(view.field_text)
            cursor = min(len(field), view.field_cursor)
            left = field[:cursor]
            while left and cell_len(left) > max(0, size - 5):
                left = left[1:]
            visible_cursor = Text((field[cursor:cursor+1] or " "), "reverse" if not plain else "bold")
            entry = _seq(("path  ", "dim"), (left, ""))
            entry.append_text(visible_cursor)
            entry.append(field[cursor+1:])
            if not field:
                entry += Text(" ~/Downloads/wg0.conf", "dim")
            wrapped = [_fit(entry, size), Text(), *wrapped]
        scroll_limit = max(0, len(wrapped) - available)
        start = min(view.scroll, scroll_limit)
        body = wrapped[start:start+available]
    body = body[:available]
    body += [Text()] * (available - len(body))  # pin the footer to the bottom
    lines = [(_fit(Text(" " * margin) + row, width)) for row in (*header, *body, *tail)]
    return Frame(tuple(lines[:height]), page_size, scroll_limit, detail_limit)


class NotATerminal(RuntimeError):
    pass


class Terminal:
    def __init__(self, stdin=None, stdout=None):
        self.stdin = stdin or sys.stdin
        self.stdout = stdout or sys.stdout
        if not self.stdin.isatty() or not self.stdout.isatty():
            raise NotATerminal("vpnctl needs an interactive terminal. See vpnctl --help for commands.")
        self.fd = self.stdin.fileno()
        self.plain = os.environ.get("TERM", "") in ("", "dumb", "unknown")
        self.key_state = Keys()
        self.saved = None
        self.frame: tuple[str, ...] = ()
        self.dimensions: tuple[int, int] | None = None
        self.console = Console()

    def __enter__(self):
        self.saved = termios.tcgetattr(self.fd)
        try:
            tty.setcbreak(self.fd)
            attrs = termios.tcgetattr(self.fd)
            attrs[3] &= ~termios.ECHO
            termios.tcsetattr(self.fd, termios.TCSANOW, attrs)
            if not self.plain:
                self._write("\x1b[?1049h\x1b[?25l\x1b[?2004h\x1b[H\x1b[2J")
        except BaseException:
            self.__exit__()
            raise
        return self

    def __exit__(self, *_):
        if self.saved is not None:
            try:
                termios.tcsetattr(self.fd, termios.TCSANOW, self.saved)
            finally:
                self.saved = None
                self.frame = ()
                self.dimensions = None
                if not self.plain:
                    self._write("\x1b[0m\x1b[?2004l\x1b[?1049l\x1b[?25h")

    @contextmanager
    def suspend(self):
        """Temporarily return the original TTY to a command that needs it."""
        self.__exit__()
        try:
            yield
        finally:
            self.discard_keys()
            self.__enter__()

    def discard_keys(self):
        termios.tcflush(self.fd, termios.TCIFLUSH)
        self.key_state = Keys()

    def size(self) -> tuple[int, int]:
        result = os.get_terminal_size(self.stdout.fileno())
        return result.columns or 80, result.lines or 24

    def _write(self, value: str):
        self.stdout.write(value)
        self.stdout.flush()

    def show(self, frame: Frame, dimensions: tuple[int, int]):
        def render(line: Text) -> str:
            if self.plain:
                return line.plain
            return "".join(seg.style.render(seg.text) if seg.style else seg.text
                           for seg in self.console.render(line, self.console.options.update(
                               width=dimensions[0], height=None, no_wrap=True)))

        lines = tuple(render(line).rstrip("\n") for line in frame.lines)
        if dimensions == self.dimensions and lines == self.frame:
            return
        if self.plain:
            self._write("\n" + "\n".join(lines) + "\n")
        else:
            resized = dimensions != self.dimensions
            previous = () if resized else self.frame
            updates = ["\x1b[H\x1b[2J"] if resized else []
            for row in range(min(dimensions[1], max(len(lines), len(previous)))):
                line = lines[row] if row < len(lines) else ""
                earlier = previous[row] if row < len(previous) else ""
                if line == earlier or (not line.strip() and not earlier.strip() and (resized or row < len(previous))):
                    continue  # unchanged, or blank on a row that is already blank
                updates += [f"\x1b[{row+1};1H", line, "\x1b[0m\x1b[K"]
            if updates:
                self._write("".join(updates))
        self.frame, self.dimensions = lines, dimensions

    def key(self, timeout: float = 0.12) -> Key | None:
        if self.key_state.ready:
            return self.key_state.ready.popleft()
        if self.key_state.pending and self.key_state.pending[0] == 27 and self.key_state.paste is None:
            timeout = min(timeout, 0.05)
        if select.select([self.fd], [], [], timeout)[0]:
            data = os.read(self.fd, 4096)
            if not data:
                return Key("eof")
            self.key_state.feed(data)
        else:
            self.key_state.feed(b"", flush=True)
        return self.key_state.ready.popleft() if self.key_state.ready else None
