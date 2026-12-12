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


def _tag_fits(item: Item, width: int) -> bool:
    return bool(item.tag and cell_len(safe(item.title)) + cell_len(safe(item.tag)) + 7 <= width)


def _item(item: Item, width: int, selected: bool, plain: bool) -> Text:
    prefix = "* " if plain and selected else "  "
    style = "reverse bold" if selected and not plain else "bold" if selected else "dim" if not item.enabled else ""
    tag = Text(safe(item.tag), "dim" if not selected else "")
    if _tag_fits(item, width):
        left = _fit(prefix + safe(item.title), width - tag.cell_len - 3)
        padded = _join(left, tag, width - 1) + Text(" ")
    else:
        padded = _fit(prefix + safe(item.title), width - 1)
        padded.pad_right(max(0, width - padded.cell_len))
    padded.stylize_before(style)
    return padded


def layout(view: View, columns: int, height: int, *, plain: bool = False) -> Frame:
    """Fit the whole frame in terminal cells, including the last row."""
    width = max(1, columns - 1)  # avoid delayed wrap in the last column
    height = max(1, height)
    margin = 2 if width >= 72 else 1 if width >= 12 else 0
    size = width - 2 * margin
    if size < 2 or height == 1:
        return Frame((_fit("vpnctl", width),))
    console = Console(width=size)
    caption = Text("vpnctl", "bold")
    if view.page:
        caption += Text("   /   ", "dim") + Text(safe(view.page))
    status = Text(safe(view.status), "bold")
    header = [_join(caption, status, size)
              if status and caption.cell_len + status.cell_len + 3 <= size
              else _fit(caption, size)]
    if status and status.plain not in header[0].plain and height >= 6:
        header.append(_fit(status, size))
    if view.context and height >= 9:
        header.append(_fit(view.context, size, "dim"))
    if height >= 8:
        header.append(Text(("-" if plain else "─") * size, "dim"))
    if view.tabs and height >= 10:
        tabs = Text()
        for index, name in enumerate(view.tabs):
            if index:
                tabs.append("  ")
            tabs.append(" " + safe(name) + " ", "reverse bold" if index == view.tab else "dim")
        if tabs.cell_len > size:
            tabs = _fit("Section  " + view.tabs[view.tab], size, "bold")
        header.append(tabs)
    if view.subtitle and height >= 11:
        subtitle = _wrap((view.subtitle,), size, console)[:2]
        for line in subtitle:
            line.stylize("dim")
        header.extend(subtitle)
    if height >= 15:
        header.append(Text())

    footer = Text()
    for item, label in view.keys:
        if size < 72 and item not in ("Enter", "Esc", "Tab", "?"):
            label = ""
        key = Text(item, "bold") + (Text(" " + label, "dim") if label else Text())
        if footer.cell_len + key.cell_len + (2 if footer else 0) > size:
            continue
        if footer:
            footer.append("  ")
        footer += key
    if not footer and view.keys:
        footer = _fit(view.keys[0][0], size, "bold")
    tail = [footer] if footer else []
    if tail and height >= 13:
        tail.insert(0, Text(("-" if plain else "─") * size, "dim"))
    if view.notice and height >= 7:
        tail.insert(0, _fit(view.notice, size, "bold"))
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
        label_width = min(41, max(25, size * 42 // 100, widest + 3)) if wide else size
        detail_width = max(1, size - label_width - (5 if wide else 0))
        detail_limit = 0
        if wide:
            detail = [Text(safe(selected.tag), "bold"), Text()] if selected.tag and not _tag_fits(selected, label_width) else []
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
            detail = _wrap(((selected.summary,) if selected.summary else ()) + selected.details[:1],
                           size - 2, console)
            detail = detail[:min(3, available // 3)] if available >= 4 else []
        reserve = (len(detail) + 1) if detail and not wide else 0
        page_size = max(1, available - reserve)
        start_index = min(max(index - page_size + 1, 0), max(0, len(view.items) - page_size))
        visible = view.items[start_index:start_index + page_size]
        left = [_item(item, label_width, index == start_index + at, plain) for at, item in enumerate(visible)]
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
            wrapped = [_fit(Text("  ") + Text(left) + visible_cursor + Text(field[cursor+1:]), size),
                       Text(), *wrapped]
        scroll_limit = max(0, len(wrapped) - available)
        start = min(view.scroll, scroll_limit)
        body = wrapped[start:start+available]
    if tail and body and len(header) + len(body) + len(tail) < height and height >= 12:
        body.append(Text())  # one line of breathing room, no full-height padding
    lines = [(_fit(Text(" " * margin) + row, width)) for row in (*header, *body[:available], *tail)]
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
                if row >= len(previous) or previous[row] != line:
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
