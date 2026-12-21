import os
import pty
import select
import termios
from time import monotonic
from unittest.mock import patch

import pytest
from rich.cells import cell_len

from vpnctl.tui_screen import Item, Key, Keys, Terminal, View, layout
from vpnctl.warp_client import MODES


DIMS = ((120, 36), (100, 30), (80, 24), (60, 18), (45, 12), (30, 8), (20, 6), (10, 3))
VIEWS = [
    View("Connection", "Connected", "Cloudflare WARP / Traffic and DNS (UDP) / MASQUE",
         items=[Item("Disconnect WARP...", "Started in Cloudflare WARP."),
                Item("Network Inspector"), Item("Live monitor")]),
    View("WARP mode", "Disconnected", "Next / Traffic and DNS (HTTPS)",
         items=[Item(mode.name, mode.scope, "Active / Next" if mode.id == "warp+doh" else "")
                for mode in MODES.values()], selected=3),
    View("Network Inspector", "Connected", items=[Item("宽" * 20, "👨\u200d💻" * 40, "Observed",
                                                       ("Long detail " * 30,)) for _ in range(30)],
         selected=27, tabs=("Overview", "Interfaces", "DNS and proxy", "Tests", "Comparison", "Actions"), tab=2),
    View("Network Inspector / Route details", "Connected", body=("文字" * 100,) * 30, scroll=10),
    View("Import WireGuard profile", "Disconnected", body=("Enter the path to a local file.",),
         field_text="/" + "图" * 100 + ".conf", field_cursor=100),
    View("Disconnect WARP", "Connected", items=[Item("Cancel", "Traffic uses the available routes."),
                                               Item("Disconnect WARP", "Traffic uses the available routes.")]),
]


@pytest.mark.parametrize(("columns", "height"), DIMS)
@pytest.mark.parametrize("template", VIEWS)
def test_each_view_fits_physical_terminal_bounds(columns, height, template):
    view = View(**{**template.__dict__, "keys": (("Enter", "select"), ("Esc", "back"), ("?", "help"), ("q", "quit"))})
    frame = layout(view, columns, height)
    assert 0 < len(frame.lines) <= height
    assert all(cell_len(line.plain) < columns for line in frame.lines)
    assert frame.page_size >= 1 and frame.scroll_limit >= 0


@pytest.mark.parametrize("columns", [60, 80, 100, 120])
def test_all_seven_exact_mode_names_fit_on_the_mode_page(columns):
    frame = layout(VIEWS[1], columns, 18)
    output = "\n".join(line.plain for line in frame.lines)
    assert all(mode.name in output for mode in MODES.values())


def test_terminal_data_cannot_smuggle_control_sequences():
    frame = layout(View("test\x1b[2J", "con\x07nected",
                        items=[Item("network\x1b[H", "abc\nxyz\t中", "\x1b]52;command")]), 80, 24)
    output = "\n".join(line.plain for line in frame.lines)
    assert "\x1b" not in output and "\a" not in output
    assert "abc xyz 中" in output


def test_focused_row_has_an_accent_marker_or_text_in_plain_terminals():
    view = View("Connection", items=[Item("Connect"), Item("Setup")])
    lines = layout(view, 80, 24).lines
    focused = next(line for line in lines if line.plain.lstrip().startswith(">"))
    assert focused.plain.lstrip().startswith("> Connect")
    assert any("bold" in str(span.style) for span in focused.spans)
    assert not any("reverse" in str(span.style) for line in lines for span in line.spans)
    assert any(line.plain.lstrip().startswith("* Connect") for line in layout(view, 80, 24, plain=True).lines)


def test_key_sequences_and_resize_timeout_esc():
    keys = Keys()
    keys.feed(b"\x1b[")
    assert not keys.ready
    keys.feed(b"B\x1bOH\x1b[6~\x1b[Z\x1b")
    assert list(keys.ready) == [Key("down"), Key("home"), Key("pagedown"), Key("backtab")]
    keys.feed(b"", flush=True)
    assert keys.ready[-1] == Key("escape")


def test_bracketed_paste_consumes_control_sequences_and_enter():
    keys = Keys()
    keys.feed(b"\x1b[200~y\r\x1b[B\x1b[")
    assert not keys.ready
    keys.feed(b"201~q")
    assert list(keys.ready) == [Key("paste", "y\r\x1b[B"), Key("text", "q")]


def test_utf8_can_be_split_across_reads():
    keys = Keys()
    value = "界".encode()
    keys.feed(value[:1])
    assert not keys.ready
    keys.feed(value[1:])
    assert keys.ready.pop() == Key("text", "界")


@pytest.mark.parametrize("exit_with_error", [False, True])
def test_canvas_rewrites_changed_rows_and_restores_cursor_and_termios(monkeypatch, exit_with_error):
    monkeypatch.setenv("TERM", "xterm-256color")
    monkeypatch.setenv("NO_COLOR", "1")
    root, slave = pty.openpty()
    before = termios.tcgetattr(slave)
    os.set_blocking(root, False)

    def read_until(*markers):
        output = bytearray()
        deadline = monotonic() + 1
        while not all(marker in output for marker in markers):
            readable, _, _ = select.select([root], [], [], max(0, deadline - monotonic()))
            assert readable, f"Expected {markers!r} in terminal output {output!r}"
            output.extend(os.read(root, 32768))
        return output

    with os.fdopen(os.dup(slave)) as reader, os.fdopen(os.dup(slave), "w") as writer:
        def session():
            with Terminal(reader, writer) as screen:
                assert not termios.tcgetattr(slave)[3] & termios.ECHO
                frame = layout(VIEWS[0], 80, 24)
                screen.show(frame, (80, 24))
                first = read_until(b"\x1b[?25l", b"\x1b[?1049h", b"Connected")
                assert b"\x1b[30m" not in first and b"\x1b[32m" not in first
                with patch.object(screen, "_write", wraps=screen._write) as write:
                    screen.show(frame, (80, 24))
                    write.assert_not_called()
                screen.show(layout(VIEWS[0], 46, 8), (46, 8))
                read_until(b"\x1b[2J")
                if exit_with_error:
                    raise RuntimeError("simulate a failed provider")
        if exit_with_error:
            with pytest.raises(RuntimeError):
                session()
        else:
            session()
        read_until(b"\x1b[?2004l", b"\x1b[?1049l", b"\x1b[?25h")
        after = termios.tcgetattr(slave)
        # Darwin marks pending input internally when it restores canonical mode.
        pending = getattr(termios, "PENDIN", 0)
        before[3] &= ~pending
        after[3] &= ~pending
        assert after == before
    os.close(root)
    os.close(slave)


def test_dumb_terminal_fallback_prints_without_ansi_controls(monkeypatch):
    monkeypatch.setenv("TERM", "dumb")
    root, slave = pty.openpty()
    with os.fdopen(os.dup(slave)) as reader, os.fdopen(os.dup(slave), "w") as writer:
        with Terminal(reader, writer) as screen:
            screen.show(layout(VIEWS[0], 60, 18, plain=True), (60, 18))
        data = os.read(root, 32768)
    os.close(root)
    os.close(slave)
    assert b"\x1b" not in data and b"* Disconnect WARP..." in data
