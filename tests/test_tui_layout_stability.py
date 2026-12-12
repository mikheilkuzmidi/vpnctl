"""Layout guarantees: nothing on screen moves except the content itself."""

import pytest

from vpnctl.tui_screen import Item, View, layout, tone_of

KEYS = (("Up/Dn", "move"), ("Enter", "select"), ("Esc", "back"), ("r", "refresh"), ("?", "help"), ("q", "quit"))
PAGES = [
    View("Connection", "Connected", "Cloudflare WARP  ·  MASQUE", items=[Item("Connect"), Item("WARP mode")], keys=KEYS),
    View("WARP mode", "Connected", "Cloudflare WARP", subtitle="Active now: UDP.",
         items=[Item(f"Mode {n}", "A scope sentence that wraps across the narrow detail pane." * 2) for n in range(7)],
         keys=KEYS),
    View("Keyboard help", "Connected", body=("one", "two"), keys=KEYS),
    View("Network Inspector", "Connected", tabs=("Overview", "Tests"), items=[Item("Row", tag="Observed")], keys=KEYS),
]


@pytest.mark.parametrize("columns, rows", [(60, 16), (80, 24), (120, 36)])
def test_footer_stays_on_the_same_row_on_every_page(columns, rows):
    positions = set()
    for view in PAGES:
        for notice in ("", "Selected Local proxy for the next WARP connection."):
            view.notice = notice
            lines = [line.plain for line in layout(view, columns, rows).lines]
            assert len(lines) == rows
            positions.add(next(i for i, line in enumerate(lines) if "quit" in line))
    assert positions == {rows - 1}


def test_overflowing_list_states_its_position():
    view = View("Long", items=[Item(f"Item {n}") for n in range(40)], selected=25, keys=KEYS)
    plain = [line.plain for line in layout(view, 80, 20).lines]
    assert any("of 40" in line for line in plain)
    assert any("Item 25" in line for line in plain)


def test_narrow_detail_never_shows_half_a_paragraph():
    view = PAGES[1]
    for rows in (16, 18, 20, 22):
        plain = "\n".join(line.plain for line in layout(view, 60, rows).lines)
        text = "A scope sentence that wraps across the narrow detail pane."
        if "A scope sentence" in plain:
            assert plain.count("pane.") == 2, "the whole paragraph or none of it"


def test_hints_drop_whole_pairs_never_labels():
    view = PAGES[0]
    for columns in (30, 40, 50, 64, 100):
        footer = layout(view, columns, 20).lines[-1].plain.split("   ")
        for pair in footer:
            assert pair.strip() == "" or " " in pair.strip(), f"a key without its label at {columns}: {pair!r}"
        assert any("quit" in pair for pair in footer)


def test_status_and_tags_are_coloured_by_meaning():
    view = View("Connection", "Connected", status_tone="ok", items=[Item("WARP", tag="Active · next")], keys=KEYS)
    lines = layout(view, 100, 24).lines
    assert any("green" in str(span.style) for span in lines[0].spans)
    row = next(line for line in lines if "WARP" in line.plain and "Active" in line.plain)
    assert any("green" in str(span.style) for span in row.spans)
    assert tone_of("Failed") == "error" and tone_of("Needs profile") == "warn" and tone_of("Next") == "accent"
    assert tone_of("Unavailable") == "muted"


def test_connection_path_on_the_home_page():
    view = View("Connection", "Connected", path=("connected", "Cloudflare WARP"), keys=KEYS)
    plain = [line.plain for line in layout(view, 100, 24).lines]
    assert any(line.strip().startswith("Mac") and "Internet" in line and "──" in line for line in plain)
    broken = View("Connection", "Disconnected", path=("disconnected", "Cloudflare WARP"), keys=KEYS)
    line = next(l.plain for l in layout(broken, 100, 24).lines if "Internet" in l.plain)
    assert "─  ─" in line, "a disconnected route is drawn broken"
    assert not any("Internet" in l.plain for l in layout(view, 100, 24, plain=True).lines)


def test_mode_tags_fit_beside_the_titles_on_a_wide_terminal():
    items = [Item("Traffic and DNS (HTTPS)"), Item("Traffic and DNS (UDP)", tag="Active · next")]
    plain = [line.plain for line in layout(View("WARP mode", items=items, keys=KEYS), 100, 24).lines]
    assert any("Traffic and DNS (UDP)" in line and "Active · next" in line.split("│")[0] for line in plain)
