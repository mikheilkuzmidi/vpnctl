"""Sampling and history helpers for the terminal's live monitor."""

from __future__ import annotations

import os
import subprocess

from vpnctl.probe import _parse_loss, _parse_summary

_SPARKS = " ▁▂▃▄▅▆▇█"


def _sparkline(values: list[float], width: int = 24) -> str:
    """Render the most recent values as bars, scaled to their own range.

    A sample never renders as a blank. Scaling min to the first character of
    _SPARKS, which is a space, meant the lowest reading in the window was
    invisible and a steady connection drew nothing at all: two readings of
    15ms and 28ms showed one bar, and two identical readings showed none.
    So the bars start at _SPARKS[1], and a range too narrow to plot reads as
    a steady mid-height line rather than a flat line at the bottom. The
    absolute numbers are on the row underneath either way.

    Two things about which samples are drawn, and where.

    The window is taken before the scaling, not after. Taking min and max
    over every stored value and then drawing only the last few meant the
    visible bars were scaled against readings that had scrolled off, so a
    spike ten minutes ago flattened everything still on screen.

    And the bars are right aligned, so the newest sample is always at the
    right edge and a half-filled buffer reads as "not enough history yet".
    Left aligned, the blank space sat after the newest reading, which reads
    as the recent samples being the missing ones. That matters most for the
    download series, which gains one sample every thirty seconds.
    """
    if not values:
        return " " * width
    window = list(values)[-width:]
    lo, hi = min(window), max(window)
    levels = len(_SPARKS) - 1  # index 0 is the blank, reserved for no data
    if hi - lo < max(hi, 1.0) * 0.02:
        return (_SPARKS[levels // 2] * len(window)).rjust(width)
    span = hi - lo
    chars = [
        _SPARKS[1 + round((v - lo) / span * (levels - 1))] for v in window
    ]
    return "".join(chars).rjust(width)


def _quick_ping() -> tuple[float | None, float | None, float | None]:
    """Return average RTT, standard deviation, and observed ICMP loss."""
    try:
        result = subprocess.run(
            ["ping", "-n", "-q", "-c", "4", "1.1.1.1"],
            capture_output=True, text=True, timeout=8, check=False,
            env={**os.environ, "LC_ALL": "C"},
        )
    except (OSError, subprocess.TimeoutExpired):
        return None, None, None
    average, jitter = _parse_summary(result.stdout)
    return average, jitter, _parse_loss(result.stdout)


def run_tui() -> None:
    """Open the monitor for callers of the original Python entry point."""
    import click
    from vpnctl.cli import main
    from vpnctl.tui_app import run_app

    with click.Context(main) as context:
        run_app(context, "monitor")
