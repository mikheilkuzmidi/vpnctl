"""The monitor's formatting, both of which used to read as the opposite of true."""

from __future__ import annotations

import subprocess

import pytest

from vpnctl.tui import _SPARKS, _quick_ping, _sparkline


def test_no_history_is_blank():
    assert _sparkline([], width=6) == " " * 6


def test_every_sample_draws_something():
    # The lowest reading used to map to _SPARKS[0], which is a space, so it
    # was invisible. Bars are right aligned, so the samples are at the end.
    line = _sparkline([15.0, 28.0], width=4)
    assert line.strip() == line[-2:], line
    assert " " not in line[-2:], line
    assert line[-1] == _SPARKS[-1], line


def test_a_steady_connection_draws_a_steady_line():
    # Two identical readings used to normalise to an empty string.
    line = _sparkline([30.0, 30.0, 30.0], width=5)
    assert line[-3:] == _SPARKS[len(_SPARKS) // 2] * 3, line
    assert line[:2] == "  ", line


def test_variation_still_spans_the_range():
    line = _sparkline([10.0, 20.0, 30.0], width=3)
    assert line[0] != line[1] != line[2], line
    assert line[2] == _SPARKS[-1], line


def test_sparkline_keeps_the_most_recent_samples():
    line = _sparkline([1.0, 2.0, 3.0, 100.0], width=2)
    assert line == _SPARKS[1] + _SPARKS[-1], line


def test_the_newest_sample_is_at_the_right_edge():
    """A half-filled buffer should read as missing history, not missing news.

    Left aligned, the blank space sat after the most recent reading, so a
    series that gains a sample every thirty seconds looked like the recent
    samples were the ones that had gone.
    """
    line = _sparkline([10.0, 50.0], width=10)
    assert line.startswith(" " * 8), line
    assert line[-1] == _SPARKS[-1], line


def test_the_visible_window_is_scaled_to_itself():
    """A spike that has scrolled off must not flatten what is still on screen.

    min and max were taken over every stored sample and then only the last
    few were drawn, so one old outlier compressed the whole visible range
    into a single level.
    """
    # An old spike, then a range that should still be plotted in full.
    values = [1000.0] + [10.0, 20.0, 30.0]
    line = _sparkline(values, width=3)
    assert line[0] == _SPARKS[1], line
    assert line[-1] == _SPARKS[-1], line
    assert len(set(line)) == 3, line


@pytest.mark.parametrize("summary,deviation", [
    ("round-trip min/avg/max/stddev = 8.1/9.0/10.2/0.7 ms", 0.7),
    ("rtt min/avg/max/mdev = 8.1/9.0/10.2/0.381 ms", 0.381),
])
def test_monitor_reports_ping_mean_and_its_own_deviation(monkeypatch, summary, deviation):
    output = "4 packets transmitted, 3 packets received, 25.0% packet loss\n" + summary
    monkeypatch.setattr("vpnctl.tui.subprocess.run",
                        lambda *a, **k: subprocess.CompletedProcess(a, 0, output, ""))
    assert _quick_ping() == (9.0, deviation, 25.0)


@pytest.mark.parametrize("failure", [FileNotFoundError, OSError, subprocess.TimeoutExpired])
def test_monitor_missing_ping_result_is_unavailable(monkeypatch, failure):
    def fail(*_args, **_kwargs):
        if failure is subprocess.TimeoutExpired:
            raise failure("ping", 8)
        raise failure()
    monkeypatch.setattr("vpnctl.tui.subprocess.run", fail)
    assert _quick_ping() == (None, None, None)


def test_monitor_observed_all_packets_lost_differs_from_unavailable(monkeypatch):
    monkeypatch.setattr("vpnctl.tui.subprocess.run", lambda *a, **k: subprocess.CompletedProcess(
        a, 1, "4 packets transmitted, 0 packets received, 100.0% packet loss\n", "",
    ))
    assert _quick_ping() == (None, None, 100.0)
