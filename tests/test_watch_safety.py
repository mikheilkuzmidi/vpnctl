from types import SimpleNamespace

import pytest

from vpnctl import selector, watch
from vpnctl.config import Config
from vpnctl.providers.base import ProbeResult, ProviderStatus


class Provider:
    is_control = False

    def __init__(self, name, connected=False, failing=False):
        self.provider_id = name
        self.connected = connected
        self.calls = []
        self.failing = failing

    def status(self):
        return ProviderStatus.CONNECTED if self.connected else ProviderStatus.DISCONNECTED

    def connect(self):
        self.calls.append("connect")
        self.connected = True
        if self.failing:
            raise RuntimeError("The interface came up without a confirmed link.")

    def disconnect(self):
        self.calls.append("disconnect")
        self.connected = False

    def probe(self, on_progress=None):
        self.calls.append("probe")
        return ProbeResult(self.provider_id, 6, 1, 0, 12, score=10)


@pytest.mark.parametrize("connected", [True, False])
def test_observe_watch_never_benchmarks_or_mutates(monkeypatch, connected):
    active, other = Provider("active", connected), Provider("other")
    monkeypatch.setattr(watch, "build_providers", lambda cfg: [active, other])
    monkeypatch.setattr(watch, "WarpClient", lambda: SimpleNamespace(snapshot=lambda: SimpleNamespace(status="missing")))
    monkeypatch.setattr(watch, "load_results", lambda: [ProbeResult("other", 1, 1, 0, 12, score=50)])
    def unexpected(*args, **kwargs):
        raise AssertionError("Observe mode called benchmark")
    monkeypatch.setattr(watch, "run_benchmark", unexpected)
    def stop(seconds):
        raise KeyboardInterrupt
    monkeypatch.setattr(watch.time, "sleep", stop)
    watch.run_watch(Config(), apply=False)
    assert active.calls == (["probe"] if connected else [])
    assert other.calls == []


def test_benchmark_restores_previous_provider_after_failed_candidate(monkeypatch):
    old = Provider("original", connected=True)
    winner = Provider("faster")
    broken = Provider("broken", failing=True)
    monkeypatch.setattr(selector, "WarpClient", lambda: SimpleNamespace(
        snapshot=lambda: SimpleNamespace(status="missing", locked=False)
    ))
    results = selector.run_benchmark([old, winner, broken])
    assert old.connected and not winner.connected and not broken.connected
    assert old.calls == ["disconnect", "connect", "probe", "disconnect", "connect"]
    assert next(row for row in results if row.provider_id == "broken").error


def test_benchmark_refuses_to_interrupt_official_client(monkeypatch):
    previous = Provider("active", connected=True)
    monkeypatch.setattr(selector, "WarpClient", lambda: SimpleNamespace(
        snapshot=lambda: SimpleNamespace(status="connected")
    ))
    with pytest.raises(selector.BenchmarkError, match="official WARP"):
        selector.run_benchmark([previous])
    assert previous.calls == []
