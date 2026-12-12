"""Observe an active provider, and benchmark only with explicit application."""

from __future__ import annotations

import signal
import time

from vpnctl.config import Config
from vpnctl.providers.base import ProviderStatus
from vpnctl.selector import (
    BenchmarkError, build_providers, control_provider_ids, load_results,
    pick_winner, run_benchmark, save_results, should_switch,
)
from vpnctl.warp_client import MODES, WarpClient


def run_watch(cfg: Config, *, apply: bool = False, log_cb=None) -> None:
    """Reads and probes the connected path. Cross-provider rounds require --apply."""
    log = log_cb or (lambda _: None)
    providers = build_providers(cfg)
    warp = WarpClient()
    if not providers:
        log("No providers enabled.")
        return
    policy = cfg.policy
    last_probe = last_bench = float("-inf")
    pending = ""
    consecutive = 0
    stopped = False

    def stop(_signum, _frame):
        nonlocal stopped
        stopped = True

    previous = signal.signal(signal.SIGTERM, stop)
    log("Watch started. " + ("Active benchmarking enabled." if apply else "Observing the current path and saved results."))
    try:
        while not stopped:
            now = time.monotonic()
            due = apply and now - last_bench >= policy.benchmark_interval_minutes * 60
            if due or now - last_probe >= policy.probe_interval_minutes * 60:
                last_probe = now
                official = warp.snapshot()
                if official.status in ("connected", "connecting", "disconnecting"):
                    scope = MODES.get(official.mode)
                    log(f"Cloudflare WARP reports {official.status}" +
                        (f" in {scope.name} mode." if scope else "."))
                    if due:
                        log("Active benchmark deferred while the installed WARP client is in use.")
                        last_bench = now
                    pending, consecutive = "", 0
                else:
                    active = next((p for p in providers if not p.is_control
                                   and p.status() == ProviderStatus.CONNECTED), None)
                    results = load_results()
                    if due:
                        last_bench = now
                        try:
                            results = run_benchmark(providers, status_cb=log)
                            save_results(results)
                        except BenchmarkError as error:
                            log(str(error))
                            pending, consecutive = "", 0
                            time.sleep(5)
                            continue
                    winner = pick_winner(results, controls=control_provider_ids(providers))
                    if active is None:
                        log("No enabled provider reports an active connection.")
                    else:
                        observed = active.probe()
                        log(f"[probe] {observed}")
                        if winner and observed.ok and winner.provider_id != active.provider_id and should_switch(
                            observed, winner, policy.min_rtt_improvement_ms, policy.min_score_improvement_pct,
                        ):
                            if not apply:
                                log(f"Saved measurements suggest {winner.provider_id}. Run a fresh benchmark to confirm.")
                            elif due:
                                consecutive = consecutive + 1 if pending == winner.provider_id else 1
                                pending = winner.provider_id
                                if consecutive >= policy.consecutive_rounds_to_act:
                                    candidate = next((p for p in providers if p.provider_id == pending), None)
                                    if candidate is not None:
                                        _switch(active, candidate, log)
                                    pending, consecutive = "", 0
                        elif due:
                            pending, consecutive = "", 0
            time.sleep(5)
    except KeyboardInterrupt:
        pass
    finally:
        signal.signal(signal.SIGTERM, previous)
    log("Watch stopped.")


def _switch(active, candidate, log) -> None:
    try:
        active.disconnect()
    except Exception:
        log(f"{active.provider_id} could not be disconnected. Switch canceled.")
        return
    if active.status() != ProviderStatus.DISCONNECTED:
        log(f"{active.provider_id} did not confirm disconnection. Switch canceled.")
        return
    try:
        candidate.connect()
        if candidate.status() != ProviderStatus.CONNECTED:
            raise RuntimeError("Unconfirmed connection")
        log(f"Switched to {candidate.provider_id}.")
    except Exception:
        try:
            candidate.disconnect()
            if candidate.status() != ProviderStatus.DISCONNECTED:
                raise RuntimeError("Unconfirmed disconnection")
            active.connect()
            if active.status() != ProviderStatus.CONNECTED:
                raise RuntimeError("Unconfirmed restoration")
            log(f"Switch failed. Restored {active.provider_id}.")
        except Exception:
            log("Switch failed. Previous connection could not be confirmed.")
