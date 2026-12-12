"""Provider registry, benchmark orchestration, and selection logic.

build_providers()  - instantiate adapters from a loaded Config
run_benchmark()    - connect each enabled provider, probe, disconnect, rank
pick_winner()      - return the top-scored ProbeResult
should_switch()    - policy check: is a candidate meaningfully better?
save_results() / load_results() - persist last benchmark to TOML
"""

from __future__ import annotations

import tomllib
from typing import Optional

from vpnctl.config import Config, results_path
from vpnctl.transports import WstunnelSettings, build_transport
from vpnctl.providers.base import ProbeResult, ProviderAdapter, ProviderStatus
from vpnctl.providers.direct import PROVIDER_ID as DIRECT_PROVIDER_ID, DirectAdapter
from vpnctl.providers.riseup import RiseupAdapter
from vpnctl.providers.warp_masque import WarpMasqueAdapter
from vpnctl.providers.warp_wireguard import WarpWireguardAdapter
from vpnctl.providers.wg_custom import WgCustomAdapter
from vpnctl.toml_utils import dumps as toml_dumps
from vpnctl.warp_client import WarpClient


def build_providers(cfg: Config) -> list[ProviderAdapter]:
    """Return the list of enabled provider adapters."""
    excludes = cfg.split_tunnel.excludes if cfg.split_tunnel.enabled else []
    # One transport, shared by the WireGuard providers: it describes the
    # network this machine is on, not the server it is dialling.
    transport_settings = WstunnelSettings(
        server=cfg.transport.server,
        local_port=cfg.transport.local_port,
        sni=cfg.transport.sni,
        path_prefix=cfg.transport.path_prefix,
        credentials=cfg.transport.credentials,
        verify_certificate=cfg.transport.verify_certificate,
    )
    providers: list[ProviderAdapter] = []
    # A provider that cannot work on this OS is skipped rather than built:
    # it would otherwise be benchmarked, fail, and be reported as a fault.
    if cfg.warp_masque.enabled and WarpMasqueAdapter.supported():
        providers.append(WarpMasqueAdapter(excludes=excludes))
    if cfg.warp_wireguard.enabled:
        providers.append(
            WarpWireguardAdapter(
                excludes=excludes,
                transport=build_transport(cfg.transport.kind, transport_settings),
            )
        )
    if cfg.wg_custom.enabled:
        providers.append(
            WgCustomAdapter(
                endpoint=cfg.wg_custom.endpoint,
                public_key=cfg.wg_custom.public_key,
                interface=cfg.wg_custom.interface,
                key_file=cfg.wg_custom.key_file,
                address=cfg.wg_custom.address,
                dns=cfg.wg_custom.dns,
                allowed_ips=cfg.wg_custom.allowed_ips,
                preshared_key_file=cfg.wg_custom.preshared_key_file,
                keepalive=cfg.wg_custom.keepalive,
                mtu=cfg.wg_custom.mtu,
                excludes=excludes,
                transport=build_transport(cfg.transport.kind, transport_settings),
            )
        )
    if cfg.riseup.enabled:
        providers.append(
            RiseupAdapter(
                cfg.riseup.provider,
                location=cfg.riseup.location,
                protocol=cfg.riseup.protocol,
                port=cfg.riseup.port,
            )
        )
    if cfg.direct.enabled:
        providers.append(DirectAdapter())
    return providers


class BenchmarkError(RuntimeError):
    """A comparison could not safely continue or restore its starting state."""


def run_benchmark(
    providers: list[ProviderAdapter],
    *,
    status_cb=None,
) -> list[ProbeResult]:
    """Benchmark one provider at a time and restore the starting connection."""
    log = status_cb or (lambda _: None)
    official = WarpClient().snapshot()
    if official.status not in ("missing", "disconnected"):
        raise BenchmarkError("Check the official WARP client and disconnect it before benchmarking.")
    if official.locked:
        raise BenchmarkError("Cloudflare policy locks connection controls.")
    candidates = [p for p in providers if not isinstance(p, WarpMasqueAdapter)]
    if len(candidates) != len(providers):
        log("Official WARP is measured through connection diagnostics.")
    states = [(p, p.status()) for p in candidates if not p.is_control]
    if any(state in (ProviderStatus.CONNECTING, ProviderStatus.ERROR) for _, state in states):
        raise BenchmarkError("Wait for the current connection operation before benchmarking.")
    original = [p for p, state in states if state == ProviderStatus.CONNECTED]
    if len(original) > 1:
        raise BenchmarkError("Disconnect overlapping providers before benchmarking.")
    restore = original[0] if original else None
    can_restore = True
    results: list[ProbeResult] = []
    try:
        if restore is not None:
            restore.disconnect()
            if restore.status() != ProviderStatus.DISCONNECTED:
                raise BenchmarkError("The original provider did not confirm disconnection.")
        for adapter in candidates:
            pid = adapter.provider_id
            log(f"[{pid}] connecting…")
            try:
                adapter.connect()
                if not adapter.is_control and adapter.status() != ProviderStatus.CONNECTED:
                    raise RuntimeError("The provider did not confirm connection.")
                result = adapter.probe(lambda phase: log(f"[{pid}] {phase}"))
            except Exception:
                result = ProbeResult(pid, 9999.0, 9999.0, 100.0, 0.0,
                                     error="Connect or probe failed.")
            finally:
                if not adapter.is_control:
                    can_restore = False
                    try:
                        adapter.disconnect()
                        can_restore = adapter.status() == ProviderStatus.DISCONNECTED
                    except Exception:
                        pass
                    if not can_restore:
                        raise BenchmarkError(
                            f"{pid} did not confirm cleanup. Check the current connection before continuing."
                        )
            results.append(result)
            log(f"[{pid}] {result}")
    finally:
        if restore is not None and can_restore and restore.status() != ProviderStatus.CONNECTED:
            try:
                restore.connect()
                if restore.status() != ProviderStatus.CONNECTED:
                    raise RuntimeError("Unconfirmed restoration")
                log(f"Restored {restore.provider_id}.")
            except Exception:
                raise BenchmarkError(
                    f"Benchmark ended. The original connection ({restore.provider_id}) could not be confirmed."
                ) from None
    return sorted(results, key=lambda result: result.score, reverse=True)


def control_provider_ids(providers: Optional[list[ProviderAdapter]] = None) -> set[str]:
    """The provider ids that measure rather than protect.

    Taken from the adapters when they are to hand, and from a default
    otherwise, so a caller that only has saved results still excludes them.
    """
    if providers is not None:
        return {p.provider_id for p in providers if p.is_control}
    return {DIRECT_PROVIDER_ID}


def pick_winner(
    results: list[ProbeResult],
    *,
    controls: Optional[set[str]] = None,
) -> Optional[ProbeResult]:
    """Return the highest-scoring successful tunnel, or None.

    Control rows are excluded. "direct" is the unprotected connection and is
    usually the fastest row in the table, having no encryption or extra hop
    to pay for, so ranking by score alone hands the win to the one option
    that provides no protection: connect would then report success while
    leaving the machine exactly as exposed as before.
    """
    excluded = control_provider_ids() if controls is None else controls
    ranked = sorted(
        (r for r in results if r.ok and r.provider_id not in excluded),
        key=lambda r: r.score,
        reverse=True,
    )
    return ranked[0] if ranked else None


def should_switch(
    current: ProbeResult,
    candidate: ProbeResult,
    min_rtt_improvement_ms: float,
    min_score_improvement_pct: float,
) -> bool:
    """Return True if candidate is materially better than current."""
    rtt_gain = current.median_rtt_ms - candidate.median_rtt_ms
    if current.score > 0:
        score_gain_pct = (candidate.score - current.score) / current.score * 100
    else:
        score_gain_pct = 100.0

    # A candidate has to be better overall, not merely quicker. Or-ing these
    # meant a provider the tool's own scoring rated three times worse, on
    # jitter, loss and throughput, was switched to because its median RTT
    # happened to be lower.
    if candidate.score < current.score:
        return False
    return (
        rtt_gain >= min_rtt_improvement_ms
        or score_gain_pct >= min_score_improvement_pct
    )


def save_results(results: list[ProbeResult]) -> None:
    """Persist benchmark results to ~/.config/vpnctl/last_benchmark.toml."""
    path = results_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {
        "results": [
            {
                "provider_id": r.provider_id,
                "median_rtt_ms": r.median_rtt_ms,
                "jitter_ms": r.jitter_ms,
                "loss_pct": r.loss_pct,
                "throughput_mbps": r.throughput_mbps,
                "score": r.score,
                "error": r.error or "",
            }
            for r in results
        ]
    }
    path.write_text(toml_dumps(data))


def load_results() -> list[ProbeResult]:
    """Load last benchmark results from disk.  Returns [] if absent."""
    path = results_path()
    if not path.exists():
        return []
    try:
        raw = tomllib.loads(path.read_text())
        out = []
        for entry in raw.get("results", []):
            out.append(
                ProbeResult(
                    provider_id=entry["provider_id"],
                    median_rtt_ms=float(entry["median_rtt_ms"]),
                    jitter_ms=float(entry["jitter_ms"]),
                    loss_pct=float(entry["loss_pct"]),
                    throughput_mbps=float(entry["throughput_mbps"]),
                    score=float(entry["score"]),
                    error=entry.get("error") or None,
                )
            )
        return out
    except Exception:
        return []
