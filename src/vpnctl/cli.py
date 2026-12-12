"""vpnctl CLI - entry-point for all user-facing commands.

Commands:
  doctor      Pre-flight dependency check for all enabled providers.
  benchmark   Connect each provider, measure quality, rank, save results.
  connect     Connect the top-ranked (or a named) provider.
  status      Show current tunnel state and last benchmark results.
  watch       Periodic background loop: probe + benchmark + policy.
  disconnect  Tear down whatever tunnel is active.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Optional

import click
from rich import box
from rich.console import Console
from rich.table import Table
from rich.text import Text

from vpnctl.bootstrap import bootstrap_wireguard_vps
from vpnctl.tailscale_bootstrap import bootstrap_tailscale_exit_node
from vpnctl import menu, render
from vpnctl.config import config_path, configure_transport, load_config
from vpnctl.inspector import inspect_network
from vpnctl.controls import ControlError, Controls
from vpnctl.profile import ProfileError, import_profile
from vpnctl.providers.warp_masque import WarpMasqueAdapter
from vpnctl.warp_client import MODES

from vpnctl.docker_smoke import (
    SANDBOXABLE,
    NoHandshake,
    NotConfigured,
    run_docker_smoke,
)
from vpnctl.providers.base import ProviderAdapter, ProviderStatus
from vpnctl.selector import (
    BenchmarkError, build_providers,
    load_results,
    control_provider_ids,
    pick_winner,
    run_benchmark,
    save_results,
)
from vpnctl.bypass import BypassError, run_bypass_test
from vpnctl.netcheck import run_checks
from vpnctl.split_tunnel import list_warp_excludes, public_excludes
from vpnctl.toml_utils import dumps as toml_dumps
from vpnctl.watch import run_watch

console = render.console()
err_console = render.error_console()


def _fmt_metric(value, unit: str, decimals: int = 1) -> str:
    """One way of printing a measurement, shared by connect and status."""
    if value is None:
        return "[absent]-[/absent]"
    return f"[ok]{value:.{decimals}f}[/ok] [muted]{unit}[/muted]"


def _status_badge(s: ProviderStatus) -> str:
    mapping = {
        ProviderStatus.CONNECTED: "[ok]connected[/ok]",
        ProviderStatus.DISCONNECTED: "[muted]disconnected[/muted]",
        ProviderStatus.CONNECTING: "[warn]connecting…[/warn]",
        ProviderStatus.ERROR: "[bad]error[/bad]",
        ProviderStatus.UNKNOWN: "[muted]unknown[/muted]",
    }
    return mapping.get(s, str(s))


@click.group(invoke_without_command=True)
@click.version_option(package_name="vpnctl")
@click.pass_context
def main(ctx: click.Context) -> None:
    """VPN connection controls and diagnostics for macOS and Linux.

    Run with no arguments for the menu; every action is also a subcommand, so
    scripts and the menu drive exactly the same code.
    """
    if ctx.invoked_subcommand is None:
        ctx.exit(run_menu(ctx))


def _action(enable: bool, provider: str | None, mode: str | None = None) -> None:
    controls = Controls()
    try:
        if enable:
            controls.on(provider=provider, mode=mode)
        else:
            controls.off(provider=provider)
    except (ControlError, OSError) as error:
        raise click.ClickException(str(error)) from None
    _print_connection(controls.snapshot())


def _print_connection(value: dict) -> None:
    warp = value["warp"]
    mode = MODES.get(warp["mode"])
    rows = [
        ("Cloudflare WARP", warp["status"]),
        ("WARP mode", mode.name if mode else "Unavailable"),
        ("Tunnel protocol", warp["protocol"] or "Unavailable"),
        ("WireGuard profile", value["wireguard"]["state"]),
    ]
    if mode:
        rows.append(("Mode scope", mode.scope))
    if warp["message"]:
        rows.append(("WARP", warp["message"]))
    render.rows(console, rows)


@main.command()
@click.option("--provider", type=click.Choice(["warp", "wireguard"]))
@click.option("--mode", "warp_mode", type=click.Choice(list(MODES)))
def on(provider, warp_mode) -> None:
    """Connect the selected provider and confirm its reported state."""
    _action(True, provider, warp_mode)


def _confirm_external_warp(controls: Controls) -> bool:
    if not sys.stdin.isatty():
        raise ControlError("Confirm the external WARP disconnect from an interactive terminal.")
    confirmation = controls.preview_external_warp()
    if not click.confirm(
        f"Disconnect Cloudflare WARP ({confirmation.summary})? Traffic will use the available system routes.",
        default=False, err=True,
    ):
        return False
    controls.disconnect_external_warp(confirmation)
    return True


@main.command()
@click.option("--provider", type=click.Choice(["warp", "wireguard"]))
@click.option("--external", is_flag=True, help="Ask before disconnecting a personal WARP session started outside vpnctl.")
def off(provider, external=False) -> None:
    """Disconnect a vpnctl session or explicitly confirm an external WARP disconnect."""
    if not external:
        _action(False, provider)
        return
    if provider == "wireguard":
        raise click.UsageError("--external applies only to Cloudflare WARP.")
    controls = Controls()
    try:
        if _confirm_external_warp(controls):
            _print_connection(controls.snapshot())
        else:
            click.echo("WARP disconnect canceled.")
    except (ControlError, OSError) as error:
        raise click.ClickException(str(error)) from None


@main.command()
@click.argument("value", required=False, type=click.Choice(list(MODES)))
@click.option("--apply", "apply_now", is_flag=True, help="Apply to a WARP session managed by vpnctl.")
@click.option("--pick", is_flag=True, hidden=True)
@click.pass_context
def mode(ctx, value, apply_now, pick=False) -> None:
    """Show the seven WARP modes or set the next connection's mode."""
    if pick:
        ctx.exit(_run_terminal(ctx, "mode"))
    controls = Controls()
    try:
        if value is None:
            if apply_now:
                raise ControlError("Choose a mode to apply.")
            value = controls.snapshot()
            render.rows(console, [
                (item["id"], f"{item['name']} | {item['scope']}" +
                 ("" if item["supported"] else " Unavailable in this client."))
                for item in value["modes"]
            ])
            click.echo(f"Selected mode: {value['selected_mode'] or 'Unavailable'}")
        elif apply_now:
            snapshot = controls.snapshot()
            if not snapshot["warp"]["owned"] or snapshot["warp"]["status"] != "connected":
                raise ControlError("Connect WARP in vpnctl before applying an active mode change.")
            _action(True, "warp", value)
        else:
            controls.choose(mode=value)
            click.echo(f"Selected {MODES[value].name} for the next connection.")
    except (ControlError, OSError) as error:
        raise click.ClickException(str(error)) from None


@main.command()
@click.argument("provider", required=False, type=click.Choice(["warp", "wireguard"]))
@click.option("--pick", is_flag=True, hidden=True)
@click.pass_context
def select(ctx, provider, pick=False) -> None:
    """Show or select the provider for vpnctl on."""
    if pick:
        ctx.exit(_run_terminal(ctx, "providers"))
    controls = Controls()
    try:
        if provider:
            controls.choose(provider=provider)
        click.echo(controls.preferences()["provider"])
    except (ControlError, OSError) as error:
        raise click.ClickException(str(error)) from None


@main.command("inspect")
@click.option("--json", "as_json", is_flag=True, help="Print structured evidence.")
@click.option("--test", "active", is_flag=True, help="Run small connectivity checks at Cloudflare.")
@click.option("--throughput", is_flag=True, help="Include one 256 KiB download sample.")
@click.option("--public-address", "public", is_flag=True, help="Include the public address and network metadata returned by Cloudflare.")
@click.option("--show-addresses", is_flag=True, help="Show local addresses and gateways.")
@click.option("--baseline", type=click.Path(exists=True, dir_okay=False, path_type=Path), help="Compare with a redacted JSON report.")
@click.option("--interactive", is_flag=True, help="Open the interactive Network Inspector.")
@click.pass_context
def inspect_cmd(ctx, as_json, active, throughput, public, show_addresses, baseline, interactive=False) -> None:
    """Inspect local links, DNS, proxy, routes and connectivity evidence."""
    if interactive:
        ctx.exit(_run_terminal(ctx, "inspector"))
    old = None
    if baseline:
        try:
            with baseline.open("rb") as file:
                old = json.loads(file.read(262145))
            if not isinstance(old, dict) or old.get("redacted") is not True or old.get("schema") != 1:
                raise ValueError
        except (OSError, ValueError):
            raise click.ClickException("Choose a valid redacted inspector report.") from None
    try:
        report = inspect_network(active=active, throughput=throughput, public=public,
                                 show_addresses=show_addresses, baseline=old)
    except (ControlError, OSError) as error:
        raise click.ClickException(str(error)) from None
    if as_json:
        click.echo(json.dumps(report, indent=2))
        return
    click.echo(_report_text(report))


def _report_text(report: dict) -> str:
    lines = []
    section = ""
    for row in report["rows"]:
        if row["section"] != section:
            section = row["section"]
            lines.extend(("", section))
        lines.append(f"  {row['title']}  [{row['state']}]  {row['value']}")
        lines.append(f"    {row['source']}  |  {row['timestamp']}")
        if row["next_step"]:
            lines.append(f"    {row['next_step']}")
    return "\n".join(lines).lstrip() + "\n"


@main.command("import-wireguard")
@click.argument("profile", type=click.Path(path_type=Path))
def import_wireguard(profile) -> None:
    """Import a single-peer WireGuard file without executing profile hooks."""
    try:
        import_profile(Path(profile).expanduser())
    except (ControlError, ProfileError, OSError, ValueError) as error:
        message = str(error) if isinstance(error, (ControlError, ProfileError)) else "Could not save the WireGuard profile."
        raise click.ClickException(message) from None
    click.echo("WireGuard profile saved. Connect with vpnctl on --provider wireguard.")


@main.command()
def doctor() -> None:
    """Check all dependencies and provider configurations."""
    cfg = load_config(create=False)
    providers = build_providers(cfg)

    if not providers:
        console.print("[warn]No providers are enabled.[/warn]")
        console.print(
            f"Edit [heading]{config_path()}[/heading] to enable providers."
        )
        sys.exit(1)

    all_ok = True
    for adapter in providers:
        result = adapter.doctor()
        if result.ok:
            console.print(f"[ok]✓[/ok] {result.provider_id}")
        else:
            all_ok = False
            console.print(f"[bad]✗[/bad] {result.provider_id}")
            for issue in result.issues:
                console.print(f"    [bad]issue:[/bad] {issue}")
        # Hints are printed whether or not the check passed. Several of them
        # say something a passing provider still needs to hear, like which
        # gateway it would use or that its credential has not been fetched
        # yet, and suppressing those made a ready provider and an unused one
        # look identical.
        for hint in result.hints:
            console.print(f"    [accent]hint:[/accent]  {hint}")

    # A config-level check rather than a provider one: it is about what the
    # tunnel is asked to carry, not whether a provider can be reached.
    if cfg.split_tunnel.enabled:
        leaking = public_excludes(cfg.split_tunnel.excludes)
        if leaking:
            console.print(
                f"\n[warn]Split tunnel sends {len(leaking)} public range(s) "
                "outside the tunnel:[/warn]"
            )
            for cidr in leaking:
                console.print(f"    {cidr}")
            console.print(
                "[muted]  Traffic to those addresses is not protected. Private "
                "ranges are excluded as a matter of course, so they are not "
                "listed; these are public. Remove one with: "
                "vpnctl split-tunnel remove CIDR[/muted]"
            )

    if all_ok:
        console.print("\n[ok]All checks passed.[/ok]")
        console.print(
            "[muted]If a connection still fails, `vpnctl diagnose` measures "
            "what this network is blocking.[/muted]"
        )
    else:
        console.print("\n[warn]Some checks failed - see hints above.[/warn]")
        sys.exit(1)


@main.command()
def benchmark() -> None:
    """Compare enabled legacy providers, then restore the starting connection."""
    cfg = load_config()
    providers = build_providers(cfg)

    if not providers:
        err_console.print("[bad]No providers enabled.[/bad]")
        sys.exit(1)

    console.print(
        f"[heading]Benchmarking {len(providers)} provider(s)…[/heading]  "
        "[muted](this connects each one in sequence)[/muted]"
    )

    # A probe pings three hosts and then measures throughput, which takes tens
    # of seconds. This used to print one static "probing…" line and then say
    # nothing at all until the table appeared, so the command looked hung. The
    # spinner carries the current phase; lines that are findings rather than
    # progress are printed permanently above it.
    def _is_finding(msg: str) -> bool:
        return "rtt=" in msg or "failed" in msg

    with console.status("[muted]starting…[/muted]", spinner="dots") as spinner:

        def _log(msg: str) -> None:
            if _is_finding(msg):
                console.print(f"  {msg}")
            else:
                spinner.update(f"[muted]{msg}[/muted]")

        try:
            results = run_benchmark(providers, status_cb=_log)
        except BenchmarkError as error:
            raise click.ClickException(str(error)) from None

    save_results(results)

    console.print()
    _print_results_table(results, control_provider_ids(providers))

    winner = pick_winner(results, controls=control_provider_ids(providers))
    if winner:
        console.print(
            f"\n[bold]Winner[/bold]   {winner.provider_id}  "
            f"score={winner.score:.2f}"
        )


@main.command()
@click.argument("provider", required=False)
@click.option("--mode", "warp_mode", type=click.Choice(list(MODES)))
@click.option("--selected", is_flag=True, hidden=True)
def connect(provider: Optional[str], warp_mode: str | None = None, selected=False) -> None:
    """Connect the top-ranked provider (or a named one).

    PROVIDER  Optional provider ID, e.g. warp-masque, warp-wireguard,
              wireguard-custom.  Defaults to the top-ranked result.
    """
    if selected or provider in ("warp", "wireguard") or warp_mode:
        if warp_mode and provider not in (None, "warp", "warp-masque"):
            raise click.ClickException("WARP modes apply only to the Cloudflare client.")
        _action(True, "warp" if warp_mode else provider, warp_mode)
        return
    cfg = load_config()
    providers = build_providers(cfg)

    if not providers:
        err_console.print("[bad]No providers enabled.[/bad]")
        sys.exit(1)

    if provider:
        target = next(
            (p for p in providers if p.provider_id == provider), None
        )
        if target is not None and target.is_control:
            # The control carries no traffic. Naming it used to disconnect
            # the real tunnel, run a no-op, and report success: a one command
            # way to quietly unprotect the machine and be told it worked.
            err_console.print(
                f"[bad]{provider} is not a VPN.[/bad] It measures the plain "
                "connection as the control every tunnel is ranked against. "
                "Use `vpnctl disconnect` to stop using a tunnel."
            )
            sys.exit(2)
        if target is None:
            err_console.print(
                f"Unknown provider '{provider}'. "
                f"Enabled: {[p.provider_id for p in providers]}"
            )
            sys.exit(1)
    else:
        controls = control_provider_ids(providers)
        winner = pick_winner(load_results(), controls=controls)
        tunnels = [p for p in providers if not p.is_control]

        if not tunnels:
            err_console.print(
                "[bad]No VPN provider is enabled, so there is nothing to "
                "connect to.[/bad] Run `vpnctl setup`."
            )
            sys.exit(1)

        target = None
        if winner is not None:
            target = next(
                (p for p in providers if p.provider_id == winner.provider_id),
                None,
            )

        if target is None:
            # Connect connects. It used to run a full benchmark when there
            # was nothing cached, which meant the first thing a new user
            # asked for took a couple of minutes and a password prompt per
            # provider before anything happened. Benchmarking is a separate
            # thing you choose to do; without a ranking, take the first
            # enabled provider and go.
            target = tunnels[0]
            if len(tunnels) > 1:
                console.print(
                    f"[muted]No benchmark yet, so using {target.provider_id}. "
                    "`vpnctl benchmark` ranks them.[/muted]"
                )

    if isinstance(target, WarpMasqueAdapter):
        _action(True, "warp")
        return

    from vpnctl.warp_client import WarpClient
    if isinstance(target, ProviderAdapter):
        official = WarpClient().snapshot()
        if official.status not in ("disconnected", "missing"):
            raise click.ClickException("Check and disconnect the official WARP client before changing legacy providers.")

    previous = None
    for adapter in providers:
        if adapter is target or adapter.is_control:
            continue
        if adapter.status() == ProviderStatus.CONNECTED:
            if not provider or previous is not None:
                raise click.ClickException("Disconnect the other active provider first.")
            previous = adapter
    if previous is not None:
        console.print(f"Disconnecting [heading]{previous.provider_id}[/heading] first…")
        try:
            previous.disconnect()
            if isinstance(previous, ProviderAdapter) and previous.status() != ProviderStatus.DISCONNECTED:
                raise RuntimeError
        except Exception:
            raise click.ClickException("The previous provider did not confirm disconnection.") from None

    console.print(f"Connecting [heading]{target.provider_id}[/heading]…")
    try:
        target.connect()
        if isinstance(target, ProviderAdapter) and target.status() != ProviderStatus.CONNECTED:
            raise RuntimeError("The provider did not confirm connection.")
        render.verdict(console, f"{target.provider_id} connected.")

        # And then say what you actually got. Reporting "connected" and
        # nothing else leaves the obvious question unanswered, and the
        # measurement is the same probe the benchmark uses, so it costs a few
        # seconds rather than a second implementation.
        with console.status("[muted]measuring the tunnel…[/muted]", spinner="dots"):
            measured = target.probe()

        rows: list[tuple[str, object]] = []
        if measured.ok:
            rows = [
                ("latency", _fmt_metric(measured.median_rtt_ms, "ms")),
                ("jitter", _fmt_metric(measured.jitter_ms, "ms")),
                ("packet loss", _fmt_metric(measured.loss_pct, "%")),
                ("download", _fmt_metric(measured.throughput_mbps, "Mbps", 2)),
            ]
        else:
            rows = [("measurement", f"[warn]{measured.error}[/warn]")]
        age = target.handshake_age() if hasattr(target, "handshake_age") else None
        if age is not None:
            rows.append(("last handshake", f"{age}s ago"))
        console.print()
        render.rows(console, rows)
    except Exception as exc:
        # Not just RuntimeError. warp-cli raises CalledProcessError, and the
        # WARP registration raises httpx errors on exactly the networks this
        # tool exists for; either escaped, skipped the rollback below, and
        # killed the menu.
        err_console.print(Text("Connect failed: " + str(exc)), style="bad")
        console.print("Rolling back, disconnecting…")
        try:
            target.disconnect()
            if previous is not None:
                if target.status() != ProviderStatus.DISCONNECTED:
                    raise RuntimeError("Target disconnection is unconfirmed")
                previous.connect()
                if previous.status() != ProviderStatus.CONNECTED:
                    raise RuntimeError("Previous connection is unconfirmed")
                console.print(f"Restored {previous.provider_id}.")
        except Exception:
            err_console.print("Rollback could not be confirmed. Check vpnctl status.")
        sys.exit(1)


@main.command()
@click.option("--json", "as_json", is_flag=True, help="Print the connection snapshot as JSON.")
def status(as_json=False) -> None:
    """Show current provider state and last benchmark results."""
    if as_json:
        click.echo(json.dumps(Controls().snapshot(), indent=2))
        return
    cfg = load_config(create=False)
    providers = build_providers(cfg)

    tunnelled = False
    rows: list[tuple[str, str]] = []
    for adapter in providers:
        if isinstance(adapter, WarpMasqueAdapter):
            value = Controls().snapshot()
            _print_connection(value)
            tunnelled |= value["warp"]["status"] == "connected"
            continue
        state = adapter.status()
        badge = _status_badge(state)
        if adapter.is_control:
            # The control always reports connected, because the unprotected
            # path is always there. Saying so plainly matters: read as a
            # provider row it looks like "you are on a VPN", which is the one
            # thing it is not.
            rows.append(
                (
                    adapter.provider_id,
                    f"{badge}  [muted]the plain connection, measured as a "
                    "control[/muted]",
                )
            )
            continue
        rows.append((adapter.provider_id, badge))
        if state == ProviderStatus.CONNECTED:
            tunnelled = True

    render.header(
        console,
        "vpnctl status",
        "provider active" if tunnelled else "no enabled provider active",
    )
    render.rows(console, rows)

    # How long since the tunnel last heard from its peer. Cheap, no network
    # traffic, and the one number that says whether a tunnel reported as up
    # is actually carrying anything.
    ages: list[tuple[str, str]] = []
    for adapter in providers:
        if adapter.is_control or not hasattr(adapter, "handshake_age"):
            continue
        if adapter.status() != ProviderStatus.CONNECTED:
            continue
        age = adapter.handshake_age()
        ages.append(
            (
                f"{adapter.provider_id} handshake",
                f"{age}s ago" if age is not None else "[warn]never[/warn]",
            )
        )
    if ages:
        console.print()
        render.rows(console, ages)

    if not tunnelled:
        render.verdict(
            console,
            "No enabled provider reports a connection. Traffic may use routes not protected by vpnctl.",
            ok=False,
        )

    results = load_results()
    if results:
        console.print("\n[heading]Last benchmark[/heading]")
        _print_results_table(results, control_provider_ids(providers))
    else:
        console.print(
            "\n[muted]No benchmark results yet. Run:[/muted] vpnctl benchmark"
        )


@main.command()
@click.pass_context
def tui(ctx) -> None:
    """Open the live monitor. Sampling starts after confirmation."""
    ctx.exit(_run_terminal(ctx, "monitor"))


@main.command()
@click.option(
    "--apply",
    "do_apply",
    is_flag=True,
    default=False,
    help="Automatically switch to a better provider when policy is met.",
)
def watch(do_apply: bool) -> None:
    """Observe the active path and compare against saved metrics.

    --apply authorizes disruptive benchmark rounds and policy-based switches.
    """
    cfg = load_config(create=False)

    def _log(msg: str) -> None:
        console.print(msg)

    try:
        run_watch(cfg, apply=do_apply, log_cb=_log)
    except KeyboardInterrupt:
        console.print("\n[muted]Watch stopped.[/muted]")


@main.command()
def disconnect() -> None:
    """Disconnect active legacy providers and vpnctl-managed WARP."""
    cfg = load_config()
    providers = build_providers(cfg)

    torn_down: list[str] = []
    failed: list[tuple[str, str]] = []
    for adapter in providers:
        # The control is not a tunnel. Its status() always reports connected,
        # because the plain connection is always there, so a loop over every
        # provider used to announce "direct disconnected" for something it had
        # not touched and could not touch. Worse, the plain connection is what
        # you are back on afterwards, so it read as the exact opposite of what
        # had happened.
        if adapter.is_control:
            continue
        try:
            if adapter.status() != ProviderStatus.CONNECTED:
                continue
            if isinstance(adapter, WarpMasqueAdapter):
                Controls().off(provider="warp")
                torn_down.append("warp")
                continue
            console.print(
                f"Disconnecting [heading]{adapter.provider_id}[/heading]…"
            )
            adapter.disconnect()
            if isinstance(adapter, ProviderAdapter) and adapter.status() != ProviderStatus.DISCONNECTED:
                raise RuntimeError("The provider did not confirm disconnection.")
            torn_down.append(adapter.provider_id)
        except Exception as exc:
            # Tearing one tunnel down must not stop the others, and must not
            # take the menu with it. wg_custom.disconnect() rebuilds its
            # config to run wg-quick down, so a missing or unreadable key
            # file made this raise with a message about key permissions,
            # which explains nothing about a failed teardown.
            failed.append((adapter.provider_id, str(exc)))

    if failed:
        for pid, why in failed:
            err_console.print(Text(f"{pid} could not be torn down: {why}"), style="bad")
        err_console.print(
            "[warn]It may still be carrying traffic.[/warn] "
            "`sudo wg-quick down <interface>` removes it by hand."
        )

    if torn_down:
        # The action succeeded, so it reads as a success. Colouring the whole
        # thing as a warning made a teardown that worked perfectly look like
        # something had gone wrong; where you have ended up is a separate
        # fact, and it goes on its own line.
        render.verdict(
            console,
            f"{', '.join(torn_down)} disconnected successfully.",
        )
        console.print(
            "[muted]  Traffic on the plain connection is not protected by a vpnctl tunnel.[/muted]"
        )
    elif not failed:
        console.print("[muted]No tunnel is up among enabled vpnctl providers.[/muted]")
    if failed:
        sys.exit(1)


@main.command("diagnose")
def diagnose() -> None:
    """Work out what this network will carry, without changing any routing."""
    console.print(
        "[heading]Measuring what this network allows…[/heading] "
        "[muted](nothing is connected or rerouted)[/muted]\n"
    )
    with console.status("[muted]probing…[/muted]", spinner="dots"):
        report = run_checks()

    table = Table(box=box.SIMPLE_HEAD)
    table.add_column("Check", style="bold")
    table.add_column("Result", width=6)
    table.add_column("Detail", style="dim")
    for check in report.checks:
        table.add_row(
            check.name,
            "[ok]ok[/ok]" if check.ok else "[bad]no[/bad]",
            check.detail,
        )
    console.print(table)

    console.print(f"\n[heading]{report.verdict()}[/heading]\n")
    console.print(report.recommendation())


@main.group(name="transport")
def transport_group() -> None:
    """Carry the tunnel through a network that blocks tunnels."""


@transport_group.command(name="show")
def transport_show() -> None:
    """Print the configured transport."""
    cfg = load_config()
    render.header(console, "vpnctl transport", cfg.transport.kind)
    rows = [("kind", cfg.transport.kind)]
    if cfg.transport.kind != "direct":
        rows.append(("server", cfg.transport.server or "[muted]not set[/muted]"))
        rows.append(("local port", str(cfg.transport.local_port)))
        if cfg.transport.sni:
            rows.append(("TLS name", cfg.transport.sni))
    render.rows(console, rows)


@transport_group.command(name="set")
@click.argument("kind", type=click.Choice(["direct", "wstunnel"]))
@click.option("--server", default="", help="wstunnel server URL, e.g. wss://host:443")
@click.option("--local-port", default=51820, show_default=True, type=int)
@click.option(
    "--sni",
    default="",
    help="TLS server name to present, so the connection looks like ordinary HTTPS.",
)
@click.option("--path-prefix", default="", help="HTTP upgrade path prefix.")
@click.option("--credentials", default="", help="USER[:PASS] for the HTTP upgrade.")
@click.option("--verify-certificate", is_flag=True, default=False)
def transport_set(
    kind: str,
    server: str,
    local_port: int,
    sni: str,
    path_prefix: str,
    credentials: str,
    verify_certificate: bool,
) -> None:
    """Choose how the tunnel reaches its server."""
    if kind == "wstunnel" and not server:
        err_console.print(
            "[warn]wstunnel needs --server, the URL of the relay running on "
            "your server, for example wss://vpn.example.com:443[/warn]"
        )
        sys.exit(2)
    path = configure_transport(
        kind=kind,
        server=server,
        local_port=local_port,
        sni=sni,
        path_prefix=path_prefix,
        credentials=credentials,
        verify_certificate=verify_certificate,
    )
    console.print(f"[ok]✓[/ok] transport = {kind}. Written to {path}.")
    if kind == "wstunnel":
        console.print(
            "[muted]  Run `vpnctl transport test` to prove the mechanism, then "
            "`vpnctl connect`.[/muted]"
        )


@transport_group.command(name="test")
@click.option("--rebuild", is_flag=True, default=False, help="Rebuild the test image.")
def transport_test(rebuild: bool) -> None:
    """Prove the obfuscated transport defeats a blocked port, in containers.

    Builds both ends, blocks the tunnel's own UDP port so only TCP 443 is
    open, and checks that a tunnel which fails directly succeeds through the
    transport. The first half is what makes the second half mean anything.
    """
    console.print(
        "[heading]Testing the transport against a blocked port…[/heading] "
        "[muted](two containers; this machine is not touched)[/muted]"
    )
    with console.status("[muted]building both ends…[/muted]", spinner="dots"):
        try:
            result = run_bypass_test(rebuild=rebuild)
        except BypassError as exc:
            err_console.print(Text(str(exc)), style="bad")
            sys.exit(1)

    def mark(ok: bool) -> str:
        return "[ok]yes[/ok]" if ok else "[bad]no[/bad]"

    render.rows(
        console,
        [
            ("direct path blocked", mark(result.direct_blocked)),
            ("tunnel through 443", mark(result.tunnelled)),
            ("carried real traffic", mark(result.carried_traffic)),
        ],
    )
    if result.ok:
        console.print(
            "\n[ok]✓[/ok] The transport works: a tunnel that cannot "
            "reach its own port still came up over TCP 443."
        )
    else:
        err_console.print("\n[bad]The transport did not get through.[/bad]")
        err_console.print(Text(result.output[-1200:]), style="muted")
        sys.exit(1)


@main.command("setup")
@click.pass_context
def setup(ctx) -> None:
    """Open the provider setup screen."""
    ctx.exit(_run_terminal(ctx, "setup"))


@main.command("docker-smoke-test")
@click.option(
    "--provider",
    type=click.Choice(SANDBOXABLE),
    default="warp-wireguard",
    show_default=True,
    help="Which tunnel to bring up inside the container.",
)
@click.option(
    "--rebuild",
    is_flag=True,
    default=False,
    help="Rebuild the Docker smoke-test image before running it.",
)
def docker_smoke_test(provider: str, rebuild: bool) -> None:
    """Prove a tunnel works inside Docker, without touching this machine."""
    cfg = load_config()
    console.print(
        f"[heading]Testing {provider} inside Docker…[/heading] "
        "[muted](this machine keeps its own default route throughout)[/muted]"
    )
    # The first run builds an Ubuntu image, which is the slow part and looks
    # like a hang without saying so.
    with console.status("[muted]preparing the container…[/muted]", spinner="dots"):
        try:
            result = run_docker_smoke(cfg, provider_id=provider, rebuild=rebuild)
        except NotConfigured as exc:
            err_console.print(Text(str(exc)), style="warn")
            sys.exit(2)
        except NoHandshake as exc:
            err_console.print(Text("No handshake. " + str(exc)), style="bad")
            sys.exit(1)
        except RuntimeError as exc:
            err_console.print(Text(str(exc)), style="bad")
            sys.exit(1)

    rows = [
        ("egress without the tunnel", f"[muted]{result.baseline_ip}[/muted]"),
        ("egress through the tunnel", f"[heading]{result.public_ip}[/heading]"),
    ]
    if result.warp:
        rows.append(("Cloudflare reports WARP", f"[heading]{result.warp}[/heading]"))
    rows.append(
        (
            "DNS inside the tunnel",
            "[ok]resolves[/ok]"
            if result.dns_ok
            else "[bad]does not resolve[/bad]",
        )
    )
    render.rows(console, rows)
    render.verdict(console, f"{provider} works.")


@main.command("bootstrap-wireguard-vps")
@click.option(
    "--ssh-target",
    required=True,
    help="SSH target for the VPS, e.g. ubuntu@203.0.113.10",
)
@click.option(
    "--identity-file",
    required=True,
    type=click.Path(exists=True, dir_okay=False, path_type=str),
    help="SSH private key for the VPS, e.g. ./vps.pem",
)
@click.option(
    "--endpoint-host",
    default=None,
    help="Public host/IP the Mac should use for WireGuard. Defaults to the SSH host.",
)
@click.option(
    "--port",
    default=51820,
    show_default=True,
    type=int,
    help="WireGuard UDP port to configure on the VPS.",
)
@click.option(
    "--key-file",
    default="~/.config/vpnctl/wg-custom.key",
    show_default=True,
    help="Local path where the WireGuard client private key should live.",
)
@click.option(
    "--with-wstunnel",
    is_flag=True,
    default=False,
    help=(
        "Also install the relay that carries the tunnel over TCP 443, and "
        "point this machine's transport at it. Needed on networks that drop "
        "WireGuard but carry HTTPS."
    ),
)
def bootstrap_wireguard_vps_cmd(
    ssh_target: str,
    identity_file: str,
    endpoint_host: Optional[str],
    port: int,
    key_file: str,
    with_wstunnel: bool,
) -> None:
    """Provision a VPS WireGuard server over SSH and update local config.

    This command does not connect the VPN. It only prepares the VPS,
    generates or reuses the local client key, and enables wireguard-custom
    in ~/.config/vpnctl/config.toml.
    """
    console.print(
        f"Bootstrapping [heading]{ssh_target}[/heading] for WireGuard on UDP {port}…"
    )
    try:
        result = bootstrap_wireguard_vps(
            ssh_target=ssh_target,
            identity_file=identity_file,
            endpoint_host=endpoint_host,
            port=port,
            key_file=key_file,
            with_wstunnel=with_wstunnel,
        )
    except subprocess.CalledProcessError as exc:
        stderr = exc.stderr.strip() if exc.stderr else "no stderr"
        stdout = exc.stdout.strip() if exc.stdout else "no stdout"
        err_console.print("Bootstrap failed.")
        err_console.print(f"stdout: {stdout}")
        err_console.print(f"stderr: {stderr}")
        sys.exit(exc.returncode or 1)
    except RuntimeError as exc:
        err_console.print(Text(str(exc)), style="bad")
        sys.exit(1)

    console.print("[ok]✓[/ok] VPS bootstrap complete.")
    console.print(f"Endpoint: [heading]{result.endpoint}[/heading]")
    console.print(f"Key file: [heading]{result.key_file}[/heading]")
    console.print(f"Config:   [heading]{result.config_file}[/heading]")
    console.print(
        "\nNext steps:\n"
        "  1. vpnctl doctor\n"
        "  2. vpnctl benchmark\n"
        "  3. vpnctl connect wireguard-custom"
    )


@main.command("bootstrap-tailscale-exit-node")
@click.option(
    "--ssh-target",
    required=True,
    help="SSH target for the VPS, e.g. ubuntu@203.0.113.10",
)
@click.option(
    "--identity-file",
    required=True,
    type=click.Path(exists=True, dir_okay=False, path_type=str),
    help="SSH private key, e.g. ./vps.pem",
)
@click.option(
    "--hostname",
    default="exit-node",
    show_default=True,
    help="Tailscale node hostname shown in the admin console.",
)
@click.option(
    "--auth-key",
    default="",
    help=(
        "Tailscale auth key for unattended setup. "
        "Generate at https://login.tailscale.com/admin/settings/keys"
    ),
)
def bootstrap_tailscale_exit_node_cmd(
    ssh_target: str,
    identity_file: str,
    hostname: str,
    auth_key: str,
) -> None:
    """Install Tailscale on a VPS and configure it as a pure exit node.

    For fully-automated setup provide --auth-key (generate a reusable auth
    key at https://login.tailscale.com/admin/settings/keys).

    Without --auth-key the command prints a browser URL you must visit to
    authenticate the node, after which you must approve it as an exit node
    at https://login.tailscale.com/admin/machines.
    """
    console.print(
        f"Bootstrapping [heading]{ssh_target}[/heading] as Tailscale exit node…"
    )
    try:
        result = bootstrap_tailscale_exit_node(
            ssh_target=ssh_target,
            identity_file=identity_file,
            hostname=hostname,
            auth_key=auth_key,
        )
    except subprocess.CalledProcessError as exc:
        stderr = exc.stderr.strip() if exc.stderr else "no stderr"
        stdout = exc.stdout.strip() if exc.stdout else "no stdout"
        err_console.print("Bootstrap failed.")
        err_console.print(f"stdout: {stdout}")
        err_console.print(f"stderr: {stderr}")
        sys.exit(exc.returncode or 1)
    except RuntimeError as exc:
        err_console.print(Text(str(exc)), style="bad")
        sys.exit(1)

    console.print("[ok]✓[/ok] Tailscale installed and configured on VPS.")

    if result.auth_url:
        console.print(
            f"\n[bold]Action required[/bold]   "
            f"Authenticate this node by visiting:\n\n  {result.auth_url}\n"
        )
        console.print(
            "After authenticating, approve the exit node at:\n"
            "  https://login.tailscale.com/admin/machines\n"
            f"  → find [heading]{hostname}[/heading]\n"
            "  → Edit route settings → Enable [heading]Use as exit node[/heading]"
        )
    else:
        console.print(f"Tailscale IP: [heading]{result.tailscale_ip}[/heading]")
        console.print(
            f"\n[bold]Action required[/bold]   "
            "Approve the exit node at:\n"
            "  https://login.tailscale.com/admin/machines\n"
            f"  → find [heading]{hostname}[/heading]\n"
            "  → Edit route settings → Enable [heading]Use as exit node[/heading]"
        )

    ts_ip = result.tailscale_ip or "<tailscale-ip>"
    console.print(
        f"\nTo use this exit node from your Mac:\n"
        f"  tailscale set --exit-node={ts_ip}\n"
        "To verify:\n"
        "  curl https://ifconfig.me          # should show VPS public IP\n"
        f"  tailscale ping {ts_ip}  # should say via <IP>:41641 (direct)"
    )


# ---------------------------------------------------------------------------
# split-tunnel command group
# ---------------------------------------------------------------------------

@main.group(name="split-tunnel")
def split_tunnel_group() -> None:
    """Manage split-tunnel exclusions (CIDRs that bypass the VPN)."""


def _load_raw_config() -> dict:
    cp = config_path()
    if not cp.exists():
        return {}
    return tomllib.loads(cp.read_text())


def _save_raw_config(raw: dict) -> None:
    config_path().parent.mkdir(parents=True, exist_ok=True)
    config_path().write_bytes(toml_dumps(raw).encode())


@split_tunnel_group.command(name="list")
def split_tunnel_list() -> None:
    """Show the current split-tunnel exclusion list."""
    raw = _load_raw_config()
    enabled = raw.get("split_tunnel", {}).get("enabled", False)
    excludes: list[str] = raw.get("split_tunnel", {}).get("excludes", [])

    badge = "[ok]enabled[/ok]" if enabled else "[muted]disabled[/muted]"
    console.print(f"Split tunnel: {badge}")

    if excludes:
        console.print("\n[heading]Configured excludes[/heading] (bypass VPN):")
        for cidr in excludes:
            console.print(f"  {cidr}")
    else:
        console.print("[muted]No excludes configured.[/muted]")

    warp_live = list_warp_excludes()
    if warp_live:
        console.print("\n[heading]WARP live excludes[/heading] (warp-cli split-tunnel list):")
        for entry in warp_live:
            console.print(f"  {entry}")


@split_tunnel_group.command(name="add")
@click.argument("cidr")
def split_tunnel_add(cidr: str) -> None:
    """Add CIDR to the split-tunnel exclusion list in config.

    CIDR  IP address or CIDR block to route via normal internet, e.g. 10.0.0.0/8
    """
    raw = _load_raw_config()
    st = raw.setdefault("split_tunnel", {})
    excludes: list[str] = list(st.get("excludes", []))
    if cidr in excludes:
        console.print(f"[muted]{cidr} is already in the exclusion list.[/muted]")
        return
    excludes.append(cidr)
    st["excludes"] = excludes
    _save_raw_config(raw)
    console.print(f"[ok]✓[/ok] Added {cidr} to split-tunnel excludes.")
    console.print(
        "[muted]Re-run [heading]vpnctl connect[/heading] for the change to take effect.[/muted]"
    )


@split_tunnel_group.command(name="remove")
@click.argument("cidr")
def split_tunnel_remove(cidr: str) -> None:
    """Remove CIDR from the split-tunnel exclusion list in config.

    CIDR  IP address or CIDR block to remove.
    """
    raw = _load_raw_config()
    st = raw.setdefault("split_tunnel", {})
    excludes: list[str] = list(st.get("excludes", []))
    if cidr not in excludes:
        console.print(f"[muted]{cidr} is not in the exclusion list.[/muted]")
        return
    excludes.remove(cidr)
    st["excludes"] = excludes
    _save_raw_config(raw)
    console.print(f"[ok]✓[/ok] Removed {cidr} from split-tunnel excludes.")


@split_tunnel_group.command(name="enable")
def split_tunnel_enable() -> None:
    """Enable split tunnelling (set split_tunnel.enabled = true in config)."""
    raw = _load_raw_config()
    raw.setdefault("split_tunnel", {})["enabled"] = True
    _save_raw_config(raw)
    console.print("[ok]✓[/ok] Split tunnel enabled.")
    console.print(
        "[muted]Re-run [heading]vpnctl connect[/heading] for the change to take effect.[/muted]"
    )


@split_tunnel_group.command(name="disable")
def split_tunnel_disable() -> None:
    """Disable split tunnelling (set split_tunnel.enabled = false in config)."""
    raw = _load_raw_config()
    raw.setdefault("split_tunnel", {})["enabled"] = False
    _save_raw_config(raw)
    console.print("[ok]✓[/ok] Split tunnel disabled.")


def _print_results_table(results, controls: Optional[set] = None) -> None:
    table = Table(box=box.SIMPLE_HEAD)
    table.add_column("Rank", style="dim", width=5)
    table.add_column("Provider", style="bold")
    table.add_column("Score", justify="right")
    table.add_column("RTT ms", justify="right")
    table.add_column("Jitter ms", justify="right")
    table.add_column("Loss %", justify="right")
    table.add_column("DL Mbps", justify="right")
    table.add_column("Status")

    controls = controls or set()
    for i, r in enumerate(results, 1):
        if r.provider_id in controls:
            # The control is not a candidate. It usually scores highest,
            # having no encryption or extra hop to pay for, so giving it the
            # winner's bold and a rank presented the one option offering no
            # protection as the thing to choose.
            table.add_row(
                "[muted]-[/muted]",
                r.provider_id,
                f"{r.score:.2f}" if r.ok else "-",
                f"{r.median_rtt_ms:.1f}" if r.ok else "-",
                f"{r.jitter_ms:.1f}" if r.ok else "-",
                f"{r.loss_pct:.1f}" if r.ok else "-",
                f"{r.throughput_mbps:.2f}" if r.ok else "-",
                "[muted]no tunnel, measured as the control[/muted]",
            )
            continue
        if not r.ok:
            table.add_row(
                str(i),
                r.provider_id,
                "-",
                "-",
                "-",
                "-",
                "-",
                f"[bad]{r.error}[/bad]",
            )
        else:
            # The rank is a plain number, and the winner is the bold row. An
            # emoji used to mark first place, but terminals disagree about how
            # many columns one occupies, and rich had already padded the cell
            # for two: wherever the terminal rendered it as one, every column
            # to its right in that row sat a cell left of the header.
            table.add_row(
                str(i),
                r.provider_id,
                f"{r.score:.2f}",
                f"{r.median_rtt_ms:.1f}",
                f"{r.jitter_ms:.1f}",
                f"{r.loss_pct:.1f}",
                f"{r.throughput_mbps:.2f}",
                "[ok]ok[/ok]",
                style="bold" if i == 1 else None,
            )

    console.print(table)


# --- interactive menu -------------------------------------------------------



def resolve_action(ctx: click.Context, path: str) -> Optional[click.Command]:
    """Find a command from a space-separated path like "split-tunnel list".

    This replaces two special cases. A nested subcommand cannot be looked up
    on `main` by name, so `split-tunnel list` and `transport test` each had a
    hand-written branch in the dispatch, and every further nested action
    would have needed another one. Walking the path handles all of them.
    """
    node: Optional[click.Command] = main
    for part in path.split():
        if not isinstance(node, click.Group):
            return None
        node = node.get_command(ctx, part)
        if node is None:
            return None
    return node


def _dispatch(ctx: click.Context, entry: menu.MenuEntry) -> None:
    """Run one menu entry's command, asking for any value it needs first."""
    command = resolve_action(ctx, entry.action or "")
    if command is None:
        err_console.print(Text(f"No such command: {entry.action}"), style="bad")
        return

    kwargs = dict(entry.kwargs)
    if entry.prompt is not None:
        param, question = entry.prompt
        # ctx.invoke fills in defaults but does not enforce required=True, so
        # a required argument left unasked arrives as None and fails deep
        # inside the command rather than here.
        kwargs[param] = click.prompt(f"  {question}", type=str).strip()

    ctx.invoke(command, **kwargs)


def _run_terminal(ctx: click.Context, page: str = "home") -> int:
    from vpnctl.tui_app import run_app

    return run_app(ctx, page, controls=Controls, inspector=inspect_network, importer=import_profile)


def run_menu(ctx: click.Context) -> int:
    return _run_terminal(ctx)
