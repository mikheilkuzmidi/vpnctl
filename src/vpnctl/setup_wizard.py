"""Provider onboarding steps used by the interactive setup screen."""

from __future__ import annotations

import os

import click
from rich.console import Console

from vpnctl import riseup, warp
from vpnctl.providers.riseup import find_openvpn
from vpnctl.config import config_path, configure_wg_custom, set_provider_enabled

def _configure_own_server(console: Console) -> bool:
    """Collect the four things a WireGuard client needs and write them out."""
    console.print(
        "\n[bold]Your WireGuard server[/bold]\n"
        "[muted]These come from the [Peer] section your server generated for "
        "this device.[/muted]"
    )
    endpoint = click.prompt("  Endpoint (host:port)", type=str).strip()
    if ":" not in endpoint:
        console.print(
            "[bad]An endpoint needs a port, for example "
            "vpn.example.com:51820.[/bad]"
        )
        return False

    public_key = click.prompt("  Server public key", type=str).strip()
    address = click.prompt(
        "  This device's tunnel address", default="10.8.0.2/32", type=str
    ).strip()
    private_key = click.prompt(
        "  This device's private key", type=str, hide_input=True
    ).strip()

    key_file = config_path().parent / "wg-custom.key"
    key_file.parent.mkdir(parents=True, exist_ok=True)
    # Created at 0600 rather than chmod-ed afterwards: a world readable
    # window, however brief, is still a window.
    fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as handle:
        handle.write(private_key + "\n")

    configure_wg_custom(
        endpoint=endpoint,
        public_key=public_key,
        key_file=str(key_file),
        address=address,
    )
    console.print("[ok]WireGuard profile saved.[/ok]")
    return True


def _configure_warp(console: Console) -> bool:
    """Register a free anonymous device and enable it."""
    console.print(
        "\n[bold]Registering a free Cloudflare WARP device[/bold]\n"
        "[muted]Cloudflare is told a freshly generated public key, a random id, "
        "and the word 'PC'. No name, no email, no payment. The private key "
        "stays on this machine.[/muted]"
    )
    try:
        with console.status("[muted]registering…[/muted]", spinner="dots"):
            device = warp.load_or_register()
    except warp.WarpError as exc:
        console.print(f"[bad]{exc}[/bad]")
        return False

    set_provider_enabled("warp-wireguard", True)
    console.print(
        f"[ok]✓[/ok] Registered. Tunnel address {device.address_v4}, "
        f"peer {device.endpoint()}."
    )
    console.print(f"[muted]  Cached at {warp.device_path()} (0600).[/muted]")
    return True


def _configure_riseup(console: Console) -> bool:
    """Fetch Riseup's gateway list and an anonymous client certificate."""
    console.print(
        "\n[bold]Fetching Riseup's configuration[/bold]\n"
        "[muted]Riseup is a nonprofit. Its own API reports allow_anonymous and "
        "allow_free, so there is nothing to sign up for: vpnctl asks for a "
        "short-lived client certificate and caches it.[/muted]"
    )
    if find_openvpn() is None:
        console.print(
            "[warn]Riseup speaks OpenVPN, which is not installed.[/warn]\n"
            "  brew install openvpn"
        )
        return False

    try:
        with console.status("[muted]fetching gateways…[/muted]", spinner="dots"):
            bundle = riseup.load_or_fetch("riseup")
    except riseup.RiseupError as exc:
        console.print(f"[bad]{exc}[/bad]")
        return False

    set_provider_enabled("riseup", True)
    console.print(
        f"[ok]✓[/ok] {len(bundle.gateways)} gateways cached "
        f"({', '.join(bundle.locations())})."
    )
    console.print(f"[muted]  Cached at {riseup.bundle_path('riseup')} (0600).[/muted]")
    return True
