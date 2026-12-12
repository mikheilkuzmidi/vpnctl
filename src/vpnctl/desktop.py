"""Small JSON bridge used by the native macOS app."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from vpnctl.controls import ControlError, Controls, ExternalWarpConfirmation
from vpnctl.inspector import inspect_network
from vpnctl.profile import ProfileError, import_profile


def main() -> None:
    parser = argparse.ArgumentParser(prog="vpnctl-desktop")
    parser.add_argument("action", choices=(
        "status", "on", "off", "choose", "import-wireguard", "inspect",
        "preview-external-warp", "disconnect-external-warp",
    ))
    parser.add_argument("--provider", choices=("warp", "wireguard"))
    parser.add_argument("--mode")
    parser.add_argument("--profile", type=Path)
    parser.add_argument("--test", action="store_true")
    parser.add_argument("--throughput", action="store_true")
    parser.add_argument("--local-addresses", action="store_true")
    parser.add_argument("--public-address", action="store_true")
    parser.add_argument("--baseline", action="store_true")
    args = parser.parse_args()
    controls = Controls()
    error = ""
    body = {}
    try:
        if args.action == "on":
            controls.on(provider=args.provider, mode=args.mode)
        elif args.action == "off":
            controls.off(provider=args.provider)
        elif args.action == "preview-external-warp":
            body["external_warp"] = asdict(controls.preview_external_warp())
        elif args.action == "disconnect-external-warp":
            try:
                confirmation = ExternalWarpConfirmation.load(json.loads(sys.stdin.buffer.read(4097)))
            except ValueError:
                raise ControlError("The WARP confirmation was unavailable. Refresh and try again.") from None
            controls.disconnect_external_warp(confirmation)
        elif args.action == "choose":
            controls.choose(provider=args.provider, mode=args.mode)
        elif args.action == "import-wireguard":
            if args.profile is None:
                raise ProfileError("Choose a WireGuard configuration file.")
            import_profile(args.profile)
        elif args.action == "inspect":
            baseline = None
            if args.baseline:
                baseline = json.loads(sys.stdin.buffer.read(262145))
                if not isinstance(baseline, dict):
                    baseline = None
            body["report"] = inspect_network(
                active=args.test, throughput=args.throughput, show_addresses=args.local_addresses,
                public=args.public_address, baseline=baseline, controls=controls,
            )
    except (ControlError, ProfileError) as issue:
        error = str(issue)
    except (OSError, ValueError):
        error = "vpnctl could not read or save the requested data."
    try:
        if args.action != "inspect":
            body["connection"] = controls.snapshot()
    except ControlError as issue:
        error = error or str(issue)
    print(json.dumps({**body, "error": error}), flush=True)
    sys.exit(1 if error else 0)


if __name__ == "__main__":
    main()
