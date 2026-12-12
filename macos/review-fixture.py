"""Synthetic local bridge used only by the separately compiled screenshot runner."""

import argparse
import json
import sys
from dataclasses import asdict, replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from vpnctl import controls, inspector, config
from vpnctl.warp_client import MODES, ExternalWarpConnection, WarpError, WarpState


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action")
    parser.add_argument("--mode")
    parser.add_argument("--provider")
    parser.add_argument("--baseline", action="store_true")
    args = parser.parse_args()
    # The fixture runner creates this directory before launching the app.
    fixture = Path(__file__).resolve().parents[2] / "native-fixture-state"
    config._CONFIG_FILE = fixture / "config.toml"
    config._CONFIG_DIR = fixture
    state_path = fixture / "fixture-warp.json"

    class FixtureWarp:
        binary = "synthetic"

        def snapshot(self):
            if state_path.exists():
                return WarpState(**json.loads(state_path.read_text()))
            return WarpState("disconnected", "warp+doh", "MASQUE")

        def supported_modes(self):
            return list(MODES)

        def registration_ready(self):
            pass

        def wait(self, predicate):
            return self.snapshot()

        def external_connection(self):
            state = self.snapshot()
            if not state.external_control or state.status != "connected":
                raise WarpError("The fixture has no external WARP session.")
            return ExternalWarpConnection(state.mode, state.protocol, '{"started-daemon":1}')

        def dns_activity(self):
            return {"dns_proxy_enabled": True, "total": 87, "success": 86, "timed_out": 1}

        def command(self, *command):
            state = self.snapshot()
            if command[0] == "connect":
                state = replace(state, status="connected")
            elif command[0] == "disconnect":
                state = replace(state, status="disconnected", external_control=False)
            elif command[0] == "mode":
                state = replace(state, mode=command[1])
            state_path.write_text(json.dumps(asdict(state)))
            return ""

    controls.legacy_network_active = lambda: False
    manager = controls.Controls(FixtureWarp(), fixture)
    error, reply = "", {}
    try:
        if args.action == "on":
            manager.on(provider=args.provider, mode=args.mode)
        elif args.action == "off":
            manager.off(provider=args.provider)
        elif args.action == "preview-external-warp":
            reply["external_warp"] = asdict(manager.preview_external_warp())
        elif args.action == "disconnect-external-warp":
            manager.disconnect_external_warp(controls.ExternalWarpConfirmation.load(json.load(sys.stdin)))
        elif args.action == "fixture-external-on":
            state_path.write_text(json.dumps(asdict(WarpState("connected", "warp", "MASQUE", external_control=True))))
        elif args.action == "choose":
            manager.choose(provider=args.provider, mode=args.mode)
        if args.action == "inspect":
            def fake_local():
                return {
                    "en0": {"mtu": 1500, "state": "active", "v4": ["192.0.2.2"], "v6": ["2001:db8::2"]},
                    "utun4": {"mtu": 1280, "state": "up", "v4": ["198.51.100.2"], "v6": ["2001:db8:4::2"]},
                }, {
                    "v4": [{"gateway": "192.0.2.1", "interface": "en0", "scoped": False}],
                    "v6": [
                        {"gateway": "", "interface": "utun4", "scoped": False},
                        {"gateway": "2001:db8::1", "interface": "en0", "scoped": True},
                    ],
                }, [
                    {"scope": "default", "interface": "", "servers": ["127.0.2.2"], "domain": False},
                    {"scope": "scoped", "interface": "en0", "servers": ["192.0.2.1"], "domain": False},
                ], "scutil --dns", []
            inspector._read_local = fake_local
            counter_sample = 0

            def fake_command(*args):
                nonlocal counter_sample
                if args[-1] != "-ibn":
                    return ""
                counter_sample += 1
                return (
                    "Name Mtu Network Address Ipkts Ierrs Ibytes Opkts Oerrs Obytes Coll\n"
                    f"en0 1500 <Link#1> 10 0 {13685259 + 1951 * counter_sample} 15 0 {4062839 + 625 * counter_sample} 0\n"
                    f"utun4 1280 <Link#14> 10 0 {3825572 + 1654 * counter_sample} 15 0 {562911 + 431 * counter_sample} 0"
                )

            inspector._command = fake_command
            before = json.load(sys.stdin) if args.baseline else None
            reply["report"] = inspector.inspect_network(controls=manager, baseline=before)
        else:
            reply["connection"] = manager.snapshot()
    except controls.ControlError as problem:
        reply["connection"] = manager.snapshot()
        error = str(problem)
    print(json.dumps({**reply, "error": error}))


if __name__ == "__main__":
    main()
