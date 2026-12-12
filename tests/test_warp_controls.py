from dataclasses import replace
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import Mock

import pytest
from click.testing import CliRunner

from vpnctl.cli import main
from vpnctl.controls import Controls, ControlError
from vpnctl.warp_client import MODES, WarpClient, WarpState, parse_mode


class FixtureWarp:
    binary = "/fixture/warp-cli"

    def __init__(self, mode="warp", status="disconnected"):
        self.state = WarpState(status, mode, "MASQUE")
        self.commands = []
        self.refuse_connect = False
        self.refuse_disconnect = False
        self.hide_readback = None
        self.registration_ready = Mock()
        self.support = list(MODES)

    def snapshot(self):
        return self.state

    def supported_modes(self):
        return self.support

    def command(self, *args):
        self.commands.append(args)
        if args[0] == "mode" and args[1] != self.hide_readback:
            self.state = replace(self.state, mode=args[1])
        elif args[0] == "connect" and not self.refuse_connect:
            self.state = replace(self.state, status="connected")
        elif args[0] == "disconnect" and not self.refuse_disconnect:
            self.state = replace(self.state, status="disconnected")
        return ""

    def wait(self, predicate):
        return self.state


@pytest.fixture
def controller(tmp_path, monkeypatch):
    monkeypatch.setattr("vpnctl.config._CONFIG_FILE", tmp_path / "config.toml")
    monkeypatch.setattr("vpnctl.controls.legacy_network_active", lambda: False)
    client = FixtureWarp()
    return Controls(client, tmp_path / "data"), client


@pytest.mark.parametrize("mode", MODES)
def test_seven_modes_use_only_supported_cli_and_read_back_state(controller, mode):
    controls, warp = controller
    controls.on(mode=mode)
    current = controls.snapshot()
    assert current["warp"]["mode"] == mode
    assert current["warp"]["status"] == "connected"
    assert current["warp"]["owned"]
    assert current["selected_mode"] == mode
    assert all(command[0] in {"mode", "connect"} for command in warp.commands)
    controls.off()
    assert controls.snapshot()["warp"]["status"] == "disconnected"
    assert controls.snapshot()["selected_mode"] == mode


def test_external_connection_is_read_only(controller):
    controls, warp = controller
    warp.state = replace(warp.state, status="connected")
    assert controls.snapshot()["active_provider"] == "warp"
    assert not controls.snapshot()["warp"]["owned"]
    assert not controls.directory.exists()
    with pytest.raises(ControlError, match="outside vpnctl"):
        controls.on(mode="dot")
    with pytest.raises(ControlError, match="Cloudflare"):
        controls.off()
    assert warp.commands == []


def test_settings_selection_does_not_connect_and_respects_support(controller):
    controls, warp = controller
    warp.support.remove("warp+dot")
    controls.choose(mode="doh")
    assert not warp.commands
    assert warp.snapshot().mode == "warp"
    assert controls.snapshot()["selected_mode"] == "doh"
    with pytest.raises(ControlError, match="advertise"):
        controls.choose(mode="warp+dot")
    assert controls.snapshot()["selected_mode"] == "doh"


def test_switch_mode_and_verify_without_forcing_tunnel_protocol(controller):
    controls, warp = controller
    controls.on(mode="doh")
    controls.on(mode="proxy")
    assert warp.commands == [("mode", "doh"), ("connect",), ("mode", "proxy")]
    assert controls.snapshot()["warp"]["protocol"] == "MASQUE"
    assert controls.snapshot()["warp"]["mode"] == "proxy"


def test_mode_without_readback_is_not_accepted(controller):
    controls, warp = controller
    warp.hide_readback = "dot"
    with pytest.raises(ControlError, match="Previous WARP state confirmed"):
        controls.on(mode="dot")
    assert ("connect",) not in warp.commands
    assert warp.snapshot() == WarpState("disconnected", "warp", "MASQUE")


def test_failed_connect_restores_mode_and_reports_actual_state(controller):
    controls, warp = controller
    warp.refuse_connect = True
    with pytest.raises(ControlError, match="Previous WARP state confirmed"):
        controls.on(mode="doh")
    assert controls.snapshot()["warp"]["status"] == "disconnected"
    assert controls.snapshot()["warp"]["mode"] == "warp"


def test_failed_disconnect_keeps_tracking_live_state(controller):
    controls, warp = controller
    controls.on()
    warp.refuse_disconnect = True
    with pytest.raises(ControlError, match="did not confirm disconnection"):
        controls.off()
    assert controls.snapshot()["warp"]["owned"]
    assert controls.snapshot()["warp"]["status"] == "connected"


def test_mode_locked_and_competing_changes(controller):
    controls, warp = controller
    warp.state = replace(warp.state, locked=True)
    with pytest.raises(ControlError, match="locks"):
        controls.on()
    with controls.change():
        with pytest.raises(ControlError, match="already in progress"):
            controls.choose(mode="warp")
    assert warp.commands == []


def test_cli_on_off_and_structured_status(controller, monkeypatch):
    controls, _ = controller
    monkeypatch.setattr("vpnctl.cli.Controls", lambda: controls)
    runner = CliRunner()
    assert runner.invoke(main, ["on", "--mode", "tunnel_only"]).exit_code == 0
    view = runner.invoke(main, ["status", "--json"])
    assert view.exit_code == 0 and '"tunnel_only"' in view.output
    assert runner.invoke(main, ["off"]).exit_code == 0


def test_active_mode_picker_recovers_from_an_external_change(controller):
    controls, warp = controller
    controls.on(mode="dot")
    warp.state = replace(warp.state, mode="warp")
    assert not controls.snapshot()["warp"]["owned"]
    with pytest.raises(ControlError, match="Cloudflare"):
        controls.off()
    assert warp.snapshot().status == "connected"


@pytest.mark.parametrize(("raw", "expected"), [
    ("Warp", "warp"), ("DnsOverHttps", "doh"), ("DnsOverTls", "dot"),
    ("WarpWithDnsOverHttps", "warp+doh"), ("warp_with_doh", "warp+doh"),
    ("WarpWithDnsOverTls", "warp+dot"), ("WarpProxy", "proxy"),
    ("TunnelOnly", "tunnel_only"), ("unknown value", ""),
])
def test_mode_aliases(raw, expected):
    assert parse_mode(raw) == expected


def test_client_parses_json_and_only_safe_fields(monkeypatch):
    def command(*args):
        reply = ('{"status":"Connected","reason":"user@example.invalid"}' if args[-1] == "status" else
                 '{"settings":{"operation_mode":"proxy","warp_tunnel_protocol":"wireguard",'
                 '"switch_locked":true,"proxy_port":40000,"secret":"user@example.invalid"}}')
        return CompletedProcess(args, 0, reply, "")
    client = WarpClient("/fixture")
    monkeypatch.setattr(client, "_run", command)
    assert client.snapshot() == WarpState("connected", "proxy", "WireGuard", True, 40000)


def test_client_help_advertising_does_not_guess_substring_support(monkeypatch):
    client = WarpClient("/fixture")
    monkeypatch.setattr(client, "_run", lambda *args: CompletedProcess(
        args, 0, "Possible values: warp+doh, tunnel_only\nOptions:", "",
    ))
    assert client.supported_modes() == ["warp+doh", "tunnel_only"]


def test_client_parses_old_text_status_and_reports_registration(monkeypatch):
    def command(*args):
        output = {
            ("-j", "status"): "",
            ("status",): "Status update: Disconnected\nReason: Registration Missing: secret",
            ("-j", "settings"): "",
            ("settings",): "(default) Mode: WarpWithDnsOverTls\n(network policy) WARP tunnel protocol: MASQUE",
        }[args]
        return CompletedProcess(args, int(not output), output, "")
    client = WarpClient("/fixture")
    monkeypatch.setattr(client, "_run", command)
    read = client.snapshot()
    assert read.status == "disconnected" and read.mode == "warp+dot"
    assert "registration" in read.message and "secret" not in read.message


def test_missing_client_uses_no_subprocess(monkeypatch):
    monkeypatch.setattr("vpnctl.warp_client.shutil.which", lambda command: None)
    monkeypatch.setattr("vpnctl.warp_client.subprocess.run", Mock(side_effect=AssertionError("Executed")))
    client = WarpClient()
    assert client.snapshot().status == "missing"
    assert client.supported_modes() == []


def test_custom_provider_uses_one_authorized_session_and_hands_off_no_warp_commands(controller, monkeypatch):
    controls, warp = controller
    network = {"state": "disconnected"}

    def local_state(prefs):
        return {**network, "ready": True, "owned": prefs["wireguard_session"]}

    class Custom:
        provider_id = "wireguard-custom"

        def connect(self):
            network["state"] = "connected"

        def disconnect(self):
            network["state"] = "disconnected"

    monkeypatch.setattr("vpnctl.controls.wireguard_state", local_state)
    monkeypatch.setattr("vpnctl.controls.os.isatty", lambda _: True)
    monkeypatch.setattr("vpnctl.selector.build_providers", lambda _: [Custom()])
    controls.on(provider="wireguard")
    assert controls.snapshot()["active_provider"] == "wireguard"
    controls.off()
    assert controls.snapshot()["wireguard"]["state"] == "disconnected"
    assert not controls.preferences()["wireguard_session"]
    assert warp.commands == []
