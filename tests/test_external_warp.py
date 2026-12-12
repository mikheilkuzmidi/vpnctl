import json
from subprocess import CompletedProcess
from unittest.mock import Mock

import pytest
from click.testing import CliRunner

from vpnctl.cli import main
from vpnctl.controls import ControlError, Controls, ExternalWarpConfirmation
from vpnctl.menu_model import MenuFacts, build
from vpnctl.warp_client import WarpClient


class WarpDaemon:
    """Responses from the official local CLI, with mutation recorded in memory."""

    def __init__(self):
        self.status = "Connected"
        self.mode = "warp"
        self.epoch = 1
        self.calls = []
        self.org = ""
        self.locked = False
        self.managed_file = False
        self.mode_switch = "true"
        self.lifetime = True
        self.source = "override"
        self.confirm_disconnect = True

    def read(self, *args):
        self.calls.append(args)
        rc = 0
        if args == ("-j", "status"):
            output = json.dumps({"status": self.status})
        elif args == ("-j", "settings"):
            output = json.dumps({
                "settings": {"operation_mode": self.mode, "switch_locked": self.locked,
                             "always_on": self.status == "Connected", "warp_tunnel_protocol": "masque"},
                "sources": {"operation_mode": "default", "switch_locked": self.source,
                            "always_on": "user_set", "warp_tunnel_protocol": "network_policy"},
            })
        elif args == ("registration", "organization"):
            output = self.org
        elif args == ("settings", "mode-switch-allowed"):
            output = self.mode_switch
        elif args == ("-j", "stats"):
            group = [{"name": "conn_duration_s", "inner_reconnect": "0", "value": {"count": self.epoch}}]
            output = json.dumps({"connection_lifetime": group if self.lifetime else []})
        elif args == ("disconnect",):
            if self.confirm_disconnect:
                self.status = "Disconnected"
            output = ""
        elif args == ("-j", "dns", "stats"):
            output = '{"dns_proxy_enabled":true,"total":14,"success":12,"timed_out":1,"private_host":"hidden.test","transport":"doh"}'
        elif args == ("mode", "--help"):
            output = "Possible values: warp,doh,dot,warp+doh,warp+dot,proxy,tunnel_only"
        else:
            raise AssertionError(f"Unexpected command {args}")
        return CompletedProcess(args, rc, output, "")


@pytest.fixture
def fixture(monkeypatch, tmp_path):
    daemon = WarpDaemon()
    client = WarpClient("/synthetic/warp-cli", deadline=0)
    monkeypatch.setattr(client, "_run", daemon.read)
    monkeypatch.setattr(client, "_has_managed_deployment", lambda: daemon.managed_file)
    monkeypatch.setattr("vpnctl.controls.wireguard_state", lambda _: {"state": "disconnected"})
    return Controls(client, tmp_path / "private"), daemon


def test_preview_read_only_then_disconnect_once_without_adoption(fixture):
    controls, daemon = fixture
    offer = controls.preview_external_warp()
    assert offer.summary == "Traffic and DNS (UDP)"
    assert not controls.directory.exists()
    assert ("disconnect",) not in daemon.calls
    controls.disconnect_external_warp(offer)
    assert daemon.calls.count(("disconnect",)) == 1
    assert controls.snapshot()["warp"]["status"] == "disconnected"
    assert not controls.preferences_path.exists()
    with pytest.raises(ControlError):
        controls.disconnect_external_warp(offer)
    assert daemon.calls.count(("disconnect",)) == 1


@pytest.mark.parametrize(("field", "value"), [
    ("epoch", 2), ("mode", "dot"), ("status", "Connecting"), ("locked", True),
    ("source", "network_policy"), ("org", "private-team"), ("managed_file", True),
    ("mode_switch", "false"), ("lifetime", False),
])
def test_preview_rechecks_same_mode_reconnection_and_policy_before_any_disconnect(fixture, field, value):
    controls, daemon = fixture
    offer = controls.preview_external_warp()
    setattr(daemon, field, value)
    with pytest.raises(ControlError) as error:
        controls.disconnect_external_warp(offer)
    assert "private-team" not in str(error.value)
    assert ("disconnect",) not in daemon.calls
    assert not controls.preferences_path.exists()


def test_expired_offer_fails_before_provider_reads(fixture, monkeypatch):
    controls, daemon = fixture
    offer = controls.preview_external_warp()
    count = len(daemon.calls)
    monkeypatch.setattr("vpnctl.controls.time.monotonic", lambda: offer.issued_at + 61)
    with pytest.raises(ControlError, match="expired"):
        controls.disconnect_external_warp(offer)
    assert len(daemon.calls) == count
    assert not controls.directory.exists()


def test_disconnect_command_success_alone_does_not_count(fixture):
    controls, daemon = fixture
    daemon.confirm_disconnect = False
    with pytest.raises(ControlError, match="did not confirm"):
        controls.disconnect_external_warp(controls.preview_external_warp())
    assert daemon.status == "Connected"
    assert daemon.calls.count(("disconnect",)) == 1


def test_command_needs_interactive_confirmation_and_bare_off_does_not_take_over(fixture, monkeypatch):
    controls, daemon = fixture
    monkeypatch.setattr("vpnctl.cli.Controls", lambda: controls)
    confirm = Mock(return_value=True)
    monkeypatch.setattr("vpnctl.cli.click.confirm", confirm)
    runner = CliRunner()
    bare = runner.invoke(main, ["off"])
    assert bare.exit_code == 1 and "--external" in bare.output
    blocked = runner.invoke(main, ["off", "--external"], input="y\n")
    assert blocked.exit_code == 1 and "interactive terminal" in blocked.output
    bad_provider = runner.invoke(main, ["off", "--external", "--provider", "wireguard"], input="y\n")
    assert bad_provider.exit_code == 2
    confirm.assert_not_called()
    assert ("disconnect",) not in daemon.calls


@pytest.mark.parametrize("confirmation", [True, False])
def test_confirmation_names_mode_and_allows_cancel(fixture, monkeypatch, confirmation):
    controls, daemon = fixture
    monkeypatch.setattr("vpnctl.cli.Controls", lambda: controls)
    monkeypatch.setattr("vpnctl.cli.sys.stdin.isatty", lambda: True)
    confirm = Mock(return_value=confirmation)
    monkeypatch.setattr("vpnctl.cli.click.confirm", confirm)
    main.main(args=["off", "--external"], standalone_mode=False)
    assert "Traffic and DNS (UDP)" in confirm.call_args.args[0]
    assert confirm.call_args.kwargs["default"] is False
    assert daemon.calls.count(("disconnect",)) == int(confirmation)


def test_menu_action_is_specific_to_external_warp():
    assert build(MenuFacts(external_warp=True, active=True))[0].label == "Disconnect WARP..."
    assert build(MenuFacts(external_warp=True, active=True))[0].kwargs == {"external": True}
    assert build(MenuFacts(active=True, provider="wireguard"))[0].action == "status"
    assert build(MenuFacts(active=True, owned=True))[0].kwargs == {}


def test_dns_counters_do_not_claim_a_transport(fixture):
    controls, _ = fixture
    assert controls.warp.dns_activity() == {
        "dns_proxy_enabled": True, "total": 14, "success": 12, "timed_out": 1,
    }


def test_invalid_confirmation_payload_rejected():
    with pytest.raises(ControlError):
        ExternalWarpConfirmation.load({"connection": {"mode": "warp", "protocol": "MASQUE", "revision": "test"},
                                       "issued_at": float("inf")})
