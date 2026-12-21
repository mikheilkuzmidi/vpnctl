"""Integration-style tests for CLI commands using Click's test runner."""

from __future__ import annotations

from pathlib import Path
import pytest
from unittest.mock import MagicMock, patch

from click.testing import CliRunner
from rich.text import Text

from vpnctl.cli import main
from vpnctl.providers.base import DoctorResult, ProbeResult, ProviderStatus


def _make_result(pid: str, rtt: float, score: float, error=None) -> ProbeResult:
    return ProbeResult(
        provider_id=pid,
        median_rtt_ms=rtt,
        jitter_ms=2.0,
        loss_pct=0.0,
        throughput_mbps=10.0,
        score=score,
        error=error,
    )


def _minimal_config(tmp_path: Path, monkeypatch) -> None:
    cfg = tmp_path / "config.toml"
    cfg.write_text("[policy]\n")
    monkeypatch.setattr("vpnctl.config._CONFIG_FILE", cfg)


def test_help():
    runner = CliRunner()
    result = runner.invoke(main, ["--help"])
    assert result.exit_code == 0
    assert "benchmark" in result.output
    assert "doctor" in result.output
    assert "connect" in result.output
    assert "status" in result.output
    assert "watch" in result.output
    assert "disconnect" in result.output


def test_doctor_all_ok(tmp_path, monkeypatch):
    _minimal_config(tmp_path, monkeypatch)
    import subprocess
    fake_proc = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
    with patch("shutil.which", return_value="/usr/bin/warp-cli"):
        with patch("subprocess.run", return_value=fake_proc):
            runner = CliRunner()
            result = runner.invoke(main, ["doctor"])
    assert result.exit_code == 0
    assert "All checks passed" in result.output


def test_doctor_reports_missing_platform_vpn_tool(tmp_path, monkeypatch):
    from vpnctl.platform import IS_MACOS

    _minimal_config(tmp_path, monkeypatch)
    with patch("shutil.which", return_value=None):
        runner = CliRunner()
        result = runner.invoke(main, ["doctor"])
    assert result.exit_code == 1
    expected_tool = "warp-cli" if IS_MACOS else "wg-quick"
    assert expected_tool in result.output


def test_status_no_results(tmp_path, monkeypatch):
    _minimal_config(tmp_path, monkeypatch)
    results_file = tmp_path / "last_benchmark.toml"
    monkeypatch.setattr("vpnctl.selector.results_path", lambda: results_file)
    with patch("shutil.which", return_value=None):
        runner = CliRunner()
        result = runner.invoke(main, ["status"])
    assert result.exit_code == 0
    assert "benchmark" in result.output.lower()


def test_connect_uses_cached_winner(tmp_path, monkeypatch):
    _minimal_config(tmp_path, monkeypatch)

    fake_results = [_make_result("warp-masque", 30.0, 65.0)]
    mock_adapter = MagicMock()
    mock_adapter.provider_id = "warp-masque"
    mock_adapter.is_control = False
    mock_adapter.probe.return_value = _make_result(
        mock_adapter.provider_id, 24.0, 90.0
    )
    mock_adapter.handshake_age.return_value = 2
    mock_adapter.connect.return_value = None

    with patch("vpnctl.cli.load_results", return_value=fake_results):
        with patch("vpnctl.cli.build_providers", return_value=[mock_adapter]):
            runner = CliRunner()
            result = runner.invoke(main, ["connect"])

    assert result.exit_code == 0
    mock_adapter.connect.assert_called_once()


def test_connect_rolls_back_on_failure(tmp_path, monkeypatch):
    _minimal_config(tmp_path, monkeypatch)

    fake_results = [_make_result("warp-masque", 30.0, 65.0)]
    mock_adapter = MagicMock()
    mock_adapter.provider_id = "warp-masque"
    mock_adapter.is_control = False
    mock_adapter.probe.return_value = _make_result(
        mock_adapter.provider_id, 24.0, 90.0
    )
    mock_adapter.handshake_age.return_value = 2
    mock_adapter.connect.side_effect = RuntimeError("timeout")

    with patch("vpnctl.cli.load_results", return_value=fake_results):
        with patch("vpnctl.cli.build_providers", return_value=[mock_adapter]):
            runner = CliRunner()
            result = runner.invoke(main, ["connect"])

    assert result.exit_code == 1
    mock_adapter.disconnect.assert_called()


def test_disconnect_no_active_tunnels(tmp_path, monkeypatch):
    _minimal_config(tmp_path, monkeypatch)

    mock_adapter = MagicMock()
    mock_adapter.provider_id = "warp-masque"
    mock_adapter.is_control = False
    mock_adapter.probe.return_value = _make_result(
        mock_adapter.provider_id, 24.0, 90.0
    )
    mock_adapter.handshake_age.return_value = 2
    mock_adapter.status.return_value = ProviderStatus.DISCONNECTED

    with patch("vpnctl.cli.build_providers", return_value=[mock_adapter]):
        runner = CliRunner()
        result = runner.invoke(main, ["disconnect"])

    assert result.exit_code == 0
    assert "No tunnel is up" in result.output
    mock_adapter.disconnect.assert_not_called()


def test_disconnect_active_tunnel(tmp_path, monkeypatch):
    _minimal_config(tmp_path, monkeypatch)

    mock_adapter = MagicMock()
    mock_adapter.provider_id = "warp-masque"
    mock_adapter.is_control = False
    mock_adapter.probe.return_value = _make_result(
        mock_adapter.provider_id, 24.0, 90.0
    )
    mock_adapter.handshake_age.return_value = 2
    mock_adapter.status.return_value = ProviderStatus.CONNECTED

    with patch("vpnctl.cli.build_providers", return_value=[mock_adapter]):
        runner = CliRunner()
        result = runner.invoke(main, ["disconnect"])

    assert result.exit_code == 0
    mock_adapter.disconnect.assert_called_once()


def test_benchmark_no_providers(tmp_path, monkeypatch):
    _minimal_config(tmp_path, monkeypatch)

    with patch("vpnctl.cli.build_providers", return_value=[]):
        runner = CliRunner()
        result = runner.invoke(main, ["benchmark"])

    assert result.exit_code == 1


def test_connect_named_provider(tmp_path, monkeypatch):
    _minimal_config(tmp_path, monkeypatch)

    mock_warp = MagicMock()
    mock_warp.provider_id = "warp-masque"
    mock_warp.is_control = False
    mock_warp.probe.return_value = _make_result(
        mock_warp.provider_id, 24.0, 90.0
    )
    mock_warp.handshake_age.return_value = 2
    mock_wg = MagicMock()
    mock_wg.provider_id = "warp-wireguard"
    mock_wg.is_control = False
    mock_wg.probe.return_value = _make_result(
        mock_wg.provider_id, 24.0, 90.0
    )
    mock_wg.handshake_age.return_value = 2
    mock_wg.connect.return_value = None

    with patch("vpnctl.cli.build_providers", return_value=[mock_warp, mock_wg]):
        runner = CliRunner()
        result = runner.invoke(main, ["connect", "warp-wireguard"])

    assert result.exit_code == 0
    mock_wg.connect.assert_called_once()
    mock_warp.connect.assert_not_called()


def test_connect_disconnects_other_active_provider(tmp_path, monkeypatch):
    _minimal_config(tmp_path, monkeypatch)

    active = MagicMock()
    active.provider_id = "warp-masque"
    active.is_control = False
    active.probe.return_value = _make_result(
        active.provider_id, 24.0, 90.0
    )
    active.handshake_age.return_value = 2
    active.status.return_value = ProviderStatus.CONNECTED

    target = MagicMock()
    target.provider_id = "warp-wireguard"
    target.is_control = False
    target.probe.return_value = _make_result(
        target.provider_id, 24.0, 90.0
    )
    target.handshake_age.return_value = 2
    target.status.return_value = ProviderStatus.DISCONNECTED
    target.connect.return_value = None

    with patch("vpnctl.cli.build_providers", return_value=[active, target]):
        runner = CliRunner()
        result = runner.invoke(main, ["connect", "warp-wireguard"])

    assert result.exit_code == 0
    active.disconnect.assert_called_once()
    target.connect.assert_called_once()


def test_docker_smoke_test_invokes_runner(tmp_path, monkeypatch):
    _minimal_config(tmp_path, monkeypatch)

    fake_result = MagicMock()
    fake_result.public_ip = "3.134.65.158"

    with patch("vpnctl.cli.run_docker_smoke", return_value=fake_result) as mock_run:
        runner = CliRunner()
        result = runner.invoke(main, ["docker-smoke-test"])

    assert result.exit_code == 0
    mock_run.assert_called_once()
    assert "3.134.65.158" in result.output


# ---------------------------------------------------------------------------
# split-tunnel
#
# Every command in this group used to raise NameError: cli.py read and wrote
# TOML without importing either library. Nothing caught it because nothing
# invoked the group, so these cover the whole round trip.
# ---------------------------------------------------------------------------


def _split_tunnel_config(tmp_path: Path, monkeypatch, body: str) -> Path:
    cfg = tmp_path / "config.toml"
    cfg.write_text(body)
    monkeypatch.setattr("vpnctl.config._CONFIG_FILE", cfg)
    return cfg


def test_split_tunnel_list_reads_the_config(tmp_path, monkeypatch):
    _split_tunnel_config(
        tmp_path,
        monkeypatch,
        '[split_tunnel]\nenabled = true\nexcludes = ["10.0.0.0/8"]\n',
    )
    with patch("vpnctl.cli.list_warp_excludes", return_value=[]):
        result = CliRunner().invoke(main, ["split-tunnel", "list"])
    assert result.exit_code == 0, result.output
    assert "enabled" in result.output
    assert "10.0.0.0/8" in result.output


def test_split_tunnel_list_without_a_config(tmp_path, monkeypatch):
    monkeypatch.setattr("vpnctl.config._CONFIG_FILE", tmp_path / "absent.toml")
    with patch("vpnctl.cli.list_warp_excludes", return_value=[]):
        result = CliRunner().invoke(main, ["split-tunnel", "list"])
    assert result.exit_code == 0, result.output
    assert "No excludes configured" in result.output


def test_split_tunnel_add_then_remove_round_trips(tmp_path, monkeypatch):
    cfg = _split_tunnel_config(tmp_path, monkeypatch, "[policy]\n")

    added = CliRunner().invoke(main, ["split-tunnel", "add", "172.16.0.0/12"])
    assert added.exit_code == 0, added.output
    assert "172.16.0.0/12" in cfg.read_text()

    # Adding it twice must not duplicate the entry.
    again = CliRunner().invoke(main, ["split-tunnel", "add", "172.16.0.0/12"])
    assert again.exit_code == 0, again.output
    assert cfg.read_text().count("172.16.0.0/12") == 1

    removed = CliRunner().invoke(main, ["split-tunnel", "remove", "172.16.0.0/12"])
    assert removed.exit_code == 0, removed.output
    assert "172.16.0.0/12" not in cfg.read_text()


def test_split_tunnel_enable_and_disable_persist(tmp_path, monkeypatch):
    cfg = _split_tunnel_config(tmp_path, monkeypatch, "[policy]\n")

    assert CliRunner().invoke(main, ["split-tunnel", "enable"]).exit_code == 0
    assert "enabled = true" in cfg.read_text()

    assert CliRunner().invoke(main, ["split-tunnel", "disable"]).exit_code == 0
    assert "enabled = false" in cfg.read_text()


def test_results_table_keeps_its_columns_aligned(capsys):
    """The rank cell must not be a glyph whose width terminals disagree on."""
    from vpnctl.cli import _print_results_table

    _print_results_table([_make_result("direct", 13.1, 96.16)])
    lines = [line for line in capsys.readouterr().out.splitlines() if line.strip()]
    header = next(line for line in lines if "Provider" in line)
    row = next(line for line in lines if "direct" in line)
    assert row.index("direct") == header.index("Provider")
    assert row.lstrip().startswith("1")


# ---------------------------------------------------------------------------
# connect must not report success on a tunnel that carries nothing
# ---------------------------------------------------------------------------


def _wg_adapter(**kwargs):
    from vpnctl.providers.wg_custom import WgCustomAdapter

    defaults = dict(
        endpoint="203.0.113.10:51820",
        public_key="B" * 43 + "=",
        private_key="A" * 43 + "=",
        address="10.8.0.2/32",
    )
    defaults.update(kwargs)
    return WgCustomAdapter(**defaults)


def test_handshake_age_is_none_when_the_peer_has_never_answered():
    adapter = _wg_adapter()
    with patch.object(adapter, "_resolve_real_interface", return_value="utun7"):
        # wg reports a zero timestamp for a peer that has never been heard from.
        with patch.object(adapter, "_wg_show_field", return_value="PEERKEY\t0\n"):
            assert adapter.handshake_age() is None


def test_handshake_age_reports_seconds_since_the_newest_peer():
    import time as _time

    adapter = _wg_adapter()
    now = int(_time.time())
    with patch.object(adapter, "_resolve_real_interface", return_value="utun7"):
        with patch.object(
            adapter,
            "_wg_show_field",
            return_value=f"OLDPEER\t{now - 300}\nNEWPEER\t{now - 4}\n",
        ):
            age = adapter.handshake_age()
    assert age is not None and age <= 6


def test_connect_tears_down_a_tunnel_that_never_hands_shook(monkeypatch):
    """The failure mode that leaves a machine with no internet.

    wg-quick up succeeds, the default route moves onto the interface, and the
    peer never answers. Reporting connected here is worse than failing.
    """
    from vpnctl.providers.base import ProviderStatus
    from vpnctl.providers import wg_custom as wg

    monkeypatch.setattr(wg, "_HANDSHAKE_TIMEOUT", 0.2)
    monkeypatch.setattr(wg, "_CONNECT_TIMEOUT", 0.2)
    monkeypatch.setattr(wg, "get_default_gateway", lambda: "192.168.1.1")

    adapter = _wg_adapter()
    torn_down = []

    ok = MagicMock(returncode=0, stdout="", stderr="")
    with patch("shutil.which", return_value="/opt/homebrew/bin/wg-quick"), \
         patch("subprocess.run", return_value=ok), \
         patch.object(adapter, "status", return_value=ProviderStatus.CONNECTED), \
         patch.object(adapter, "_resolve_real_interface", return_value="utun7"), \
         patch.object(adapter, "_latest_handshake", return_value=None), \
         patch.object(adapter, "disconnect", side_effect=lambda: torn_down.append(1)):
        with pytest.raises(RuntimeError) as exc:
            adapter.connect()

    assert torn_down, "a tunnel that never hands shook must be torn down"
    message = str(exc.value)
    assert "never" in message and "answered" in message
    assert "back on its own connection" in message
    assert "docker-smoke-test" in message


def test_connect_succeeds_once_the_peer_answers(monkeypatch):
    from vpnctl.providers.base import ProviderStatus
    from vpnctl.providers import wg_custom as wg

    monkeypatch.setattr(wg, "get_default_gateway", lambda: "192.168.1.1")
    adapter = _wg_adapter()
    ok = MagicMock(returncode=0, stdout="", stderr="")
    with patch("shutil.which", return_value="/opt/homebrew/bin/wg-quick"), \
         patch("subprocess.run", return_value=ok), \
         patch.object(adapter, "status", return_value=ProviderStatus.CONNECTED), \
         patch.object(adapter, "_resolve_real_interface", return_value="utun7"), \
         patch.object(adapter, "_latest_handshake", return_value=2):
        adapter.connect()  # must not raise


def test_connect_never_picks_the_unprotected_control(tmp_path, monkeypatch):
    """The worst possible bug in a VPN client.

    "direct" measures the connection with no tunnel in it, so it is usually
    the fastest row in a benchmark: no encryption and no extra hop to pay
    for. Ranking by score alone therefore hands the win to the one option
    that provides no protection, and connect would report success while
    leaving the machine exactly as exposed as before.
    """
    _minimal_config(tmp_path, monkeypatch)

    # direct scores highest, as it usually will.
    results = [
        _make_result("direct", 12.0, 98.0),
        _make_result("warp-wireguard", 40.0, 61.0),
    ]

    direct = MagicMock()
    direct.provider_id = "direct"
    direct.is_control = True
    warp = MagicMock()
    warp.provider_id = "warp-wireguard"
    warp.is_control = False
    warp.probe.return_value = _make_result(
        warp.provider_id, 24.0, 90.0
    )
    warp.handshake_age.return_value = 2

    with patch("vpnctl.cli.load_results", return_value=results), \
         patch("vpnctl.cli.build_providers", return_value=[direct, warp]):
        result = CliRunner().invoke(main, ["connect"])

    assert result.exit_code == 0, result.output
    warp.connect.assert_called_once()
    direct.connect.assert_not_called()
    assert "warp-wireguard" in result.output


def test_pick_winner_excludes_controls_without_being_told():
    """A caller holding only saved results still has to be safe."""
    from vpnctl.selector import pick_winner

    results = [
        _make_result("direct", 12.0, 98.0),
        _make_result("warp-wireguard", 40.0, 61.0),
    ]
    winner = pick_winner(results)
    assert winner is not None
    assert winner.provider_id == "warp-wireguard"


def test_pick_winner_returns_nothing_when_only_a_control_succeeded():
    """Better to say there is no tunnel than to offer the absence of one."""
    from vpnctl.selector import pick_winner

    results = [
        _make_result("direct", 12.0, 98.0),
        _make_result("warp-wireguard", 0.0, 0.0, error="no handshake"),
    ]
    assert pick_winner(results) is None


def test_status_says_plainly_when_nothing_is_protected(tmp_path, monkeypatch):
    """The control reports connected because the plain path always is.

    Read as a provider row that looks like "you are on a VPN", which is
    exactly what it is not.
    """
    _minimal_config(tmp_path, monkeypatch)

    direct = MagicMock()
    direct.provider_id = "direct"
    direct.is_control = True
    direct.status.return_value = ProviderStatus.CONNECTED
    warp = MagicMock()
    warp.provider_id = "warp-wireguard"
    warp.is_control = False
    warp.probe.return_value = _make_result(
        warp.provider_id, 24.0, 90.0
    )
    warp.handshake_age.return_value = 2
    warp.status.return_value = ProviderStatus.DISCONNECTED

    with patch("vpnctl.cli.build_providers", return_value=[direct, warp]), \
         patch("vpnctl.cli.load_results", return_value=[]):
        result = CliRunner().invoke(main, ["status"])

    assert result.exit_code == 0, result.output
    assert "not protected" in result.output
    assert "control" in result.output


def test_status_is_quiet_when_a_tunnel_is_up(tmp_path, monkeypatch):
    _minimal_config(tmp_path, monkeypatch)

    warp = MagicMock()
    warp.provider_id = "warp-wireguard"
    warp.is_control = False
    warp.probe.return_value = _make_result(
        warp.provider_id, 24.0, 90.0
    )
    warp.handshake_age.return_value = 2
    warp.status.return_value = ProviderStatus.CONNECTED

    with patch("vpnctl.cli.build_providers", return_value=[warp]), \
         patch("vpnctl.cli.load_results", return_value=[]):
        result = CliRunner().invoke(main, ["status"])

    assert result.exit_code == 0, result.output
    assert "not protected" not in result.output


def test_public_split_tunnel_excludes_are_flagged():
    """Private ranges are housekeeping. Public ones are unprotected traffic."""
    from vpnctl.split_tunnel import public_excludes

    excludes = [
        "192.168.0.0/16",   # the LAN
        "10.0.0.0/8",       # ditto
        "172.16.0.0/12",    # ditto
        "100.64.0.0/10",    # CGNAT, which Tailscale uses
        "34.107.0.0/16",    # public: this one leaves the tunnel
        "162.159.0.0/16",   # public
    ]
    assert public_excludes(excludes) == ["34.107.0.0/16", "162.159.0.0/16"]


def test_a_single_public_host_counts_as_a_leak():
    from vpnctl.split_tunnel import public_excludes

    assert public_excludes(["8.8.8.8/32"]) == ["8.8.8.8/32"]
    assert public_excludes(["192.168.1.5/32"]) == []


def test_an_unparseable_exclude_is_reported_not_ignored():
    """It is not working as a route either, so silence would be wrong."""
    from vpnctl.split_tunnel import public_excludes

    assert public_excludes(["not-a-cidr"]) == ["not-a-cidr"]


def test_doctor_warns_about_public_excludes(tmp_path, monkeypatch):
    cfg = tmp_path / "config.toml"
    cfg.write_text(
        "[split_tunnel]\nenabled = true\n"
        'excludes = ["192.168.0.0/16", "34.107.0.0/16"]\n'
    )
    monkeypatch.setattr("vpnctl.config._CONFIG_FILE", cfg)

    adapter = MagicMock()
    adapter.provider_id = "warp-wireguard"
    adapter.is_control = False
    adapter.probe.return_value = _make_result(
        adapter.provider_id, 24.0, 90.0
    )
    adapter.handshake_age.return_value = 2
    adapter.doctor.return_value = DoctorResult(
        provider_id="warp-wireguard", ok=True
    )

    with patch("vpnctl.cli.build_providers", return_value=[adapter]):
        result = CliRunner().invoke(main, ["doctor"])

    assert result.exit_code == 0, result.output
    assert "34.107.0.0/16" in result.output
    assert "not protected" in result.output
    # The private range is not worth mentioning, and mentioning it would bury
    # the one that matters.
    assert "192.168.0.0/16" not in result.output


def test_connect_does_not_benchmark_when_there_is_no_ranking(tmp_path, monkeypatch):
    """Connect connects.

    It used to run a full benchmark whenever nothing was cached, which meant
    the first thing a new user asked for took a couple of minutes and a
    password prompt per provider before anything happened. Benchmarking is a
    separate thing you choose to do.
    """
    _minimal_config(tmp_path, monkeypatch)

    warp = MagicMock()
    warp.provider_id = "warp-wireguard"
    warp.is_control = False
    warp.probe.return_value = _make_result(
        warp.provider_id, 24.0, 90.0
    )
    warp.handshake_age.return_value = 2
    direct = MagicMock()
    direct.provider_id = "direct"
    direct.is_control = True

    with patch("vpnctl.cli.load_results", return_value=[]), \
         patch("vpnctl.cli.build_providers", return_value=[direct, warp]), \
         patch("vpnctl.cli.run_benchmark", side_effect=AssertionError("benchmarked!")):
        result = CliRunner().invoke(main, ["connect"])

    assert result.exit_code == 0, result.output
    warp.connect.assert_called_once()
    direct.connect.assert_not_called()


def test_connect_says_so_when_nothing_is_enabled(tmp_path, monkeypatch):
    _minimal_config(tmp_path, monkeypatch)
    direct = MagicMock()
    direct.provider_id = "direct"
    direct.is_control = True

    with patch("vpnctl.cli.load_results", return_value=[]), \
         patch("vpnctl.cli.build_providers", return_value=[direct]):
        result = CliRunner().invoke(main, ["connect"])

    assert result.exit_code == 1
    assert "setup" in result.output


def test_disconnect_does_not_claim_to_have_disconnected_the_control(tmp_path, monkeypatch):
    """The control is not a tunnel, and it is what you are back on afterwards.

    Its status() always reports connected, because the plain connection is
    always there, so a loop over every provider announced "direct
    disconnected" for something it had not touched and could not touch: the
    exact opposite of what had just happened.
    """
    _minimal_config(tmp_path, monkeypatch)

    direct = MagicMock()
    direct.provider_id = "direct"
    direct.is_control = True
    direct.status.return_value = ProviderStatus.CONNECTED
    warp = MagicMock()
    warp.provider_id = "warp-wireguard"
    warp.is_control = False
    warp.probe.return_value = _make_result(
        warp.provider_id, 24.0, 90.0
    )
    warp.handshake_age.return_value = 2
    warp.status.return_value = ProviderStatus.CONNECTED

    with patch("vpnctl.cli.build_providers", return_value=[direct, warp]):
        result = CliRunner().invoke(main, ["disconnect"])

    assert result.exit_code == 0, result.output
    warp.disconnect.assert_called_once()
    direct.disconnect.assert_not_called()
    assert "direct disconnected" not in result.output
    # The action worked, so it says so plainly rather than being coloured as
    # a warning for where it left you.
    assert "warp-wireguard disconnected successfully" in result.output
    # And it still says what you are back on, on its own line.
    assert "plain connection" in result.output
    assert "not\nprotected" in result.output or "not protected" in result.output


def test_connect_does_not_claim_to_disconnect_the_control_first(tmp_path, monkeypatch):
    _minimal_config(tmp_path, monkeypatch)

    direct = MagicMock()
    direct.provider_id = "direct"
    direct.is_control = True
    direct.status.return_value = ProviderStatus.CONNECTED
    warp = MagicMock()
    warp.provider_id = "warp-wireguard"
    warp.is_control = False
    warp.probe.return_value = _make_result(
        warp.provider_id, 24.0, 90.0
    )
    warp.handshake_age.return_value = 2
    warp.status.return_value = ProviderStatus.DISCONNECTED

    with patch("vpnctl.cli.load_results", return_value=[]), \
         patch("vpnctl.cli.build_providers", return_value=[direct, warp]):
        result = CliRunner().invoke(main, ["connect"])

    assert result.exit_code == 0, result.output
    assert "Disconnecting direct" not in result.output
    direct.disconnect.assert_not_called()


def test_an_ipv6_exclude_does_not_crash_the_leak_review():
    """subnet_of raises TypeError across address families.

    That is not the ValueError the loop catches, so every IPv6 entry used to
    crash the review outright, and there were no IPv6 private ranges either,
    so an ordinary IPv6 LAN exclude would have been called a public leak.
    """
    from vpnctl.split_tunnel import public_excludes

    assert public_excludes(["fd00::/8"]) == []
    assert public_excludes(["fe80::/10"]) == []
    assert public_excludes(["::1/128"]) == []
    assert public_excludes(["2001:db8::/32"]) == ["2001:db8::/32"]
    assert public_excludes(["10.0.0.0/8", "fd00::/8", "2001:db8::/32"]) == [
        "2001:db8::/32"
    ]


def test_container_output_is_not_parsed_as_markup():
    """wg-quick prefixes every command it echoes with [#].

    Printed through a markup f-string, rich ate those labels, and a stray
    closing tag in remote text raised MarkupError in place of the error the
    user was supposed to read.
    """
    from rich.console import Console

    from vpnctl import render

    console = Console(
        width=80, record=True, force_terminal=False, theme=render.THEME
    )
    hostile = "[#] ip link add dev wgsmoke\n[/bad] not a tag"
    # style= does not stop rich parsing a str: it applies the style
    # underneath the markup it has already interpreted. Only a Text is
    # literal, which is what the call sites pass.
    console.print(Text(hostile), style="muted")
    out = console.export_text()
    assert "[#]" in out
    assert "[/bad]" in out

    with pytest.raises(Exception):
        # And this is what those call sites used to do.
        Console(width=80, force_terminal=False).print(f"[bad]{hostile}[/bad]")
