from concurrent.futures import Future
from dataclasses import asdict
from pathlib import Path
from types import SimpleNamespace

import click
import pytest
from click.testing import CliRunner

from vpnctl.cli import main
from vpnctl.controls import ControlError
from vpnctl.tui_app import App
from vpnctl.tui_screen import Key, layout
from vpnctl.warp_client import MODES


class Immediate:
    def submit(self, operation):
        future = Future()
        try:
            future.set_result(operation())
        except Exception as error:
            future.set_exception(error)
        return future


class Fixture:
    def __init__(self):
        self.calls = []
        self.active = "warp"
        self.pref = "warp"
        self.mode = "warp"
        self.external = True
        self.fail = False

    def snapshot(self):
        self.calls.append(("status",))
        return {
            "active_provider": self.active,
            "provider": self.pref,
            "selected_mode": self.mode,
            "warp": {
                "status": "connected" if self.active == "warp" else "disconnected",
                "mode": self.mode, "available": True, "locked": False, "external_control": self.external,
                "owned": bool(self.active and not self.external), "message": "", "protocol": "MASQUE",
            },
            "wireguard": {"state": "disconnected", "ready": True, "owned": False, "message": ""},
            "modes": [{**asdict(mode), "supported": mode.id != "proxy"} for mode in MODES.values()],
        }

    def choose(self, **values):
        self.calls.append(("choose", values))
        self.pref = values.get("provider", self.pref)
        self.mode = values.get("mode", self.mode)

    def on(self, **values):
        self.calls.append(("on", values))
        if self.fail:
            self.active = ""
            raise ControlError("WARP mode changed. Refresh to continue.")
        self.active = values["provider"]
        self.mode = values.get("mode") or self.mode

    def off(self, **values):
        self.calls.append(("off", values))
        self.active = ""

    def preview_external_warp(self):
        self.calls.append(("preview",))
        return SimpleNamespace(summary=MODES[self.mode].name)

    def disconnect_external_warp(self, offer):
        self.calls.append(("external-off", offer.summary))
        self.active = ""
        self.external = False

    def inspector(self, **flags):
        self.calls.append(("inspect", flags))
        reveal = flags.get("show_addresses") or flags.get("public")
        return {"schema": 1, "redacted": not reveal, "rows": [
            {"title": "Routes", "section": "Routing", "state": "observed",
             "value": "192.0.2.24" if reveal else "One default route", "next_step": "",
             "source": "fixture", "timestamp": "fixed"},
        ]}

    def ping(self):
        self.calls.append(("ping",))
        return 24.2, 2.7, 0.0

    def importer(self, path):
        self.calls.append(("import", path.name))


@pytest.fixture
def environment():
    backend = Fixture()
    terminal = SimpleNamespace(discard_keys=lambda: None)
    app = App(click.Context(main), terminal, Immediate(), controls=backend,
              inspector=backend.inspector, importer=backend.importer, ping=backend.ping)
    app.refresh()
    app._finish()
    return app, backend


def key(app, name, text=""):
    view = app.view()
    app.handle(Key(name, text), view, layout(view, 80, 24))
    while app.job:
        app._finish()


def test_browsing_other_pages_and_refresh_has_no_network_mutation(environment):
    app, backend = environment
    for _ in range(3):
        app.view()
    key(app, "right")
    assert app.page.name == "home"
    key(app, "down")
    key(app, "right")
    assert app.page.name == "mode"
    key(app, "text", "r")
    key(app, "text", "?")
    assert app.page.name == "help"
    key(app, "escape")
    key(app, "escape")
    assert app.page.name == "home"
    assert backend.calls == [("status",), ("status",)]


def test_external_confirm_default_can_cancel_and_paste_never_executes(environment):
    app, backend = environment
    key(app, "enter")
    assert app.page.name == "confirm"
    key(app, "paste", "y\r")
    assert app.page.index == 0
    key(app, "enter")
    assert app.page.name == "home" and backend.active == "warp"
    assert all(call[0] != "external-off" for call in backend.calls)
    key(app, "enter")
    key(app, "text", "y")
    assert backend.active == "warp"
    key(app, "enter")
    assert backend.calls.count(("external-off", "Traffic and DNS (UDP)")) == 1
    assert app.view().items[0].title == "Connect"
    key(app, "enter")
    assert app.view().items[0].title == "Disconnect"
    key(app, "enter")
    assert backend.active == ""


def test_active_mode_has_two_steps_and_rechecks_the_original_session(environment):
    app, backend = environment
    backend.external = False
    app.refresh()
    app._finish()
    app.open("mode", "WARP mode")
    assert app.view().items[app.page.index].tag == "Active · next"
    key(app, "down")
    assert "Active now and for the next connection: Traffic and DNS (UDP)." in app.view().subtitle
    key(app, "enter")
    assert app.page.name == "confirm"
    backend.active = ""
    key(app, "text", "y")
    key(app, "enter")
    assert "connection changed" in app.notice
    assert not any(call[0] == "on" for call in backend.calls)
    assert app.view().status == "Disconnected"


def test_mode_unavailable_stays_visible_and_never_saves(environment):
    app, backend = environment
    app.open("mode", "WARP mode")
    app.page.index = list(MODES).index("proxy")
    assert app.view().items[app.page.index].title == "Local proxy"
    key(app, "enter")
    assert "Unavailable" in app.notice
    assert not any(call[0] == "choose" for call in backend.calls)


def test_inspector_tabs_passive_default_and_confirmed_tests(environment):
    app, backend = environment
    app.open("inspector", "Network Inspector")
    app._finish()
    assert len(backend.calls) == 2 and not backend.calls[-1][1]["active"]
    for _ in range(3):
        key(app, "tab")
    key(app, "enter")
    assert app.page.name == "confirm"
    key(app, "escape")
    assert len(backend.calls) == 2
    key(app, "enter")
    key(app, "text", "y")
    key(app, "enter")
    assert backend.calls[-1][1]["active"]
    key(app, "text", "r")
    assert not backend.calls[-1][1]["active"]


def test_private_results_never_replace_redacted_export(environment, tmp_path):
    app, _ = environment
    app.open("inspector", "Network Inspector")
    app._finish()
    app._inspect(addresses=True)
    app._finish()
    assert "192.0.2.24" in app.report["rows"][0]["value"]
    assert "192.0.2.24" not in app.export_report["rows"][0]["value"]
    app._export()
    assert app.page.name == "edit"
    path = tmp_path / "review.json"
    key(app, "clear")
    key(app, "paste", str(path))
    key(app, "enter")
    assert "192.0.2.24" not in path.read_text()
    app.back()
    assert app.report is None


def test_local_profile_prompt_accepts_path_paste_and_can_cancel(environment):
    app, backend = environment
    app._import()
    key(app, "paste", "/private/a real profile.conf")
    key(app, "escape")
    assert not any(call[0] == "import" for call in backend.calls)
    app._import()
    key(app, "paste", "/private/a real profile.conf")
    key(app, "enter")
    assert ("import", "a real profile.conf") in backend.calls
    assert "/private" not in app.notice


def test_monitor_does_not_sample_until_confirmed_and_stops_on_back(environment):
    app, backend = environment
    app.open("monitor", "Live monitor")
    key(app, "text", "r")
    assert ("ping",) not in backend.calls
    key(app, "enter")
    key(app, "text", "y")
    key(app, "enter")
    assert app.sampling
    app._probe()
    app._finish()
    assert ("ping",) in backend.calls
    assert "24.2 ms" in [row.tag for row in app.view().items]
    key(app, "escape")
    assert not app.sampling


@pytest.mark.parametrize("command", [[], ["tui"], ["setup"], ["mode", "--pick"], ["inspect", "--interactive"]])
def test_no_tty_entry_points_exit_cleanly_without_provider_reads(monkeypatch, command):
    def network():
        raise AssertionError("An interactive command must check the terminal first.")
    monkeypatch.setattr("vpnctl.cli.Controls", network)
    result = CliRunner().invoke(main, command)
    assert result.exit_code == 2
    assert "needs an interactive terminal" in result.output
