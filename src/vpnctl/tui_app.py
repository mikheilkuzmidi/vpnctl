"""Interactive terminal entry points. Reads and confirmed actions share one screen."""

from __future__ import annotations

import contextlib
import io
import json
import os
import signal
import sys
import time
from collections import deque
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Callable

import click

from vpnctl import menu_model
from vpnctl.controls import CUSTOM_SCOPE, ControlError, Controls
from vpnctl.inspector import inspect_network
from vpnctl.menu import MenuEntry
from vpnctl.profile import ProfileError, import_profile
from vpnctl.tui import _quick_ping, _sparkline
from vpnctl.tui_screen import Frame, Item, Key, NotATerminal, Terminal, View, layout, safe
from vpnctl.warp_client import MODES


_PROVIDER_NAMES = {"warp": "Cloudflare WARP", "wireguard": "Custom WireGuard"}
_SECTIONS = {
    "Overview": ("Connection", "Routing"),
    "Interfaces": ("Interfaces",),
    "DNS and proxy": ("DNS and proxy",),
    "Tests": ("Connectivity tests",),
    "Comparison": ("Comparison",),
    "Actions": (),
}
_LEGACY_CONFIRM = {
    "benchmark": "Benchmarking temporarily changes connections while it measures candidates.",
    "diagnose": "Send connectivity probes to the endpoints listed by the diagnostic command.",
    "docker-smoke-test": "Run the provider's test in Docker. The container may contact its VPN endpoint.",
    "transport test": "Run the existing local Docker transport test.",
    "watch": "Start the legacy watcher. It may send probes. Ctrl+C returns to this screen.",
    "split-tunnel add": "Save this exclusion in your vpnctl configuration.",
    "split-tunnel remove": "Remove this exclusion from your vpnctl configuration.",
    "split-tunnel enable": "Enable the configured exclusions for supported legacy providers.",
    "split-tunnel disable": "Disable the configured exclusions for supported legacy providers.",
    "transport set": "Save this transport choice for supported legacy providers.",
}
_LEGACY_TTY = {"benchmark", "watch"}


@dataclass
class Page:
    name: str
    title: str
    index: int = 0
    scroll: int = 0
    detail_scroll: int = 0
    tab: int = 0
    section_indices: dict[int, int] = field(default_factory=dict)
    items: list[Item] = field(default_factory=list)
    body: tuple[str, ...] = ()
    submit: Callable[[str], None] | None = None
    text: str = ""
    cursor: int = 0


@dataclass
class Job:
    label: str
    future: Future
    complete: Callable
    after_error: Callable | None = None
    started: float = field(default_factory=time.monotonic)


def _status_tone(status: str) -> str:
    lowered = status.lower()
    if any(word in lowered for word in ("error", "unavailable", "failed")):
        return "error"
    if any(word in lowered for word in ("connecting", "needed", "progress", "disconnecting")):
        return "warn"
    if any(word in lowered for word in ("connected", "active")):
        return "ok" if "disconnected" not in lowered else "muted"
    return "muted"


class App:
    def __init__(self, ctx: click.Context, terminal: Terminal, executor: ThreadPoolExecutor, *,
                 controls: Controls, inspector=inspect_network, ping=_quick_ping, importer=import_profile):
        self.ctx = ctx
        self.terminal = terminal
        self.executor = executor
        self.controls = controls
        self.inspector = inspector
        self.ping = ping
        self.importer = importer
        self.state: dict | None = None
        self.notice = ""
        self.job: Job | None = None
        self.quitting = False
        self.pages = [Page("home", "Connection")]
        self.report: dict | None = None
        self.export_report: dict | None = None
        self.test_report: dict | None = None
        self.comparison_report: dict | None = None
        self.baseline: dict | None = None
        self.sampling = False
        self.next_probe = 0.0
        self.samples: deque = deque(maxlen=32)
        self.speed: dict | None = None

    @property
    def page(self) -> Page:
        return self.pages[-1]

    def open(self, name: str, title: str):
        self.pages.append(Page(name, title))
        self.notice = ""
        if name == "mode" and self.state:
            state = self.state["warp"]
            mode = state["mode"] if state["status"] == "connected" else self.state["selected_mode"]
            if mode in MODES:
                self.page.index = list(MODES).index(mode)
        elif name == "providers" and self.state and self.state["provider"] == "wireguard":
            self.page.index = 1
        if name == "inspector" and self.report is None and self.state is not None:
            self._inspect()

    def back(self):
        if len(self.pages) == 1:
            self.quitting = True
            return
        leaving = self.pages.pop()
        if leaving.name == "monitor":
            self.sampling = False
        if leaving.name == "inspector":
            if self.report and not self.report["redacted"]:
                self.report = None
            if self.test_report and not self.test_report["redacted"]:
                self.test_report = None
        self.notice = ""

    def text_page(self, title: str, lines: tuple[str, ...]):
        self.open("text", title)
        self.page.body = lines

    def edit(self, title: str, note: str, submit: Callable[[str], None], default: str = ""):
        self.open("edit", title)
        self.page.body = (note,)
        self.page.text = default
        self.page.cursor = len(default)
        self.page.submit = submit

    def confirm(self, title: str, note: str, label: str, action: Callable[[], None]):
        self.open("confirm", title)
        self.page.body = (note,)
        self.page.items = [Item("Cancel", note, action=self.back), Item(label, note, action=action)]

    def _start(self, label, run, complete, after_error=None):
        self.notice = ""
        self.job = Job(label, self.executor.submit(run), complete, after_error)

    def _finish(self):
        if self.job is None or not self.job.future.done():
            return
        job = self.job
        self.job = None
        try:
            job.complete(job.future.result())
        except (ControlError, ProfileError) as error:
            self.notice = str(error)
            if job.after_error:
                job.after_error()
        except (OSError, ValueError):
            self.notice = "Could not finish the action. Check the current state and try again."
            if job.after_error:
                job.after_error()
        except Exception:
            # Tool stderr may include network data. Keep unexpected failures generic.
            self.notice = "Action failed. Review the current state or use the corresponding CLI command."
            if job.after_error:
                job.after_error()
        finally:
            self.terminal.discard_keys()

    def refresh(self, *, keep_notice=False):
        previous = self.notice if keep_notice else ""
        def received(state):
            self.state = state
            self.notice = previous
            if self.page.name == "inspector" and self.report is None:
                self._inspect()
        self._start("Reading connection…", self.controls.snapshot, received)

    def _mutate(self, label, action, success, *, tty=False):
        if tty:
            self.notice = label
            self.paint()
            try:
                with self.terminal.suspend():
                    click.echo("vpnctl / " + label.rstrip("…"))
                    action()
                self.notice = success
            except (KeyboardInterrupt, click.Abort, EOFError):
                self.notice = "Action canceled. Readback follows."
            except (ControlError, ProfileError) as error:
                self.notice = str(error)
            except (OSError, ValueError):
                self.notice = "Could not finish the action. Check the connection state."
            self.refresh(keep_notice=True)
            return

        def run():
            message = success
            try:
                action()
            except (ControlError, ProfileError) as error:
                message = str(error)
            except (OSError, ValueError):
                message = "Could not finish the action. Check the connection state."
            try:
                return self.controls.snapshot(), message
            except (ControlError, OSError):
                return None, message + " State unavailable. Press r to retry."
        def applied(result):
            self.state, self.notice = result
        self._start(label, run, applied, lambda: self.refresh(keep_notice=True))

    def _external(self):
        def offer_ready(offer):
            def confirmed():
                self.back()
                self._mutate("Disconnecting WARP…", lambda: self.controls.disconnect_external_warp(offer),
                             "Cloudflare WARP disconnected.")
            self.confirm("Disconnect WARP", f"{offer.summary} is active. Traffic will use the available system routes.",
                         "Disconnect WARP", confirmed)
        self._start("Checking the running WARP session…", self.controls.preview_external_warp, offer_ready)

    def _connection(self) -> Item:
        if self.state is None:
            return Item("Connect", "Read the current connection to enable this action.", enabled=False)
        active = self.state.get("active_provider")
        selected = self.state["provider"]
        provider = active or selected
        warp = self.state["warp"]
        wg = self.state["wireguard"]
        active_mode = MODES.get(warp["mode"]) if active == "warp" else None
        scope = active_mode.scope if active_mode else CUSTOM_SCOPE if active == "wireguard" else ""
        consequence = "Traffic then uses the available system routes."
        if active == "warp" and warp["status"] != "connected":
            return Item("Connection in progress", "Wait for Cloudflare WARP, then refresh status.", enabled=False)
        if active == "warp" and not warp["owned"]:
            if warp.get("external_control"):
                return Item("Disconnect WARP...", "Started in the Cloudflare WARP app.",
                            details=tuple(filter(None, (scope, "Confirm the current session to disconnect.", consequence))),
                            action=self._external)
            return Item("Connection details", "Manage this connection in the Cloudflare WARP app.",
                        action=lambda: self.open("inspector", "Network Inspector"), navigates=True)
        if active == "wireguard" and not wg["owned"]:
            return Item("Connection details", "This WireGuard interface was started outside vpnctl.",
                        action=lambda: self.open("inspector", "Network Inspector"), navigates=True)
        if active == "warp" and warp.get("locked"):
            return Item("Connection details", "Cloudflare policy controls this connection.",
                        action=lambda: self.open("inspector", "Network Inspector"), navigates=True)
        if active:
            return Item("Disconnect", "Started in vpnctl.",
                        details=tuple(filter(None, (scope, consequence))),
                        action=lambda: self._mutate("Disconnecting…", lambda: self.controls.off(provider=provider),
                                                    "Disconnected.", tty=provider == "wireguard"))
        if provider == "wireguard" and not wg["ready"]:
            return Item("Set up WireGuard", wg["message"] or "Import a WireGuard profile before connecting.",
                        action=self._import)
        if provider == "warp" and (warp["status"] != "disconnected" or warp.get("locked")):
            return Item("Connect", warp["message"] or "Check the Cloudflare WARP app or select another provider.",
                        enabled=False)
        mode = self.state.get("selected_mode") if provider == "warp" else None
        scope = MODES[mode].scope if mode in MODES else wg["message"]
        return Item("Connect", "Start " + _PROVIDER_NAMES[provider] + " with the selected settings.",
                    details=(scope,) if scope else (), action=lambda: self._mutate("Connecting…", lambda: self.controls.on(provider=provider, mode=mode),
                                                "Connected.", tty=provider == "wireguard"))

    def _mode(self, mode_id: str):
        if self.state is None:
            return
        warp = self.state["warp"]
        if warp["owned"] and warp["status"] == "connected" and warp["mode"] != mode_id:
            old_mode = warp["mode"]
            def apply():
                latest = self.controls.snapshot()["warp"]
                if not latest["owned"] or latest["status"] != "connected" or latest["mode"] != old_mode:
                    raise ControlError("The connection changed. Refresh and choose the mode again.")
                self.controls.on(provider="warp", mode=mode_id)
            def confirmed():
                self.back()
                self._mutate("Applying WARP mode…", apply, f"{MODES[mode_id].name} is active.")
            self.confirm("Change WARP mode", MODES[mode_id].scope, "Apply " + MODES[mode_id].name, confirmed)
        elif warp["owned"] and warp["status"] == "connected":
            self.notice = "This WARP mode is already active."
        else:
            self._mutate("Saving WARP mode…", lambda: self.controls.choose(mode=mode_id),
                         f"Selected {MODES[mode_id].name} for the next WARP connection.")

    def _mode_items(self) -> list[Item]:
        state = self.state or {}
        warp = state.get("warp", {})
        supported = {item["id"] for item in state.get("modes", []) if item["supported"]}
        selected, active = state.get("selected_mode"), warp.get("mode") if warp.get("status") == "connected" else None
        result = []
        for mode in MODES.values():
            available = mode.id in supported and not warp.get("locked")
            tag = "Active · next" if mode.id == active == selected else (
                "Active" if mode.id == active else "Next" if mode.id == selected else ""
            )
            why = "Available in the installed client." if available else (
                "Cloudflare controls this setting." if warp.get("locked") else "Unavailable in the installed client."
            )
            if available and mode.id != active:
                why = "Enter applies this mode after confirmation." if warp.get("owned") and active else (
                    "Enter saves this for the next WARP connection."
                )
            result.append(Item(mode.name, mode.scope, tag if available else tag or "Unavailable", (why,),
                               lambda mode_id=mode.id: self._mode(mode_id), available))
        return result

    def _provider(self, provider: str):
        self._mutate("Saving provider…", lambda: self.controls.choose(provider=provider),
                     f"{_PROVIDER_NAMES[provider]} selected for the next connection.")

    def _import(self):
        def submitted(value):
            path = Path(value).expanduser()
            self._mutate("Importing WireGuard profile…", lambda: self.importer(path),
                         "WireGuard profile imported. Select Custom WireGuard to use it.")
        self.edit("Import WireGuard profile", "Enter the path to a single-peer .conf file.", submitted)

    def _provider_items(self) -> list[Item]:
        state = self.state or {}
        wg = state.get("wireguard", {})
        warp = state.get("warp", {})
        selected = state.get("provider")
        return [
            Item("Cloudflare WARP", "Select the installed Cloudflare client for the next connection.",
                 "Selected" if selected == "warp" else "Ready" if warp.get("available") else "Unavailable",
                 (warp.get("message") or "Register through the Cloudflare WARP app.",),
                 lambda: self._provider("warp")),
            Item("Custom WireGuard", "Use your own provider's WireGuard profile.",
                 "Selected" if selected == "wireguard" else "Ready" if wg.get("ready") else "Needs profile",
                 (wg.get("message") or "Requires wg and wg-quick.",), lambda: self._provider("wireguard")),
            Item("Import WireGuard profile…", "Read a local .conf file. Hook commands are rejected.", action=self._import),
            Item("Provider setup", "See requirements or configure a provider.",
                 action=lambda: self.open("setup", "Provider setup"), navigates=True),
        ]

    def _setup_items(self) -> list[Item]:
        def manual():
            from vpnctl.setup_wizard import _configure_own_server
            self._setup_legacy("Manual WireGuard profile", _configure_own_server, terminal=True)

        def registration(title, func):
            def approved():
                self.back()
                self._setup_legacy(title, func)
            self.confirm(title, "Contact the provider and save a local client registration.", "Continue", approved)

        from vpnctl.setup_wizard import _configure_riseup, _configure_warp
        return [
            Item("Official Cloudflare client", "Install and register in Cloudflare WARP. Select it here when ready.",
                 action=lambda: self._provider("warp")),
            Item("Import a WireGuard profile…", "Use a single-peer .conf file from your provider or server.",
                 action=self._import),
            Item("Manual WireGuard profile…", "Enter endpoint and keys locally. The private key input is hidden.",
                 action=manual),
            Item("Legacy WARP registration…", "Register the existing legacy WireGuard adapter.",
                 action=lambda: registration("Legacy WARP registration", _configure_warp)),
            Item("Riseup OpenVPN setup…", "Fetch a client certificate and gateway list from Riseup.",
                 action=lambda: registration("Riseup OpenVPN setup", _configure_riseup)),
        ]

    def _setup_legacy(self, title, configure, *, terminal=False):
        from vpnctl import render
        if terminal:
            result = False
            try:
                with self.terminal.suspend():
                    click.echo("vpnctl / " + title)
                    result = configure(render.console())
            except (click.Abort, KeyboardInterrupt, EOFError, OSError):
                self.notice = "Setup canceled or unavailable."
            else:
                self.notice = "Provider saved." if result else "Setup did not complete."
            self.refresh(keep_notice=True)
        else:
            # Enrollment output can include device addresses. The setup screen
            # displays only the outcome, including when registration fails.
            def run():
                from rich.console import Console
                return configure(Console(file=io.StringIO(), color_system=None))
            def complete(ok):
                self.notice = "Provider saved." if ok else "Setup did not complete. Check the provider requirements."
                self.refresh(keep_notice=True)
            self._start("Contacting provider…", run, complete)

    def _inspect(self, *, active=False, throughput=False, public=False, addresses=False, compare=False, save=False):
        def run():
            return self.inspector(active=active, throughput=throughput, public=public, show_addresses=addresses,
                                  baseline=self.baseline if compare else None, controls=self.controls)
        def received(report):
            if active:
                self.test_report = report
                self._set_section(3)
            elif compare:
                self.comparison_report = report
                self._set_section(4)
            else:
                self.report = report
                if addresses:
                    self._set_section(1)
            if report["redacted"] and not compare:
                self.export_report = report
            if save:
                self.baseline = report
                self.notice = "Redacted baseline saved for this session."
        message = "Running connectivity checks…" if active else "Reading local network information…"
        self._start(message, run, received)

    def _set_section(self, index):
        if self.page.name == "inspector":
            self.page.section_indices[self.page.tab] = self.page.index
            self.page.tab = index % len(_SECTIONS)
            self.page.index = self.page.section_indices.get(self.page.tab, 0)
            self.page.detail_scroll = 0

    def _export(self):
        if self.export_report is None or self.export_report["redacted"] is not True:
            self.notice = "Refresh the redacted report before exporting."
            return
        report = self.export_report
        def save(value):
            def write():
                path = Path(value).expanduser()
                with path.open("x", encoding="utf-8") as output:
                    json.dump(report, output, indent=2)
                    output.write("\n")
            self._start("Saving redacted report…", write, lambda _: setattr(self, "notice", "Redacted report saved."))
        self.edit("Export redacted report", "Save to a new file. Existing files are kept unchanged.",
                  save, "vpnctl-network-report.json")

    def _test(self, title, description, **flags):
        def approved():
            self.back()
            self._inspect(active=True, **flags)
        self.confirm(title, description, "Run test", approved)

    def _evidence(self, report, groups):
        rows = (report or {}).get("rows", [])
        return [
            Item(row["title"], row["value"], row["state"].capitalize(),
                 tuple(value for value in (f"Source   {row['source']}", f"Read at  {row['timestamp']}",
                                          row["next_step"]) if value),
                 action=lambda record=row: self.text_page(record["title"], tuple(value for value in (
                     record["state"].capitalize(), "", record["value"], "",
                     "Source   " + record["source"], "Read at  " + record["timestamp"], record["next_step"]
                 ))))
            for row in rows if row["section"] in groups
        ]

    def _inspector_items(self) -> tuple[list[Item], str]:
        section = tuple(_SECTIONS)[self.page.tab]
        private_note = "Private view. Export uses a separate redacted reading."
        if section == "Actions":
            visible_addresses = bool(self.report and not self.report["redacted"])
            return [
                Item("Save comparison baseline", "Read local state and keep a redacted baseline in memory.",
                     action=lambda: self._inspect(save=True)),
                Item("Compare with baseline", "Compare current routes, WARP and DNS with the saved baseline.",
                     enabled=self.baseline is not None, action=lambda: self._inspect(compare=True)),
                Item("Export redacted JSON…", "Write the last redacted reading to a new file.",
                     enabled=self.export_report is not None, action=self._export),
                Item("Hide local addresses" if visible_addresses else "Show local addresses",
                     "Change the address view for this report.", action=lambda: self._inspect(addresses=not visible_addresses)),
            ], "Reports are redacted by default."
        if section == "Tests":
            choices = [
                Item("Connectivity checks…", "Check DNS, TLS and WARP path evidence.",
                     action=lambda: self._test("Connectivity checks", "Send a few requests to Cloudflare.")),
                Item("Test download speed…", "Measure a single 256 KiB sample.",
                     action=lambda: self._test("Test download speed", "Request up to 256 KiB from Cloudflare.", throughput=True)),
                Item("Show public network info…", "Request public address and network metadata from Cloudflare.",
                     action=lambda: self._test("Public network information", "The result may identify your public network.", public=True)),
            ]
            report = self.test_report
            return choices + self._evidence(report, _SECTIONS[section]), (
                private_note if report and not report["redacted"] else "Tests run only when confirmed."
            )
        if section == "Comparison":
            return [Item("Read comparison", "Read current routes and provider state to compare with the saved baseline.",
                         enabled=self.baseline is not None, action=lambda: self._inspect(compare=True)),
                    *self._evidence(self.comparison_report, _SECTIONS[section])], (
                "Baseline saved for this session." if self.baseline else "Save a baseline in Actions to compare readings."
            )
        values = self._evidence(self.report, _SECTIONS[section])
        return values, private_note if self.report and not self.report["redacted"] else (
            "Address details are redacted." if values else "No readings in this section."
        )

    def _start_monitor(self):
        def approved():
            self.back()
            self.sampling = True
            self.next_probe = 0
        self.confirm("Start live sampling", "Send four ICMP echo requests to Cloudflare per round. Pause or leave to stop.",
                     "Start sampling", approved)

    def _speed_test(self):
        def approved():
            self.back()
            def read():
                return self.inspector(active=True, throughput=True, controls=self.controls)
            def completed(report):
                self.speed = next((row for row in report["rows"] if row["id"] == "throughput"), None)
                self.notice = "Download sample complete." if self.speed else "Download result unavailable."
            self._start("Measuring the download…", read, completed)
        self.confirm("Test download speed", "Send connectivity checks and request a single 256 KiB download from Cloudflare.",
                     "Run test", approved)

    def _pause(self):
        self.sampling = False
        self.notice = "Sampling paused."

    def _probe(self):
        def received(sample):
            self.samples.append((time.strftime("%H:%M:%S"), *sample))
            self.next_probe = time.monotonic() + 5
        self._start("Sampling latency and loss…", self.ping, received, self._pause)

    def _monitor_items(self) -> list[Item]:
        latest = self.samples[-1] if self.samples else (None, None, None, None)
        result = [
            Item("Pause sampling" if self.sampling else "Start sampling…",
                 "Periodic ICMP to 1.1.1.1 over the system route.",
                 action=self._pause if self.sampling else self._start_monitor)
        ]
        for index, (title, unit, note) in enumerate((
            ("Latency", "ms", "Average ICMP round-trip time."),
            ("Jitter", "ms", "Variation in ICMP round-trip time."),
            ("Packet loss", "%", "Share of ICMP requests without a reply."),
        ), start=1):
            value = latest[index]
            recorded = [sample[index] for sample in self.samples if sample[index] is not None]
            trend = _sparkline(recorded[-18:], 18).strip() if recorded else ""
            details = (("Recent  " + trend,) if trend else ()) + ((f"Updated  {latest[0]}",) if latest[0] else ())
            missing = "Unavailable" if self.samples else "Pending"
            result.append(Item(title, note, f"{value:.1f} {unit}" if value is not None else missing,
                               details, action=lambda title=title: self._sample_history(title)))
        result.append(Item("Download speed…", "Run one 256 KiB sample when needed.",
                           f"{self.speed['data']['mbps']:.2f} Mbps"
                           if self.speed and isinstance(self.speed["data"].get("mbps"), (int, float)) else "",
                           (self.speed["value"],) if self.speed else (), self._speed_test))
        result.append(Item("Sample history", "Review the recent readings from this visit.",
                           str(len(self.samples)), action=self._sample_history))
        return result

    def _sample_history(self, title="Sample history"):
        def value(n):
            return f"{n:.1f}" if n is not None else "—"
        report = tuple(f"{stamp}   {value(rtt)} ms    {value(jitter)} ms    {value(loss)}%"
                       for stamp, rtt, jitter, loss in reversed(self.samples))
        self.text_page(title, ("Time       Latency     Jitter      Loss", *report) if report else ("No samples have run.",))

    def _legacy_menu(self):
        from vpnctl.config import load_config
        cfg = load_config(create=False)
        facts = menu_model.MenuFacts(transport=cfg.transport.kind,
                                     split_tunnel="enabled" if cfg.split_tunnel.enabled else "disabled")
        tree = menu_model.build(facts)
        more = next(entry for entry in tree if entry.label == "More commands")
        providers = next(entry for entry in tree if entry.label == "Providers")
        combined = [*more.children, *(entry for entry in providers.children if entry.action in ("doctor", "benchmark"))]
        self._legacy_page("More commands", [entry for entry in combined if entry.action != "tui"])

    def _legacy_page(self, title, entries):
        self.open("legacy", title)
        self.page.items = [
            Item(entry.label, entry.hint, action=lambda entry=entry: (
                self._legacy_page(entry.label, entry.children) if entry.children else self._legacy(entry)
            ), navigates=bool(entry.children))
            for entry in entries
        ]

    def _legacy(self, entry):
        def accepted():
            if entry.prompt:
                name, question = entry.prompt
                self.edit(entry.label, question, lambda value: self._legacy_run(
                    replace(entry, prompt=None, kwargs={**entry.kwargs, name: value})))
            else:
                self._legacy_run(entry)
        if note := _LEGACY_CONFIRM.get(entry.action):
            def approved():
                self.back()
                accepted()
            self.confirm(entry.label, note, "Continue", approved)
        else:
            accepted()

    def _legacy_run(self, entry: MenuEntry):
        from vpnctl.cli import _dispatch
        if entry.action in _LEGACY_TTY:
            try:
                with self.terminal.suspend():
                    click.echo("vpnctl / " + entry.label)
                    _dispatch(self.ctx, entry)
                    click.pause("Press a key to return to vpnctl.")
            except (click.Abort, KeyboardInterrupt, EOFError, SystemExit):
                pass
            self.refresh()
            return

        # Legacy output stays textual in a scrollable view. Run in the main
        # thread to keep Click context and terminal state consistent.
        self.notice = f"Running {entry.label.lower()}…"
        self.paint()
        output = io.StringIO()
        try:
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                _dispatch(self.ctx, entry)
        except click.ClickException as error:
            output.write(safe(error.format_message()))
        except (KeyboardInterrupt, click.Abort, EOFError):
            output.write("\nAction canceled.")
        except SystemExit as error:
            if error.code:
                output.write(f"\nCommand exited with status {error.code}.")
        except (OSError, RuntimeError, ValueError):
            output.write("\nCommand failed. Review settings and run it again if needed.")
        lines = tuple(output.getvalue().splitlines())
        self.terminal.discard_keys()
        self.text_page(entry.label, lines or ("Command completed.",))

    def _path(self) -> tuple[str, str] | None:
        if self.state is None:
            return None
        provider = self.state.get("active_provider") or self.state["provider"]
        if provider == "wireguard":
            value = self.state["wireguard"]["state"]
        else:
            value = self.state["warp"]["status"]
        return value, _PROVIDER_NAMES[provider]

    def _status(self) -> tuple[str, str]:
        if self.state is None:
            return "State unavailable", ""
        active = self.state.get("active_provider")
        selected = self.state["provider"]
        provider = active or selected
        label = _PROVIDER_NAMES[provider]
        if provider == "wireguard":
            value = self.state["wireguard"]["state"]
            if active and active != selected:
                label += "  ·  next " + _PROVIDER_NAMES[selected]
            return {"missing": "Profile needed", "unknown": "State unavailable"}.get(value, value.capitalize()), label
        warp = self.state["warp"]
        mode = MODES.get(warp["mode"] if active else self.state["selected_mode"])
        if mode:
            label += "  ·  " + (mode.name if active else "next " + mode.name)
        if active and mode and mode.traffic != "none" and warp["protocol"]:
            label += "  ·  " + warp["protocol"]
        if active and selected != active:
            label += "  ·  next " + _PROVIDER_NAMES[selected]
        status = {"missing": "WARP unavailable", "unknown": "State unavailable", "error": "WARP error"}.get(
            warp["status"], warp["status"].capitalize()
        )
        if warp["status"] == "connected" and mode:
            status = {"none": "DNS active", "proxy": "Proxy active"}.get(mode.traffic, status)
        return status, label

    def view(self) -> View:
        page = self.page
        status, context = self._status()
        if page.name == "home":
            items = [
                self._connection(),
                Item("WARP mode", "Review all seven modes and what each carries.",
                     action=lambda: self.open("mode", "WARP mode"), navigates=True),
                Item("Providers", "Choose a provider or import a WireGuard profile.",
                     action=lambda: self.open("providers", "Providers"), navigates=True),
                Item("Network Inspector", "Read routes, interfaces, DNS and proxy settings.",
                     action=lambda: self.open("inspector", "Network Inspector"), navigates=True),
                Item("Live monitor", "View latency, jitter and loss when sampling is enabled.",
                     action=lambda: self.open("monitor", "Live monitor"), navigates=True),
                Item("More commands", "Status, prerequisites and legacy provider tools.", action=self._legacy_menu, navigates=True),
            ]
        elif page.name == "mode":
            items = self._mode_items()
        elif page.name == "providers":
            items = self._provider_items()
        elif page.name == "setup":
            items = self._setup_items()
        elif page.name == "inspector":
            items, subtitle = self._inspector_items()
        elif page.name == "monitor":
            items = self._monitor_items()
        else:
            items = page.items
        sub = {"mode": "Operating modes for the installed Cloudflare client.",
               "providers": "Provider selection applies to the next connection.",
               "setup": "Choose the setup method for your provider.",
               "monitor": "Sampling active" if self.sampling else "Sampling paused",
               "confirm": "Confirmation required"}.get(page.name, "")
        if page.name == "inspector":
            sub = subtitle
        elif page.name == "mode" and self.state is not None:
            warp = self.state["warp"]
            current = MODES.get(warp["mode"]) if warp["status"] == "connected" else None
            upcoming = MODES.get(self.state["selected_mode"])
            if current and current == upcoming:
                sub = f"Active now and for the next connection: {current.name}."
            else:
                sub = (f"Active now: {current.name if current else 'none'}.  "
                       f"Next connection: {upcoming.name if upcoming else 'unavailable'}.")
            if self.state["active_provider"] == "warp":
                context = _PROVIDER_NAMES["warp"]
                if current and current.traffic != "none" and warp["protocol"]:
                    context += "  ·  " + warp["protocol"]
        back_key = ("Esc", "back")
        general = (("r", "refresh"), ("?", "help"), ("q", "quit"))
        if page.name == "edit":
            keys = (("Enter", "save"), ("Esc", "cancel"), ("Ctrl+U", "clear"))
        elif page.name == "confirm":
            keys = (("Enter", "choose"), ("y", "yes"), ("Esc", "cancel"), ("?", "help"))
        elif page.name in ("text", "help"):
            keys = (("Up/Dn", "scroll"), ("PgUp/PgDn", "page"), back_key, ("q", "quit"))
        else:
            evidence = (page.name == "inspector" and items
                        and items[min(page.index, len(items) - 1)].tag)
            keys = (("Up/Dn", "move"), ("Enter", "details" if evidence else "select")) + (
                (("Tab", "section"),) if page.name == "inspector" else ()
            ) + ((back_key,) if len(self.pages) > 1 else ()) + general
        notice = self.notice
        if self.job:
            keys = (("q", "quit after readback"),) if page.name != "edit" else keys
            elapsed = int(time.monotonic() - self.job.started)
            notice = self.job.label + (f"  {elapsed} s" if elapsed >= 1 else "")
        breadcrumb = " / ".join(p.title for p in self.pages[1:]) or page.title
        if len(self.pages) >= 4:
            breadcrumb = " / ".join([self.pages[1].title, page.title])
        body = page.body if page.name != "inspector" or items else ("No readings. Press r to refresh.",)
        return View(
            page=breadcrumb, status=status, context=context, subtitle=sub, items=items, body=body,
            selected=page.index, scroll=page.scroll, detail_scroll=page.detail_scroll,
            notice=notice, keys=keys, status_tone=_status_tone(status),
            path=self._path() if page.name == "home" else None,
            tabs=tuple(_SECTIONS) if page.name == "inspector" else (), tab=page.tab,
            field_text=page.text if page.name == "edit" else None, field_cursor=page.cursor,
        )

    def paint(self) -> Frame:
        dimensions = self.terminal.size()
        frame = layout(self.view(), *dimensions, plain=self.terminal.plain)
        self.terminal.show(frame, dimensions)
        return frame

    def _edit_key(self, key):
        page = self.page
        if key.name == "enter":
            text = page.text.strip()
            if text:
                submit = page.submit
                self.back()
                submit(text)
            else:
                self.notice = "Enter a path or press Esc to cancel."
        elif key.name in ("escape", "eof"):
            self.back()
        elif key.name in ("left", "right", "home", "end"):
            moves = {"left": max(0, page.cursor - 1), "right": min(len(page.text), page.cursor + 1),
                     "home": 0, "end": len(page.text)}
            page.cursor = moves[key.name]
        elif key.name == "clear":
            page.text, page.cursor = "", 0
        elif key.name == "backspace" and page.cursor:
            page.text = page.text[:page.cursor-1] + page.text[page.cursor:]
            page.cursor -= 1
        elif key.name == "delete":
            page.text = page.text[:page.cursor] + page.text[page.cursor+1:]
        elif key.name in ("text", "paste") and len(page.text) < 4096:
            value = safe(key.text)[:4096-len(page.text)]
            page.text = page.text[:page.cursor] + value + page.text[page.cursor:]
            page.cursor += len(value)

    def _help(self):
        self.open("help", "Keyboard help")
        self.page.body = (
            "Up / Down or j / k    Move through the current list.",
            "Enter                 Open or activate the focused row.",
            "Right                 Open a subpage. In the inspector, switch sections.",
            "Tab / Shift+Tab       Switch Network Inspector sections.",
            "Page Up / Page Down   Move a page at a time.",
            "Home / End            Go to the first or last item.",
            "[ and ]               Scroll the detail pane on a wide terminal.",
            "Esc or Left           Back. Cancel within a confirmation.",
            "r                     Refresh local readings.",
            "q                     Exit vpnctl.",
            "",
            "Live sampling and active tests start after confirmation.",
        )

    def handle(self, key: Key, view: View, frame: Frame):
        if self.job:
            if key.name in ("eof", "interrupt") or key == Key("text", "q"):
                self.quitting = True
            elif self.page.name == "monitor" and key.name in ("escape", "left"):
                self.back()
            return
        if key.name in ("eof", "interrupt"):
            self.quitting = True
            return
        if self.page.name == "edit":
            self._edit_key(key)
            return
        char = key.text.lower() if key.name == "text" and len(key.text) == 1 else ""
        if char == "?":
            self._help()
            return
        if char == "q":
            self.quitting = True
            return
        if char in ("[", "]") and view.items:
            self.page.detail_scroll = min(frame.detail_limit,
                                          max(0, self.page.detail_scroll + (1 if char == "]" else -1)))
            return
        if key.name in ("escape", "left") or (self.page.name == "confirm" and char == "n"):
            self.back()
            return
        if self.page.name == "confirm" and char == "y":
            self.page.index = 1
            return
        if self.page.name == "inspector" and key.name in ("tab", "backtab", "right"):
            self._set_section(self.page.tab + (-1 if key.name == "backtab" else 1))
            return
        if char == "r" and self.page.name not in ("text", "confirm", "help"):
            if self.page.name == "inspector" and self.page.tab == 4 and self.baseline:
                self._inspect(compare=True)
            elif self.page.name == "inspector":
                self._inspect()
            else:
                self.refresh()
            return
        index = self.page.index if view.items else self.page.scroll
        end = len(view.items) - 1 if view.items else frame.scroll_limit
        movement = {
            "down": index + 1, "up": index - 1, "pageup": index - frame.page_size,
            "pagedown": index + frame.page_size, "home": 0, "end": end,
        }
        name = {"j": "down", "k": "up", "g": "home"}.get(char, key.name)
        if name in movement:
            target = min(end, max(0, movement[name]))
            if view.items:
                self.page.index = target
                self.page.detail_scroll = 0
            else:
                self.page.scroll = target
        elif name == "enter" and self.page.name in ("text", "help"):
            self.back()
        elif name in ("enter", "right") and view.items:
            item = view.items[min(self.page.index, len(view.items) - 1)]
            if item.enabled and item.action and (name == "enter" or item.navigates):
                item.action()
            elif name == "enter" and not item.enabled:
                self.notice = "Unavailable. See the selected entry for details."

    def run(self, start: str) -> None:
        if start != "home":
            self.open(start, {"monitor": "Live monitor", "mode": "WARP mode", "providers": "Providers",
                              "setup": "Provider setup", "inspector": "Network Inspector"}[start])
        if self.job is None:
            self.refresh()
        while True:
            self._finish()
            if self.quitting and self.job is None:
                return
            if self.page.name == "monitor" and self.sampling and self.job is None and time.monotonic() >= self.next_probe:
                self._probe()
            view = self.view()
            dimensions = self.terminal.size()
            frame = layout(view, *dimensions, plain=self.terminal.plain)
            self.terminal.show(frame, dimensions)
            try:
                key = self.terminal.key()
            except KeyboardInterrupt:
                key = Key("interrupt")
            if key:
                self.handle(key, view, frame)


def run_app(ctx: click.Context, start: str = "home", *, controls=Controls, inspector=inspect_network,
            ping=_quick_ping, importer=import_profile) -> int:
    try:
        terminal = Terminal()
    except NotATerminal as error:
        click.echo(str(error), err=True)
        return 2
    def interrupt(_signum, _frame):
        raise KeyboardInterrupt
    def suspend(signum, _frame):
        active = terminal.saved is not None
        if active:
            terminal.__exit__()
        signal.signal(signum, signal.SIG_DFL)
        try:
            os.kill(os.getpid(), signum)
        finally:
            signal.signal(signum, suspend)
            if active:
                terminal.__enter__()

    previous = {sig: signal.signal(sig, interrupt) for sig in (signal.SIGTERM, signal.SIGHUP)}
    previous[signal.SIGTSTP] = signal.signal(signal.SIGTSTP, suspend)
    try:
        with ThreadPoolExecutor(max_workers=1) as executor, terminal:
            app = App(ctx, terminal, executor, controls=controls(), inspector=inspector, ping=ping, importer=importer)
            app.run(start)
    except (KeyboardInterrupt, EOFError, BrokenPipeError):
        return 130
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
    return 0
