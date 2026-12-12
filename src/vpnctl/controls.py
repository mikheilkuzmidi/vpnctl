"""Shared one-click controls. Ownership metadata is local and never contains keys."""

from __future__ import annotations

import fcntl
import json
import math
import os
import re
import shutil
import subprocess
import time
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path

from vpnctl.config import TransportConfig, atomic_write, config_path, load_config
from vpnctl.warp_client import MODES, ExternalWarpConnection, WarpClient, WarpError, WarpState


DEFAULTS = {"provider": "warp", "mode": "", "warp_session": "", "wireguard_session": False}
WARP_BUSY = {"connected", "connecting", "disconnecting"}
CUSTOM_SCOPE = "WireGuard uses the routes and DNS in your profile. A peer handshake confirms peer contact."


class ControlError(RuntimeError):
    pass


@dataclass(frozen=True)
class ExternalWarpConfirmation:
    connection: ExternalWarpConnection
    issued_at: float

    @classmethod
    def load(cls, data: object) -> ExternalWarpConfirmation:
        if isinstance(data, dict) and isinstance(connection := data.get("connection"), dict):
            mode = connection.get("mode")
            protocol = connection.get("protocol")
            revision = connection.get("revision")
            issued_at = data.get("issued_at")
            if (isinstance(mode, str) and mode in MODES and protocol in ("", "MASQUE", "WireGuard")
                    and isinstance(revision, str) and 0 < len(revision) <= 512
                    and type(issued_at) in (int, float) and 0 <= issued_at <= 1e15 and math.isfinite(issued_at)):
                return cls(ExternalWarpConnection(mode, protocol, revision), issued_at)
        raise ControlError("The WARP confirmation was unavailable. Refresh and try again.")

    @property
    def summary(self) -> str:
        return MODES[self.connection.mode].name


class Controls:
    def __init__(self, client: WarpClient | None = None, directory: Path | None = None):
        self.warp = client or WarpClient()
        self.directory = directory if directory is not None else config_path().parent
        self.preferences_path = self.directory / "controls.json"

    def preferences(self) -> dict:
        try:
            values = json.loads(self.preferences_path.read_text())
        except FileNotFoundError:
            return DEFAULTS.copy()
        except (OSError, ValueError):
            raise ControlError("vpnctl settings could not be read.") from None
        if not isinstance(values, dict):
            raise ControlError("vpnctl settings could not be read.")
        return {
            "provider": "wireguard" if values.get("provider") == "wireguard" else "warp",
            "mode": values.get("mode", "") if isinstance(values.get("mode"), str) and values["mode"] in MODES else "",
            "warp_session": values.get("warp_session", "") if isinstance(values.get("warp_session"), str) and values["warp_session"] in MODES else "",
            "wireguard_session": values.get("wireguard_session") is True,
        }

    def _save(self, values: dict) -> None:
        atomic_write(self.preferences_path, json.dumps(values) + "\n")

    @contextmanager
    def change(self):
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW
        fd = os.open(self.directory / "controls.lock", flags, 0o600)
        with os.fdopen(fd, "r+") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ControlError("A connection change is already in progress.") from None
            yield

    @staticmethod
    def owns_warp(state: WarpState, prefs: dict) -> bool:
        return bool(state.mode and state.mode == prefs["warp_session"] and state.status in WARP_BUSY)

    def choose(self, *, provider: str | None = None, mode: str | None = None) -> None:
        with self.change():
            prefs = self.preferences()
            if provider is not None:
                if provider not in ("warp", "wireguard"):
                    raise ControlError("Choose Cloudflare WARP or WireGuard.")
                prefs["provider"] = provider
            if mode is not None:
                if mode not in MODES or mode not in self.warp.supported_modes():
                    raise ControlError("This installed WARP client does not advertise that mode.")
                prefs["mode"] = mode
            self._save(prefs)

    def snapshot(self) -> dict:
        prefs = self.preferences()
        warp = self.warp.snapshot()
        modes = self.warp.supported_modes()
        custom = wireguard_state(prefs)
        occupied = warp.status in WARP_BUSY
        owned = self.owns_warp(warp, prefs)
        active = "warp" if occupied else "wireguard" if custom["state"] == "connected" else ""
        return {
            "provider": prefs["provider"],
            "selected_mode": prefs["mode"] or warp.mode or ("warp" if "warp" in modes else next(iter(modes), "")),
            "active_provider": active,
            "warp": {**asdict(warp), "owned": owned, "available": bool(self.warp.binary)},
            "wireguard": custom,
            "modes": [
                {**asdict(mode), "supported": mode.id in modes}
                for mode in MODES.values()
            ],
        }

    def on(self, *, provider: str | None = None, mode: str | None = None) -> None:
        with self.change():
            prefs = self.preferences()
            selected_provider = provider or prefs["provider"]
            if selected_provider == "wireguard":
                if mode:
                    raise ControlError("WARP modes apply only to the Cloudflare client.")
                self._wireguard(True, prefs)
                return
            if selected_provider != "warp":
                raise ControlError("Choose Cloudflare WARP or WireGuard.")
            self._warp_on(prefs, mode)

    def _warp_on(self, prefs: dict, mode: str | None) -> None:
        old = self.warp.snapshot()
        desired = mode or prefs["mode"] or old.mode or "warp"
        if old.status == "connected" and not self.owns_warp(old, prefs):
            raise ControlError("WARP is already active outside vpnctl. To disconnect it, use the menu or run vpnctl off --external.")
        if old.status not in ("connected", "disconnected"):
            raise ControlError(old.message or "Wait for WARP to finish its current operation.")
        if wireguard_state(prefs)["state"] in ("connected", "unknown"):
            raise ControlError("Check and disconnect the custom WireGuard interface before starting WARP.")
        if legacy_network_active():
            raise ControlError("Disconnect the other active vpnctl provider before starting WARP.")
        if old.locked:
            raise ControlError("Cloudflare policy locks the connection controls.")
        if desired not in self.warp.supported_modes():
            raise ControlError("This WARP version does not advertise the selected mode.")
        if not old.mode:
            raise ControlError("The active WARP setting could not be read. Open the Cloudflare app to check it.")
        try:
            self.warp.registration_ready()
        except WarpError as error:
            raise ControlError(str(error)) from None

        if old.status == "connected" and desired == old.mode:
            self._save({**prefs, "provider": "warp", "mode": desired})
            return

        if old.status == "disconnected":
            self._save({**prefs, "warp_session": ""})

        problem = self.warp.command("mode", desired) if desired != old.mode else ""
        current = self.warp.wait(lambda value: value.mode == desired) if not problem else self.warp.snapshot()
        if not problem and current.mode == desired and old.status == "disconnected":
            problem = self.warp.command("connect")
        if not problem:
            current = self.warp.wait(lambda value: value.status == "connected" and value.mode == desired)
        if current.status == "connected" and current.mode == desired:
            try:
                self._save({**prefs, "provider": "warp", "mode": desired, "warp_session": desired})
            except OSError:
                self._restore(old, current)
                raise ControlError("The session settings could not be saved. WARP was checked for rollback.") from None
            return

        restored = self._restore(old, current)
        raise ControlError(
            (problem or "WARP did not confirm the requested state.")
            + " " + ("Previous WARP state confirmed." if restored else
                     "Previous WARP state could not be confirmed. See the current status.")
        )

    def _restore(self, old: WarpState, current: WarpState) -> bool:
        if old.status == "disconnected" and current.status != "disconnected":
            self.warp.command("disconnect")
            current = self.warp.wait(lambda value: value.status == "disconnected")
        if current.mode != old.mode:
            self.warp.command("mode", old.mode)
        if old.status == "connected" and current.status != "connected":
            self.warp.command("connect")
        current = self.warp.wait(lambda value: value.status == old.status and value.mode == old.mode)
        return current.status == old.status and current.mode == old.mode

    def off(self, *, provider: str | None = None) -> None:
        with self.change():
            prefs = self.preferences()
            old = self.warp.snapshot()
            selected = provider or ("warp" if old.status in WARP_BUSY else prefs["provider"])
            if selected == "wireguard":
                self._wireguard(False, prefs)
                return
            if selected != "warp":
                raise ControlError("Choose Cloudflare WARP or WireGuard.")
            if old.status == "disconnected":
                self._save({**prefs, "warp_session": ""})
                return
            if not self.owns_warp(old, prefs) or old.status != "connected" or old.locked:
                if old.external_control:
                    raise ControlError("Cloudflare WARP is active. Run vpnctl off --external to confirm disconnection in a terminal.")
                raise ControlError(old.message or "Manage this connection in the Cloudflare WARP app.")
            self._disconnect_warp()
            self._save({**prefs, "warp_session": ""})

    def _disconnect_warp(self) -> None:
        problem = self.warp.command("disconnect")
        current = self.warp.wait(lambda value: value.status == "disconnected")
        if current.status != "disconnected":
            raise ControlError(problem or "WARP did not confirm disconnection. See the current status.")

    def preview_external_warp(self) -> ExternalWarpConfirmation:
        try:
            connection = self.warp.external_connection()
        except WarpError as error:
            raise ControlError(str(error)) from None
        return ExternalWarpConfirmation(connection, time.monotonic())

    def disconnect_external_warp(self, confirmation: ExternalWarpConfirmation) -> None:
        """Disconnect the WARP session shown in an explicit, recent confirmation."""
        changed = "Cloudflare WARP changed. Refresh and confirm the current connection."
        if not 0 <= time.monotonic() - confirmation.issued_at <= 60:
            raise ControlError("The WARP confirmation expired. Refresh and try again.")
        with self.change():
            current = self.preview_external_warp()
            if current.connection != confirmation.connection:
                raise ControlError(changed)
            # Bound the confirmation across the provider reads too.
            if current.issued_at - confirmation.issued_at > 60:
                raise ControlError("The WARP confirmation expired. Refresh and try again.")
            self._disconnect_warp()

    def _wireguard(self, enable: bool, prefs: dict) -> None:
        status = wireguard_state(prefs)
        if enable and self.warp.snapshot().status not in ("disconnected", "missing"):
            raise ControlError("Check and disconnect WARP before starting WireGuard.")
        if status["state"] == "connected":
            if not status["owned"]:
                raise ControlError("This WireGuard interface was started outside vpnctl.")
            if enable:
                return
        elif not enable:
            if status["state"] in ("missing", "disconnected"):
                self._save({**prefs, "wireguard_session": False})
                return
            raise ControlError("WireGuard state is unavailable. Check the interface in Terminal.")
        if enable and not status["ready"]:
            raise ControlError(status["message"])
        if not os.isatty(0):
            raise ControlError("Open this action in Terminal to authorize WireGuard routing.")
        from vpnctl.selector import build_providers

        config = load_config(create=False)
        config.transport = TransportConfig()
        providers = build_providers(config)
        target = next((item for item in providers if item.provider_id == "wireguard-custom"), None)
        if target is None:
            raise ControlError("Import a WireGuard profile first.")
        if enable and legacy_network_active():
            raise ControlError("Disconnect the other active vpnctl provider first.")
        try:
            if enable:
                target.connect()
                try:
                    self._save({**prefs, "provider": "wireguard", "wireguard_session": True})
                except OSError:
                    target.disconnect()
                    raise
            else:
                target.disconnect()
                if wireguard_state(prefs)["state"] != "disconnected":
                    raise ControlError("The WireGuard interface still appears active.")
                self._save({**prefs, "wireguard_session": False})
        except Exception:
            raise ControlError(
                "WireGuard could not confirm the requested state. Check the profile, "
                "administrator authorization, and peer availability."
            ) from None


def legacy_network_active() -> bool:
    """Recognize known legacy sessions with unprivileged local reads."""
    import sys

    if Path("/var/run/wireguard/warpwg.name").is_file():
        return True
    # Linux WireGuard aliases and OpenVPN processes managed by the legacy adapter.
    if sys.platform != "darwin" and Path("/sys/class/net/warpwg").exists():
        return True
    for name in ("riseup", "calyx"):
        try:
            result = subprocess.run(
                ["pgrep", "-f", rf"vpnctl-openvpn-[^/]+/{name}\.conf"],
                stdin=subprocess.DEVNULL, capture_output=True, timeout=2,
            )
            if result.returncode == 0:
                return True
        except (OSError, subprocess.TimeoutExpired):
            break
    return False


def wireguard_state(prefs: dict) -> dict:
    """Unprivileged status for the desktop, with no key or route changes."""
    from vpnctl.profile import valid_interface

    cfg = load_config(create=False).wg_custom
    tools = all(shutil.which(tool) for tool in ("wg", "wg-quick"))
    configured = bool(cfg.enabled and isinstance(cfg.key_file, str) and cfg.key_file
                      and cfg.endpoint and cfg.public_key and valid_interface(cfg.interface))
    key_ready = False
    if configured:
        try:
            key = Path(cfg.key_file).expanduser()
            key_ready = key.is_file() and not key.stat().st_mode & 0o077
        except OSError:
            pass
    ready = configured and tools and key_ready
    state, interface, handshake = "missing", "", None
    if not cfg.enabled:
        message = "Import a WireGuard profile for your provider or server."
    elif not tools:
        message = "Install WireGuard command-line tools to connect this profile."
    elif not configured:
        message = "The profile is incomplete. Import a complete WireGuard profile."
    else:
        message = "" if key_ready else "The WireGuard key file is missing or needs private permissions."
        state = "disconnected"
        alias = Path("/var/run/wireguard") / f"{cfg.interface}.name"
        try:
            candidate = alias.read_text().strip()
            if re.fullmatch(r"utun[0-9]+", candidate):
                interface = candidate
        except FileNotFoundError:
            pass
        except OSError:
            state = "unknown"
        try:
            run = subprocess.run(["wg", "show", "interfaces"], capture_output=True, text=True, timeout=2)
            if cfg.interface in run.stdout.split():
                interface = cfg.interface
            if run.returncode and not interface:
                state = "unknown"
        except (OSError, subprocess.TimeoutExpired):
            if not interface:
                state = "unknown"
        if interface:
            import time
            try:
                if interface.startswith("utun"):
                    link = subprocess.run(
                        ["/sbin/ifconfig", interface], capture_output=True, text=True, timeout=2
                    )
                    if link.returncode:
                        interface = ""
                if interface:
                    state = "connected"
                    result = subprocess.run(
                        ["wg", "show", interface, "latest-handshakes"],
                        capture_output=True, text=True, timeout=2,
                    )
                    stamps = [int(line[-1]) for row in result.stdout.splitlines()
                              if len(line := row.split()) == 2 and line[-1].isascii() and line[-1].isdigit()]
                    if result.returncode == 0 and stamps and max(stamps):
                        handshake = max(0, int(time.time()) - max(stamps))
            except (OSError, subprocess.TimeoutExpired):
                pass
    return {"state": state, "ready": ready, "message": message, "interface": interface,
            "handshake_age": handshake, "owned": bool(prefs["wireguard_session"] and state == "connected")}
