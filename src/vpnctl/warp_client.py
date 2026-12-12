"""Operating modes and readback for the installed Cloudflare client."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import time
from pathlib import Path
from sys import platform
from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class Mode:
    id: str
    name: str
    scope: str
    traffic: str
    dns: str


MODES = {
    item.id: item
    for item in (
        Mode("doh", "DNS only (HTTPS)", "WARP handles DNS over HTTPS. Device traffic uses its normal routes.", "none", "HTTPS"),
        Mode("dot", "DNS only (TLS)", "WARP handles DNS over TLS. Device traffic uses its normal routes.", "none", "TLS"),
        Mode("warp", "Traffic and DNS (UDP)", "WARP routes eligible traffic through its tunnel and proxies DNS using UDP.", "device", "UDP"),
        Mode("warp+doh", "Traffic and DNS (HTTPS)", "WARP routes eligible traffic through its tunnel and handles DNS over HTTPS.", "device", "HTTPS"),
        Mode("warp+dot", "Traffic and DNS (TLS)", "WARP routes eligible traffic through its tunnel and handles DNS over TLS.", "device", "TLS"),
        Mode("proxy", "Local proxy", "Apps configured for the local SOCKS proxy can use WARP. Other apps use their normal routes.", "proxy", ""),
        Mode("tunnel_only", "Traffic only", "WARP routes eligible traffic through its tunnel. System DNS settings stay in use.", "device", ""),
    )
}

_MODE_ALIASES = {
    "warpdoh": "warp+doh", "warpdot": "warp+dot",
    "dnshttps": "doh", "dnstls": "dot",
    "dnsoverhttps": "doh", "dnsovertls": "dot",
    "warpwithdoh": "warp+doh", "warpwithdot": "warp+dot",
    "warpwithdnsoverhttps": "warp+doh", "warpwithdnsovertls": "warp+dot",
    "warpproxy": "proxy", "localproxy": "proxy", "tunnelonly": "tunnel_only",
    "warpwithdns": "warp", "warpplusdoh": "warp+doh", "warpplusdot": "warp+dot",
    "warpdnsoverhttps": "warp+doh", "warpdnsovertls": "warp+dot",
    "securewebgatewaywithoutdnsfiltering": "tunnel_only",
}

_STATUS = {
    "connected": "connected",
    "disconnected": "disconnected",
    "connecting": "connecting",
    "disconnecting": "disconnecting",
    "unable": "error",
    "error": "error",
}


def parse_mode(value: object) -> str:
    if not isinstance(value, str):
        return ""
    normalized = value.strip().lower()
    return normalized if normalized in MODES else _MODE_ALIASES.get(
        re.sub(r"[^a-z]", "", normalized), ""
    )


def _object(output: str) -> dict:
    try:
        data = json.loads(output)
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _setting(output: str, label: str) -> str:
    match = re.search(rf"^\s*(?:\([^\n]*?\)\s*)?{label}:\s*([^\n]+?)\s*$",
                      output, re.MULTILINE | re.IGNORECASE)
    return match[1] if match else ""


def _hint(output: str) -> str:
    reason = output.lower()
    if re.search(r"not registered|registration missing|missing registration|no registration", reason):
        return "Complete device registration in the Cloudflare WARP app."
    if re.search(r"terms of service|accept-tos", reason):
        return "Review the Cloudflare terms in the Cloudflare WARP app."
    if re.search(r"policy|managed|locked|permission|mode switch", reason):
        return "Review organization policy and connection controls in the Cloudflare WARP app."
    return "Check the Cloudflare WARP app and try again."


@dataclass(frozen=True)
class WarpState:
    status: str
    mode: str = ""
    protocol: str = ""
    locked: bool = False
    proxy_port: int | None = None
    message: str = ""
    external_control: bool = False


@dataclass(frozen=True)
class ExternalWarpConnection:
    mode: str
    protocol: str
    revision: str


class WarpError(RuntimeError):
    pass


class WarpClient:
    def __init__(self, binary: str | None = None, *, deadline: float = 16):
        self.binary = binary or shutil.which("warp-cli")
        self.deadline = deadline

    def _run(self, *args: str) -> subprocess.CompletedProcess:
        if not self.binary:
            raise WarpError("Install and open the official Cloudflare WARP app.")
        try:
            return subprocess.run(
                [self.binary, *args], stdin=subprocess.DEVNULL, capture_output=True,
                text=True, errors="replace", timeout=5, check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            raise WarpError("Cloudflare WARP did not respond. Check its app and retry.") from None

    def supported_modes(self) -> list[str]:
        if not self.binary:
            return []
        try:
            result = self._run("mode", "--help")
        except WarpError:
            return []
        if result.returncode or "possible values" not in result.stdout.lower():
            return []
        advertised = result.stdout.lower().split("possible values", 1)[1].split("options:", 1)[0]
        return [mode for mode in MODES if re.search(
            rf"(?<![a-z0-9_+]){re.escape(mode)}(?![a-z0-9_+])", advertised
        )]

    @staticmethod
    def _external_policy(body: dict, sources: object) -> bool:
        if not isinstance(sources, dict) or body.get("switch_locked") is not False:
            return False
        if any(body.get(key) for key in (
            "organization", "profile_id", "gateway_unique_id", "auto_connect",
            "device_management_protection", "daemon_teams_auth",
        )):
            return False
        if body.get("allow_mode_switch") is False:
            return False
        if any(
            isinstance(source, str) and "mdm" in source.lower()
            for source in sources.values()
        ):
            return False
        local_sources = ("default", "user_set", "override")
        if any(sources.get(key) not in local_sources for key in ("switch_locked", "operation_mode")):
            return False
        return all(
            sources[key] in local_sources
            for key in ("always_on", "auto_connect", "allow_mode_switch")
            if key in sources
        )

    @staticmethod
    def _has_managed_deployment() -> bool:
        # Presence only. Deployment files can contain enrollment credentials.
        if platform == "darwin":
            candidates = (
                "/Library/Managed Preferences/com.cloudflare.warp.plist",
                "/Library/Application Support/Cloudflare/mdm.xml",
            )
        elif platform.startswith("linux"):
            candidates = ("/var/lib/cloudflare-warp/mdm.xml",)
        else:
            return True
        for filename in candidates:
            try:
                Path(filename).lstat()
            except FileNotFoundError:
                continue
            except OSError:
                # Unknown policy should be handled by the Cloudflare client.
                return True
            return True
        return False

    def _connection_revision(self) -> str:
        """Best available evidence of a daemon connection change."""
        result = self._run("-j", "stats")
        if result.returncode:
            return ""
        data = _object(result.stdout)
        readings = {}
        lifetime = data.get("connection_lifetime")
        starts = data.get("connection_status")
        for row in lifetime if isinstance(lifetime, list) else []:
            if not isinstance(row, dict) or row.get("name") != "conn_duration_s":
                continue
            kind = row.get("inner_reconnect")
            value = row.get("value")
            count = value.get("count") if isinstance(value, dict) else None
            if kind in ("0", "1") and type(count) is int and count >= 0:
                readings[f"ended-{kind}"] = count
        for row in starts if isinstance(starts, list) else []:
            if not isinstance(row, dict) or row.get("name") != "data_plane_connect":
                continue
            kind, count = row.get("data_plane"), row.get("value")
            if kind in ("daemon", "network_extension") and type(count) is int and count >= 0:
                readings[f"started-{kind}"] = count
        return json.dumps(readings, sort_keys=True, separators=(",", ":")) if readings else ""

    def external_connection(self) -> ExternalWarpConnection:
        """Read the consumer connection before showing or accepting confirmation."""
        initial = self.snapshot()
        if initial.status != "connected" or initial.mode not in MODES:
            raise WarpError("Cloudflare WARP did not report a connected session and its mode.")
        if initial.locked or not initial.external_control or self._has_managed_deployment():
            raise WarpError("Use the Cloudflare WARP app to manage this connection.")
        organization = self._run("registration", "organization")
        if organization.returncode or organization.stdout.strip() or organization.stderr.strip():
            raise WarpError("A personal WARP connection could not be confirmed. Use the Cloudflare WARP app.")
        switch = self._run("settings", "mode-switch-allowed")
        if switch.returncode or switch.stdout.strip().lower() != "true":
            raise WarpError("Cloudflare WARP did not confirm user control. Use the Cloudflare WARP app.")
        revision = self._connection_revision()
        if not revision:
            raise WarpError("WARP did not provide connection freshness data. Use the Cloudflare WARP app.")
        current = self.snapshot()
        if current != initial or self._connection_revision() != revision:
            raise WarpError("Cloudflare WARP changed. Refresh and confirm the current connection.")
        return ExternalWarpConnection(current.mode, current.protocol, revision)

    def dns_activity(self) -> dict:
        """Read only documented aggregate proxy fields from the current client."""
        try:
            result = self._run("-j", "dns", "stats")
        except WarpError:
            return {}
        if result.returncode:
            return {}
        data = _object(result.stdout)
        enabled = data.get("dns_proxy_enabled")
        if type(enabled) is not bool:
            return {}
        return {
            "dns_proxy_enabled": enabled,
            **{key: data[key] for key in ("total", "success", "timed_out")
               if type(data.get(key)) is int and data[key] >= 0},
        }

    def snapshot(self) -> WarpState:
        if not self.binary:
            return WarpState("missing", message="Install and open the official Cloudflare WARP app.")
        try:
            result = self._run("-j", "status")
            if result.returncode:
                result = self._run("status")
            data = _object(result.stdout)
            raw = data.get("status")
            if not isinstance(raw, str):
                raw = _setting(result.stdout, r"status(?: update)?").split(":", 1)[0]
            status = _STATUS.get(raw.lower().strip(), "unknown") if not result.returncode else "unknown"
            reason = f"{data.get('reason', '')} {result.stdout} {result.stderr}"
            message = _hint(reason) if status in ("unknown", "error", "disconnected") else ""
            if status == "disconnected" and message.startswith("Check"):
                message = ""
            settings = self._run("-j", "settings")
            settings_data = _object(settings.stdout) if not settings.returncode else {}
            body = settings_data.get("settings", {})
            if not isinstance(body, dict):
                body = {}
            if not body:
                settings = self._run("settings")
            mode = parse_mode(body.get("operation_mode") or body.get("mode") or
                              _setting(settings.stdout, r"(?:service )?mode"))
            protocol = str(body.get("warp_tunnel_protocol") or
                           _setting(settings.stdout, r"(?:WARP )?tunnel protocol")).lower()
            port = body.get("proxy_port") or body.get("local_proxy_port")
            if port is None and mode == "proxy":
                if body:
                    settings = self._run("settings")
                port = _setting(settings.stdout, r"(?:local )?proxy (?:listen(?:ing)? )?port")
            try:
                port = int(port)
            except (ValueError, TypeError):
                port = None
            locked = body.get("switch_locked") is True or (
                _setting(settings.stdout, r"switch locked").lower() == "true"
            )
            return WarpState(
                status, mode, {"masque": "MASQUE", "wireguard": "WireGuard"}.get(protocol, ""),
                locked, port if port is not None and 1 <= port <= 65535 else None, message,
                external_control=status == "connected" and self._external_policy(body, settings_data.get("sources")),
            )
        except WarpError as error:
            return WarpState("unknown", message=str(error))

    def registration_ready(self) -> None:
        result = self._run("registration", "show")
        if result.returncode:
            raise WarpError(_hint(result.stdout + result.stderr))

    def command(self, *args: str) -> str:
        """Return a sanitized error after sending a supported command."""
        try:
            result = self._run(*args)
        except WarpError as error:
            return str(error)
        return _hint(result.stdout + result.stderr) if result.returncode else ""

    def wait(self, expected: Callable[[WarpState], bool]) -> WarpState:
        expires = time.monotonic() + self.deadline
        state = self.snapshot()
        while not expected(state) and time.monotonic() < expires:
            time.sleep(0.35)
            state = self.snapshot()
        return state
