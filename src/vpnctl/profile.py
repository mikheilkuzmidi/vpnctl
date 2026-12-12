"""Strict, single-peer WireGuard profile import for the existing custom adapter."""

from __future__ import annotations

import base64
import binascii
import ipaddress
import re
import stat
import tempfile
from pathlib import Path


class ProfileError(ValueError):
    pass


_INTERFACE_FIELDS = {"privatekey", "address", "dns", "mtu"}
_PEER_FIELDS = {"publickey", "presharedkey", "allowedips", "endpoint", "persistentkeepalive"}


def valid_interface(value: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}", value))


def _key(value: str) -> str:
    try:
        if len(base64.b64decode(value, validate=True)) == 32:
            return value
    except (binascii.Error, ValueError):
        pass
    raise ProfileError("WireGuard keys must be 32-byte base64 values.")


def _addresses(value: str, parser, field: str) -> str:
    try:
        if "%" in value:
            raise ValueError
        return ", ".join(str(parser(part.strip())) for part in value.split(","))
    except ValueError:
        raise ProfileError(f"Invalid {field} in the WireGuard profile.") from None


def _endpoint(value: str) -> str:
    host, sep, port = value.rpartition(":")
    if not sep or not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
        raise ProfileError("The WireGuard endpoint needs a host and a valid port.")
    if host.startswith("[") and host.endswith("]"):
        try:
            if "%" not in host:
                return f"[{ipaddress.IPv6Address(host[1:-1])}]:{int(port)}"
        except ValueError:
            pass
    elif len(host) <= 253 and all(
        re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
        for label in host.rstrip(".").split(".")
    ):
        return f"{host}:{int(port)}"
    raise ProfileError("The WireGuard endpoint hostname is invalid.")


def _integer(value: str, low: int, high: int, field: str) -> int:
    if not re.fullmatch(r"[0-9]{1,5}", value) or not low <= int(value) <= high:
        raise ProfileError(f"Invalid {field} in the WireGuard profile.")
    return int(value)


def parse_profile(text: str) -> dict:
    sections: dict[str, dict[str, str]] = {}
    current: dict[str, str] | None = None
    accepted: set[str] = set()
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.lower() in ("[interface]", "[peer]"):
            section = line.lower()[1:-1]
            if section in sections:
                raise ProfileError("Import accepts exactly one Interface and one Peer.")
            current = sections[section] = {}
            accepted = _INTERFACE_FIELDS if section == "interface" else _PEER_FIELDS
            continue
        name, separator, value = line.partition("=")
        key = name.strip().lower()
        if current is None or not separator or key not in accepted or key in current or not value.strip():
            raise ProfileError("The profile contains unsupported or duplicate fields. Remove hooks and use a single-peer profile.")
        current[key] = value.strip()

    try:
        interface, peer = sections["interface"], sections["peer"]
        return {
            "private_key": _key(interface["privatekey"]),
            "preshared_key": _key(peer["presharedkey"]) if "presharedkey" in peer else "",
            "public_key": _key(peer["publickey"]),
            "endpoint": _endpoint(peer["endpoint"]),
            "address": _addresses(interface["address"], ipaddress.ip_interface, "interface address"),
            "dns": _addresses(interface["dns"], ipaddress.ip_address, "DNS address") if "dns" in interface else "",
            "allowed_ips": _addresses(peer["allowedips"], ipaddress.ip_network, "allowed route"),
            "mtu": _integer(interface["mtu"], 576, 65535, "MTU") if "mtu" in interface else 0,
            "keepalive": _integer(peer["persistentkeepalive"], 0, 65535, "keepalive") if "persistentkeepalive" in peer else 25,
        }
    except KeyError:
        raise ProfileError("Interface address, private key, peer public key, endpoint and allowed routes are required.") from None


def import_profile(path: Path) -> None:
    from vpnctl.config import atomic_write, configure_wg_custom, config_path, load_config
    from vpnctl.controls import Controls, wireguard_state

    try:
        if not stat.S_ISREG(path.stat().st_mode):
            raise ProfileError("Choose a regular WireGuard configuration file.")
        with path.open("rb") as file:
            raw = file.read(65537)
        if len(raw) > 65536:
            raise ProfileError("The WireGuard profile is too large.")
        profile = parse_profile(raw.decode("utf-8-sig"))
    except (OSError, UnicodeError):
        raise ProfileError("The WireGuard profile could not be read.") from None

    controls = Controls()
    with controls.change():
        if wireguard_state(controls.preferences())["state"] in ("connected", "unknown"):
            raise ProfileError("Disconnect the WireGuard profile before replacing it.")
        previous = load_config(create=False).wg_custom
        credentials = config_path().parent / "wireguard-profiles"
        credentials.mkdir(mode=0o700, parents=True, exist_ok=True)
        if credentials.is_symlink() or credentials.stat().st_mode & 0o077:
            raise ProfileError("The WireGuard credential directory must be private.")
        directory = Path(tempfile.mkdtemp(prefix="profile-", dir=credentials))
        private = directory / "private.key"
        preshared = directory / "preshared.key"
        psk = profile.pop("preshared_key")
        try:
            atomic_write(private, profile.pop("private_key") + "\n")
            if psk:
                atomic_write(preshared, psk + "\n")
            configure_wg_custom(
                interface=previous.interface if valid_interface(previous.interface) else "wgcustom",
                key_file=str(private), preshared_key_file=str(preshared) if psk else "", **profile,
            )
        except Exception:
            private.unlink(missing_ok=True)
            preshared.unlink(missing_ok=True)
            directory.rmdir()
            raise
        if isinstance(previous.key_file, str) and previous.key_file:
            old = Path(previous.key_file)
            if (old.parent.parent == credentials and old.parent.name.startswith("profile-")
                    and not old.parent.is_symlink() and old.name == private.name):
                try:
                    old.unlink(missing_ok=True)
                    (old.parent / preshared.name).unlink(missing_ok=True)
                    old.parent.rmdir()
                except OSError:
                    pass
