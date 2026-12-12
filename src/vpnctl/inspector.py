"""Local connection evidence and opt-in, fixed-destination diagnostics."""

from __future__ import annotations

import ipaddress
import json
import re
import shutil
import socket
import statistics
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

from vpnctl import connectivity as probe
from vpnctl.controls import Controls
from vpnctl.warp_client import MODES
from vpnctl.wifi import mac_wifi

WARP_RESOLVERS = {"127.0.2.2", "127.0.2.3", "fd01:db8:1111::2", "fd01:db8:1111::3"}
SAFE_INTERFACES = re.compile(r"(?:en|eth|utun|tun|tap|wg|wlan|lo|bridge|awdl|llw|gif|stf)\d{0,5}|wgcustom")
TUNNEL = re.compile(r"(?:utun|tun|tap|wg|warp|tailscale|ipsec|ppp|gif|stf)")


def _name(value: str, show_addresses: bool) -> str:
    if not value:
        return "Unavailable"
    if SAFE_INTERFACES.fullmatch(value) or show_addresses and re.fullmatch(r"[\w.-]{1,30}", value):
        return value
    return "Interface name hidden"


def _address(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value.split("%")[0]))
    except ValueError:
        return ""


def _json(text: str, fallback):
    try:
        result = json.loads(text)
        return result if isinstance(result, type(fallback)) else fallback
    except ValueError:
        return fallback


def _command(*args: str) -> str:
    try:
        result = subprocess.run(
            args, capture_output=True, text=True, errors="replace",
            stdin=subprocess.DEVNULL, timeout=3, check=False,
        )
        return result.stdout if result.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired):
        return ""


def mac_interfaces(text: str) -> dict:
    links: dict = {}
    current: dict | None = None
    for line in text.splitlines():
        match = re.match(r"^([^:\s]+): flags=[\da-fA-F]+<([^>]*)>.*?\bmtu (\d+)", line)
        if match:
            name, flags, mtu = match.groups()
            current = links[name] = {
                "mtu": int(mtu), "state": "up" if "UP" in flags.split(",") else "down",
                "v4": [], "v6": [],
            }
        elif current is not None:
            parts = line.split()
            if len(parts) >= 2 and parts[0] in ("inet", "inet6"):
                address = _address(parts[1])
                if address:
                    current["v4" if parts[0] == "inet" else "v6"].append(address)
            elif line.lstrip().startswith("status:"):
                status = line.split(":", 1)[1].strip()
                if status in ("active", "inactive"):
                    current["state"] = status
    return links


def mac_routes(text: str) -> dict:
    family = ""
    routes: dict = {}
    for line in text.splitlines():
        if line.strip() in ("Internet:", "Internet6:"):
            family = "v6" if line.strip() == "Internet6:" else "v4"
        parts = line.split()
        if family and len(parts) >= 4 and parts[0] == "default":
            entry = {"gateway": _address(parts[1]), "interface": parts[3],
                     "scoped": "I" in parts[2]}
            if entry not in routes.setdefault(family, []):
                routes[family].append(entry)
    return routes


def mac_resolvers(text: str) -> list:
    groups: list = []
    current = None
    scope = "default"
    for line in text.splitlines():
        if line.startswith("DNS configuration"):
            scope = "scoped" if "scoped" in line else "default"
        if re.match(r"^resolver #\d+", line):
            current = {"scope": scope, "interface": "", "servers": [], "domain": False}
            groups.append(current)
        if current is None:
            continue
        match = re.search(r"nameserver\[\d+\]\s*:\s*(\S+)", line)
        if match and (address := _address(match[1])):
            current["servers"].append(address)
        match = re.search(r"if_index\s*:\s*\d+\s*\(([^)]+)\)", line)
        if match:
            current["interface"] = match[1]
        if re.match(r"^\s+domain\s*:", line):
            current["domain"] = True
    return [group for group in groups if group["servers"]]


def mac_proxies(text: str) -> list[str]:
    kinds = {"HTTPEnable": "HTTP", "HTTPSEnable": "HTTPS", "SOCKSEnable": "SOCKS",
             "ProxyAutoConfigEnable": "PAC", "ProxyAutoDiscoveryEnable": "auto-discovery"}
    return sorted({kinds[match[1]] for line in text.splitlines()
                   if (match := re.match(r"^\s*(\w+)\s*:\s*1\s*$", line)) and match[1] in kinds})


def mac_counters(text: str) -> dict:
    rows = {}
    header: list[str] = []
    for line in text.splitlines():
        parts = line.split()
        if parts and parts[0] == "Name":
            header = parts
            continue
        if not header or len(parts) < len(header) - 1 or len(parts) < 3 or not parts[2].startswith("<Link#"):
            continue
        # Address is optional in some netstat versions. Columns after Address are right aligned.
        tail = header[header.index("Address") + 1:] if "Address" in header else []
        values = dict(zip(tail, parts[-len(tail):])) if tail else {}
        if all(values.get(key, "").isdigit() for key in ("Ibytes", "Obytes")):
            rows[parts[0].rstrip("*")] = [int(values["Ibytes"]), int(values["Obytes"])]
    return rows


def counter_change(before: list[int] | None, after: list[int], interval: float) -> list[int] | None:
    if before is None or interval <= 0 or any(new < old for old, new in zip(before, after)):
        return None
    return [new - old for old, new in zip(before, after)]


def _linux_resolvers() -> tuple[list, str]:
    text = _command("resolvectl", "dns") if shutil.which("resolvectl") else ""
    groups = []
    for line in text.splitlines():
        label, _, values = line.partition(":")
        servers = [address for value in values.split() if (address := _address(value))]
        if servers:
            link = re.search(r"^Link \d+ \(([^)]+)\)", label)
            groups.append({"scope": "scoped" if link else "default", "interface": link[1] if link else "",
                           "servers": servers, "domain": False})
    if groups:
        return groups, "resolvectl dns"
    try:
        lines = Path("/etc/resolv.conf").read_text().splitlines()
    except OSError:
        return [], "/etc/resolv.conf"
    servers = [address for line in lines
               if (match := re.match(r"^\s*nameserver\s+(\S+)", line))
               and (address := _address(match[1]))]
    return ([{"scope": "default", "interface": "", "servers": servers, "domain": False}] if servers else []), "/etc/resolv.conf"


def _linux_links() -> dict:
    links = {}
    for item in _json(_command("ip", "-j", "address", "show"), []):
        name = item.get("ifname")
        if name:
            values = item.get("addr_info", [])
            links[name] = {
                "mtu": item.get("mtu", 0), "state": item.get("operstate", "unknown").lower(),
                "v4": [value["local"] for value in values if value.get("family") == "inet" and _address(value.get("local", ""))],
                "v6": [value["local"] for value in values if value.get("family") == "inet6" and _address(value.get("local", ""))],
            }
    return links


def _linux_counters() -> dict:
    rows = {}
    for item in _json(_command("ip", "-j", "-s", "link", "show"), []):
        stats = item.get("stats64", item.get("stats", {}))
        counts = [stats.get(direction, {}).get("bytes") for direction in ("rx", "tx")]
        if item.get("ifname") and all(isinstance(value, int) for value in counts):
            rows[item["ifname"]] = counts
    return rows


def _linux_routes(family: str) -> list:
    text = _command("ip", "-j", f"-{family[-1]}", "route", "show", "default")
    return [{"interface": row.get("dev", ""), "gateway": _address(row.get("gateway", "")),
             "scoped": False} for row in _json(text, [])]


def _linux_wifi(links: dict) -> dict[str, str]:
    if not shutil.which("iw"):
        return {}
    for link in links:
        if not link.startswith(("wl", "wlan")) or not re.fullmatch(r"[\w.-]{1,30}", link):
            continue
        status = _command("iw", "dev", link, "link")
        values = {}
        for key, pattern, unit in (
            ("Signal", r"^\s*signal:\s*(-?\d+)\s*dBm", "dBm"),
            ("Frequency", r"^\s*freq:\s*(\d+)", "MHz"),
            ("Transmit", r"^\s*tx bitrate:\s*(\d+(?:\.\d+)?)\s*MBit/s", "Mbps link rate"),
        ):
            if match := re.search(pattern, status, re.MULTILINE):
                values[key] = f"{key} {match[1]} {unit}"
        if values:
            return values
    return {}


def _read_local() -> tuple:
    mac = sys.platform == "darwin"
    with ThreadPoolExecutor(max_workers=4) as pool:
        if mac:
            links = pool.submit(lambda: mac_interfaces(_command("/sbin/ifconfig", "-a")))
            routes = pool.submit(lambda: mac_routes(_command("/usr/sbin/netstat", "-rn")))
            dns = pool.submit(lambda: (mac_resolvers(_command("/usr/sbin/scutil", "--dns")), "scutil --dns"))
            proxy = pool.submit(lambda: _command("/usr/sbin/scutil", "--proxy"))
            proxies = proxy.result()
            return links.result(), routes.result(), *dns.result(), mac_proxies(proxies) if proxies else None
        links = pool.submit(_linux_links)
        routes4 = pool.submit(_linux_routes, "v4")
        routes6 = pool.submit(_linux_routes, "v6")
        dns = pool.submit(_linux_resolvers)
        return links.result(), {"v4": routes4.result(), "v6": routes6.result()}, *dns.result(), None


def inspect_network(
    *,
    active: bool = False,
    throughput: bool = False,
    public: bool = False,
    show_addresses: bool = False,
    baseline: dict | None = None,
    controls: Controls | None = None,
) -> dict:
    controls = controls or Controls()
    connection = controls.snapshot()
    timed_at = datetime.now(UTC).isoformat(timespec="seconds")
    report = {"schema": 1, "timestamp": timed_at, "redacted": not (show_addresses or public), "rows": []}

    def add(section, key, title, state, value, source, next_step="", **data):
        report["rows"].append({
            "section": section, "id": key, "title": title, "state": state, "value": value,
            "source": source, "timestamp": datetime.now(UTC).isoformat(timespec="seconds"),
            "next_step": next_step, "data": data,
        })

    warp, wg = connection["warp"], connection["wireguard"]
    mode = MODES.get(warp["mode"])
    enabled = warp["status"] == "connected"
    mac = sys.platform == "darwin"
    links, routes, resolvers, dns_source, proxies = _read_local()
    interface_source = "ifconfig" if mac else "ip address"
    route_source = "netstat route table" if mac else "ip route"
    counter_source = "netstat interface counters" if mac else "ip link counters"

    warp_text = f"{warp['status'].capitalize()} · {mode.name}" if mode else warp["status"].capitalize()
    if enabled and mode and mode.traffic != "none" and warp["protocol"]:
        warp_text += f" · {warp['protocol']}"
    add("Connection", "warp-state", "Cloudflare WARP", "observed" if mode else "unavailable", warp_text,
        "warp-cli status and settings", warp["message"], mode=warp["mode"], status=warp["status"], tunnel_protocol=warp["protocol"])
    if mode:
        add("Connection", "warp-scope", "Mode scope", "configured", mode.scope, "warp-cli settings")
    if wg["ready"] or wg["state"] != "missing":
        age = wg["handshake_age"]
        msg = f"Peer handshake {age}s ago." if age is not None else "Peer handshake unavailable."
        add("Connection", "wireguard", "Custom WireGuard",
            "observed" if wg["state"] in ("connected", "disconnected") else "unavailable",
            f"{wg['state'].capitalize()} · {msg}" if wg["state"] == "connected" else wg["state"].capitalize(),
            "WireGuard interface and peer counters", wg["message"], handshake_age=age)

    priority = []
    for family in ("v4", "v6"):
        entries = routes.get(family, [])
        details = []
        for route in entries:
            name = route["interface"]
            if name and name not in priority:
                priority.append(name)
            gateway = route["gateway"] if show_addresses and route["gateway"] else "gateway hidden" if route["gateway"] else "link route"
            value = f"{_name(name, show_addresses)} · {gateway}"
            if route["scoped"]:
                value += " · scoped"
            details.append(value)
        add("Routing", f"default-{family}", f"IPv{family[-1]} default routes", "observed" if details else "unavailable",
            " / ".join(details) if details else "No default route reported.",
            route_source, "" if details else "Check the interface link and address for this family.",
            count=len(details), interfaces=[_name(row["interface"], show_addresses) for row in entries])

    priority.extend(name for name in links if name not in priority and name != "lo0" and name != "lo")
    count = mac_counters if mac else _linux_counters

    def counters():
        return count(_command("/usr/sbin/netstat", "-ibn")) if mac else count()

    before = counters()
    tick = time.monotonic()
    if before:
        time.sleep(0.45)
    after = counters() if before else {}
    interval = time.monotonic() - tick
    for idx, name in enumerate(priority):
        if name not in links:
            continue
        link = links[name]
        if link["state"] in ("inactive", "down") and not link["v4"] and not link["v6"] and name not in [
            row["interface"] for rows in routes.values() for row in rows
        ]:
            continue
        role = "Tunnel-style" if TUNNEL.match(name) else "Network link"
        families = []
        for family in ("v4", "v6"):
            addresses = link[family]
            families.append(f"{', '.join(addresses)}" if show_addresses and addresses
                            else f"{len(addresses)} IPv{family[-1]} address" + ("es" if len(addresses) != 1 else ""))
        label = _name(name, show_addresses)
        add("Interfaces", f"link-{idx}", label, "observed",
            f"{role} · {link['state']} · MTU {link['mtu']} · {' · '.join(families)}",
            interface_source, mtu=link["mtu"], link_state=link["state"], tunnel_style=bool(TUNNEL.match(name)),
            ipv4_count=len(link["v4"]), ipv6_count=len(link["v6"]))
        if name in after and (name in priority[:2] or name == wg["interface"]):
            rx, tx = after[name]
            deltas = counter_change(before.get(name), after[name], interval)
            rate = f" · {deltas[0]} B received / {deltas[1]} B sent in {interval:.2f}s" if deltas is not None else " · delta unavailable after a reset"
            add("Interfaces", f"counters-{idx}", f"{label} traffic", "observed",
                f"{rx:,} B received / {tx:,} B sent total{rate}", counter_source,
                received_bytes=rx, sent_bytes=tx, delta_bytes=deltas, interval_seconds=round(interval, 3))
    if not links:
        add("Interfaces", "links-unavailable", "Interface details", "unavailable", "No link details returned.",
            interface_source, "Check that the OS interface tool is available.")

    if mac:
        wifi = mac_wifi()
        units = {
            "signal_dbm": ("Signal", "dBm"), "noise_dbm": ("Noise", "dBm"),
            "snr_db": ("SNR", "dB"), "channel": ("Channel", ""),
            "rate_mbps": ("Transmit", "Mbps link rate"),
        }
        values = [f"{label} {wifi[key]:g} {unit}".rstrip() for key, (label, unit) in units.items() if key in wifi]
        add("Interfaces", "wifi-link", "Wi-Fi radio", "observed" if values else "unavailable",
            " · ".join(values) if values else "No current Wi-Fi radio reading.",
            "macOS CoreWLAN",
            "" if values else "Connect to Wi-Fi to check the metrics macOS makes available.", **wifi)
    else:
        wifi = _linux_wifi(links)
        add("Interfaces", "wifi-link", "Wi-Fi radio", "observed" if wifi else "unavailable",
            " · ".join(wifi.values()) if wifi else "No current Wi-Fi radio reading.",
            "iw link", "" if wifi else "Check that a Wi-Fi interface is associated and iw is installed.")

    servers = {value for group in resolvers for value in group["servers"]}
    stubs = sorted(servers & WARP_RESOLVERS)
    add("DNS and proxy", "system-dns", "System DNS resolvers", "observed" if resolvers else "unavailable",
        f"{len(resolvers)} resolver groups · {len(servers)} distinct servers" if resolvers else "Resolver list unavailable.",
        dns_source, "" if resolvers else "Check the device's system DNS configuration.",
        count=len(servers), scoped_groups=sum(group["scope"] == "scoped" for group in resolvers),
        warp_stub=bool(stubs))
    for idx, group in enumerate(resolvers):
        title = f"{group['scope'].capitalize()} resolver"
        if group["interface"]:
            title += " · " + _name(group["interface"], show_addresses)
        values = ", ".join(group["servers"]) if show_addresses else f"{len(group['servers'])} server(s)"
        role = " · domain-specific" if group["domain"] else ""
        if set(group["servers"]) & WARP_RESOLVERS:
            values += " · WARP local DNS proxy listed"
        add("DNS and proxy", f"resolver-{idx}", title, "observed", values + role, dns_source)
    if enabled and mode and mode.dns and stubs and servers - WARP_RESOLVERS:
        add("DNS and proxy", "dns-scopes", "Other resolver scopes", "observed",
            "The OS also lists non-WARP resolvers. Resolver scope can vary by domain and interface.",
            dns_source, "Review scoped resolvers if a specific application resolves unexpectedly.")
    if mode and mode.dns:
        add("DNS and proxy", "warp-dns", "WARP DNS transport", "configured",
            f"{mode.dns} selected · " + ("local WARP resolver listed" if enabled and stubs else "local WARP resolver unconfirmed"),
            "warp-cli settings and OS resolver configuration",
            "Resolver listings and test answers cannot establish upstream DNS transport.")
        if enabled:
            client = getattr(controls, "warp", None)
            activity = client.dns_activity() if client is not None else {}
            if activity:
                running = activity["dns_proxy_enabled"]
                value = "WARP reports its DNS proxy enabled." if running else "WARP reports its DNS proxy disabled."
                if running and "total" in activity:
                    value = f"WARP reports {activity['total']:,} DNS requests."
                add("DNS and proxy", "warp-dns-activity", "WARP DNS proxy activity", "observed", value,
                    "warp-cli dns stats",
                    "These are aggregate proxy counters. Upstream DoH or DoT remains unverified.", **activity)
            else:
                add("DNS and proxy", "warp-dns-activity", "WARP DNS proxy activity", "unavailable",
                    "The client did not provide aggregate DNS counters.", "warp-cli dns stats")
    elif mode:
        add("DNS and proxy", "warp-dns", "WARP DNS transport", "configured",
            "System DNS scope" if mode.traffic != "proxy" else "DNS follows each application's proxy settings.",
            "warp-cli settings")
    add("DNS and proxy", "proxy-settings", "System proxy", "observed" if proxies is not None else "unavailable",
        ", ".join(proxies) if proxies else "No system proxy enabled." if proxies is not None else "No unified system proxy view on this platform.",
        "scutil --proxy" if mac else "System proxy settings",
        "Applications may have their own proxy configuration.", enabled_types=proxies)
    if enabled and mode and mode.traffic == "proxy":
        port = warp["proxy_port"]
        add("DNS and proxy", "proxy-sock", "WARP local proxy", "configured" if port else "inconclusive",
            f"Loopback port {port} reported by WARP" if port else "WARP did not report a local proxy port.",
            "warp-cli settings", "Run connectivity tests to verify the configured SOCKS path." if port else
            "Check the local proxy port in the Cloudflare WARP app.")
    if active or throughput or public:
        _active_tests(add, warp, stubs, throughput, public)
    else:
        add("Connectivity tests", "test-ready", "On-demand tests", "available",
            "DNS timing, certificate validation and family-specific WARP evidence.", "Cloudflare connectivity endpoint",
            "Run tests to measure the current connection.")
    if baseline:
        _compare_rows(baseline, report)
    return report


def _compare_rows(baseline: dict, report: dict) -> None:
    # Accept only typed fields from a privacy-safe export. Imported values and
    # labels are never reflected in output.
    rows = baseline.get("rows", [])
    if baseline.get("schema") != 1 or baseline.get("redacted") is not True or not isinstance(rows, list):
        return
    keys = {"warp-state": ("mode", "status", "tunnel_protocol"), "default-v4": ("count", "interfaces"),
            "default-v6": ("count", "interfaces"), "system-dns": ("count", "scoped_groups", "warp_stub"),
            "proxy-settings": ("enabled_types",)}
    previous = {row.get("id"): row.get("data") for row in rows[:500]
                if isinstance(row, dict) and isinstance(row.get("id"), str)}
    for row in list(report["rows"]):
        relevant = keys.get(row["id"])
        old = previous.get(row["id"])
        if not relevant or not isinstance(old, dict):
            continue
        changed = any(old.get(key) != row["data"].get(key) for key in relevant)
        report["rows"].append({
            **row, "section": "Comparison", "id": "compare-" + row["id"],
            "state": "observed", "value": "Changed since baseline" if changed else "Matches baseline",
            "source": "Current reading and saved baseline", "next_step": "", "data": {"changed": changed},
        })


def _active_tests(add, warp: dict, stubs: list, throughput: bool, public: bool) -> None:
    section = "Connectivity tests"
    source = "Certificate-validated Cloudflare connectivity endpoint"
    mode = MODES.get(warp["mode"]) if warp["status"] == "connected" else None
    proxy = bool(mode and mode.traffic == "proxy")
    if proxy and not warp["proxy_port"]:
        add(section, "proxy-test", "SOCKS path", "inconclusive", "Proxy port unavailable. The proxy test could not run.",
            "warp-cli settings", "Check the configured port in the Cloudflare app.")
        return
    if proxy:
        addresses = {socket.AF_INET: ("127.0.0.1", warp["proxy_port"])}
        add(section, "dns-time", "DNS resolution", "inconclusive", "SOCKS resolves the test hostname remotely.",
            "SOCKS5 hostname request")
    else:
        try:
            addresses, elapsed = probe.resolve(probe.TRACE_HOST)
            add(section, "dns-time", "System DNS lookup", "observed", f"{elapsed:.1f} ms",
                "OS getaddrinfo", "An answer may be cached and does not identify its DNS transport.",
                milliseconds=round(elapsed, 2))
        except probe.ProbeFailure as error:
            add(section, "dns-time", "System DNS lookup", "failed", str(error), "OS getaddrinfo",
                "Check the default route and system resolver, then run tests again.")
            return
    if stubs and mode and mode.dns:
        try:
            elapsed = probe.dns_stub(stubs[0])
            add(section, "dns-stub-test", "WARP local DNS proxy reply", "verified",
                f"Matching DNS answer in {elapsed:.1f} ms.", "Direct query to the documented local WARP DNS proxy",
                "The upstream DNS transport remains unverified.", milliseconds=round(elapsed, 2))
        except probe.ProbeFailure as error:
            add(section, "dns-stub-test", "WARP local DNS proxy reply", "inconclusive", str(error),
                "Local WARP DNS proxy", "Check WARP and system resolver settings.")
    with ThreadPoolExecutor(max_workers=2) as pool:
        tests = {family: pool.submit(probe.sample, family, address, proxy=proxy) for family, address in addresses.items()}
        successful = 0
        for family in (socket.AF_INET, socket.AF_INET6):
            if proxy and family == socket.AF_INET6:
                continue
            label = "SOCKS path" if proxy else "IPv6" if family == socket.AF_INET6 else "IPv4"
            suffix = "proxy" if proxy else "v6" if family == socket.AF_INET6 else "v4"
            if family not in tests:
                add(section, f"tls-{suffix}", f"{label} TLS", "inconclusive",
                    "The resolver provided no address for this family.", "OS getaddrinfo")
                continue
            try:
                result = tests[family].result()
            except probe.ProbeFailure as error:
                add(section, f"tls-{suffix}", f"{label} TLS", "failed", str(error), source,
                    "Check the route, service availability, system clock and certificate trust.")
                continue
            successful += 1
            add(section, f"tls-{suffix}", f"{label} TLS", "verified",
                f"{result.tls} · hostname and chain validated · {result.tls_ms:.1f} ms",
                source, issuer=result.issuer, not_after=result.expires, tcp_ms=round(result.tcp_ms, 2),
                tls_ms=round(result.tls_ms, 2), negotiated=result.tls)
            if result.issuer or result.expires:
                add(section, f"certificate-{suffix}", f"{label} certificate", "observed",
                    " · ".join(item for item in (result.issuer, f"Expires {result.expires[:10]}" if result.expires else "") if item),
                    source, issuer=result.issuer, not_after=result.expires)
            trace = probe.trace_fields(result)
            flag = trace.get("warp")
            expects_warp = bool(mode and mode.traffic in ("device", "proxy"))
            if expects_warp and flag in ("on", "plus"):
                level = "verified"
                value = "Cloudflare recognized WARP on this request."
            elif expects_warp and flag == "off":
                level = "failed"
                value = "Cloudflare did not recognize WARP on this request."
            elif flag:
                level = "observed"
                value = "Cloudflare recognized WARP on this request." if flag in ("on", "plus") else "Cloudflare reported WARP off for this request."
            else:
                level = "inconclusive"
                value = "The test did not return a recognized WARP marker."
            add(section, f"trace-{suffix}", f"{label} WARP evidence", level, value, source,
                "Applies to this request. DNS behavior and other applications may differ.",
                marker=flag, http_status=result.http_status)
            if public:
                value = trace.get("ip")
                add(section, f"public-{suffix}", f"{label} public address", "observed" if value else "unavailable",
                    value or "The connectivity endpoint supplied no address.", source, address=value)

    if not proxy:
        address = addresses.get(socket.AF_INET) or addresses.get(socket.AF_INET6)
        family = socket.AF_INET if socket.AF_INET in addresses else socket.AF_INET6
        _timings(add, family, address)
        _packet_loss(add, family, address)
    if public:
        _network_operator(add, addresses if proxy else None)
    if throughput and successful:
        _download(add, addresses if proxy else None)


def _timings(add, family, address) -> None:
    def time_connection():
        then = time.monotonic()
        try:
            with probe.dial(family, address, timeout=2):
                return (time.monotonic() - then) * 1000
        except OSError:
            return None

    with ThreadPoolExecutor(max_workers=3) as pool:
        values = list(pool.map(lambda _: time_connection(), range(3)))
    clean = [value for value in values if value is not None]
    median = statistics.median(clean) if clean else None
    jitter = statistics.pstdev(clean) if len(clean) >= 2 else None
    family_name = "IPv4" if family == socket.AF_INET else "IPv6"
    result = f"{3 - len(clean)}/3 attempts failed"
    if median is not None:
        result += f" · {median:.1f} ms median"
    if jitter is not None:
        result += f" · {jitter:.1f} ms jitter"
    add("Connectivity tests", "tcp-latency", "TCP connection quality", "observed" if clean else "failed",
        f"{family_name} · {result}", "Three TCP connection attempts to Cloudflare",
        "TCP failures and timing variation are not packet-level loss.",
        median_ms=round(median, 2) if median is not None else None,
        jitter_ms=round(jitter, 2) if jitter is not None else None, attempts=3, failed=3-len(clean))


def _packet_loss(add, family, address) -> None:
    label = "IPv4" if family == socket.AF_INET else "IPv6"
    mac = sys.platform == "darwin"
    if mac:
        cmd = ["/sbin/ping", "-n", "-c", "3", "-W", "500"] if family == socket.AF_INET else [
            "/sbin/ping6", "-n", "-c", "3", "-W", "500"
        ]
    else:
        cmd = ["ping", "-4" if family == socket.AF_INET else "-6", "-n", "-c", "3", "-W", "1"]
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"}
    output = ""
    try:
        run = subprocess.run([*cmd, address[0]], capture_output=True, text=True,
                             timeout=5, env=env, stdin=subprocess.DEVNULL)
        output = run.stdout
    except (OSError, subprocess.TimeoutExpired):
        pass
    match = re.search(r"(\d+(?:\.\d+)?)% packet loss", output)
    if match:
        loss = float(match[1])
        add("Connectivity tests", "packet-loss", "ICMP echo loss", "observed",
            f"{label} · {loss:g}% loss in three echo requests", "OS ping to the fixed connectivity endpoint",
            "ICMP handling can differ from application traffic.", loss_percent=loss, sent=3)
    else:
        add("Connectivity tests", "packet-loss", "ICMP echo loss", "unavailable",
            "The OS did not return an ICMP measurement.", "OS ping to the fixed connectivity endpoint",
            "Check whether ping is available and permitted.")


def _network_operator(add, proxy_addresses) -> None:
    source = "Cloudflare Speed Test network metadata"
    try:
        addresses = proxy_addresses or probe.resolve(probe.DOWNLOAD_HOST)[0]
        family, address = next(iter(addresses.items()))
        result = probe.sample(family, address, host=probe.DOWNLOAD_HOST, path="/meta",
                              proxy=proxy_addresses is not None, limit=16384)
        meta = _json(result.body.decode("utf-8", "replace"), {}) if result.http_status == 200 else {}
        asn = meta.get("asn")
        operator = meta.get("asOrganization")
        if not isinstance(operator, str) or len(operator) > 120 or not operator.isprintable():
            operator = ""
        if isinstance(asn, str) and re.fullmatch(r"\d{1,10}", asn):
            asn = int(asn)
        if type(asn) is not int or not 1 <= asn <= 4294967295:
            asn = None
        if not (asn or operator):
            raise probe.ProbeFailure("The metadata service did not report an ASN or network operator.")
        add("Connectivity tests", "egress-network", "Egress network", "observed",
            " · ".join(part for part in (f"AS{asn}" if asn else "", operator) if part), source,
            "This identifies the network seen by the metadata service for its request.",
            asn=asn, operator=operator)
    except probe.ProbeFailure as error:
        add("Connectivity tests", "egress-network", "Egress network", "unavailable", str(error), source)


def _download(add, proxy_addresses) -> None:
    try:
        addresses = proxy_addresses or probe.resolve(probe.DOWNLOAD_HOST)[0]
        family, address = next(iter(addresses.items()))
        data = probe.sample(family, address, host=probe.DOWNLOAD_HOST,
                            path=f"/__down?bytes={probe.DOWNLOAD_BYTES}",
                            proxy=proxy_addresses is not None, limit=probe.DOWNLOAD_BYTES)
        if data.http_status != 200 or len(data.body) != probe.DOWNLOAD_BYTES or data.body_seconds <= 0:
            raise probe.ProbeFailure("The server did not return the requested sample.")
        speed = len(data.body) * 8 / data.body_seconds / 1_000_000
        add("Connectivity tests", "throughput", "Download sample", "observed",
            f"{speed:.2f} Mbps over a 256 KiB response", "Cloudflare speed endpoint",
            "A short sample reflects this transfer only.", mbps=round(speed, 2), bytes=len(data.body))
    except probe.ProbeFailure as error:
        add("Connectivity tests", "throughput", "Download sample", "inconclusive", str(error), "Cloudflare speed endpoint")
