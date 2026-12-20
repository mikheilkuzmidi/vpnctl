"""Bounded, certificate-validated probes to fixed Cloudflare endpoints."""

from __future__ import annotations

import http.client
import ipaddress
import json
import secrets
import socket
import ssl
import struct
import subprocess
import sys
import time
from dataclasses import dataclass

import certifi

TRACE_HOST = "www.cloudflare.com"
TRACE_PATH = "/cdn-cgi/trace"
DOWNLOAD_HOST = "speed.cloudflare.com"
DOWNLOAD_BYTES = 262144
TIMEOUT = 4


class ProbeFailure(RuntimeError):
    pass


def resolve(host: str) -> tuple[dict[int, tuple], float]:
    script = (
        "import json,socket,sys,time; start=time.monotonic(); "
        "rows=socket.getaddrinfo(sys.argv[1],443,type=socket.SOCK_STREAM); "
        "print(json.dumps([rows,(time.monotonic()-start)*1000]))"
    )
    try:
        result = subprocess.run(
            [sys.executable, "-I", "-c", script, host], capture_output=True,
            text=True, timeout=TIMEOUT, check=False,
        )
        if result.returncode:
            raise ProbeFailure("The system resolver returned no usable answer.")
        addresses = {}
        rows, milliseconds = json.loads(result.stdout)
        for family, _, _, _, address in rows:
            if family in (socket.AF_INET, socket.AF_INET6):
                addresses.setdefault(family, tuple(address))
        if not addresses:
            raise ProbeFailure("The system resolver returned no address.")
        return addresses, milliseconds
    except subprocess.TimeoutExpired:
        raise ProbeFailure("The system DNS lookup timed out.") from None
    except (OSError, ValueError):
        raise ProbeFailure("The system resolver could not be checked.") from None


def dial(family: int, address: tuple, timeout: float = TIMEOUT) -> socket.socket:
    client = socket.socket(family, socket.SOCK_STREAM)
    client.settimeout(timeout)
    try:
        client.connect(address)
        return client
    except BaseException:
        client.close()
        raise


def _read_exact(conn: socket.socket, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk:
            raise ProbeFailure("The local SOCKS proxy closed the connection.")
        data.extend(chunk)
    return bytes(data)


def _socks_connect(conn: socket.socket, host: str, port: int) -> None:
    conn.sendall(b"\x05\x01\x00")
    if _read_exact(conn, 2) != b"\x05\x00":
        raise ProbeFailure("The local SOCKS proxy did not accept a no-authentication session.")
    name = host.encode("idna")
    conn.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + struct.pack(">H", port))
    version, result, reserved, address_type = _read_exact(conn, 4)
    if version != 5 or result or reserved:
        raise ProbeFailure("The local SOCKS proxy did not connect to the test service.")
    length = {1: 4, 4: 16}.get(address_type)
    if address_type == 3:
        length = _read_exact(conn, 1)[0]
    if length is None:
        raise ProbeFailure("The local SOCKS proxy returned an invalid address type.")
    _read_exact(conn, length + 2)


@dataclass(frozen=True)
class Sample:
    tls: str
    issuer: str
    expires: str
    tcp_ms: float
    tls_ms: float
    http_status: int
    body: bytes
    body_seconds: float


def sample(
    family: int,
    address: tuple,
    *,
    host: str = TRACE_HOST,
    path: str = TRACE_PATH,
    proxy: bool = False,
    limit: int = 4096,
    context: ssl.SSLContext | None = None,
) -> Sample:
    then = time.monotonic()
    try:
        with dial(family, address) as conn:
            if proxy:
                _socks_connect(conn, host, 443)
            tcp_ms = (time.monotonic() - then) * 1000
            if context is None:
                context = ssl.create_default_context(cafile=certifi.where())
                context.minimum_version = ssl.TLSVersion.TLSv1_2
            then = time.monotonic()
            with context.wrap_socket(conn, server_hostname=host) as tls:
                tls_ms = (time.monotonic() - then) * 1000
                cert = tls.getpeercert()
                issuer = " / ".join(
                    value for group in cert.get("issuer", ()) for key, value in group
                    if key in ("organizationName", "commonName") and value.isprintable()
                )[:160]
                expires = ""
                if cert.get("notAfter"):
                    from datetime import UTC, datetime
                    expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), UTC).isoformat()
                tls.sendall(
                    f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n"
                    "Accept-Encoding: identity\r\nUser-Agent: vpnctl-inspector\r\n\r\n".encode("ascii")
                )
                then = time.monotonic()
                try:
                    with http.client.HTTPResponse(tls) as response:
                        response.begin()
                        body = response.read(limit + 1)
                        code = response.status
                except (OSError, http.client.HTTPException):
                    body, code = b"", 0
                return Sample(tls.version() or "", issuer, expires, tcp_ms, tls_ms,
                              code, body if len(body) <= limit else b"", time.monotonic() - then)
    except ssl.SSLCertVerificationError as error:
        reason = "TLS hostname did not match." if error.verify_code in (62, 64) else "TLS certificate validation failed."
        raise ProbeFailure(reason) from None
    except ssl.SSLError:
        raise ProbeFailure("The TLS handshake failed.") from None
    except TimeoutError:
        raise ProbeFailure("The connection or handshake timed out.") from None
    except OSError:
        raise ProbeFailure("The target could not be reached on this path.") from None


def trace_fields(data: Sample) -> dict[str, str]:
    if data.http_status != 200:
        return {}
    fields = dict(line.split("=", 1) for line in data.body.decode("ascii", "ignore").splitlines() if "=" in line)
    result = {}
    if fields.get("warp") in {"on", "plus", "off"}:
        result["warp"] = fields["warp"]
    try:
        result["ip"] = str(ipaddress.ip_address(fields.get("ip", "")))
    except ValueError:
        pass
    return result


def dns_stub(address: str, port: int = 53) -> float:
    """Ask a documented local WARP DNS proxy for one A record."""
    ip = ipaddress.ip_address(address)
    family = socket.AF_INET if ip.version == 4 else socket.AF_INET6
    tid = secrets.randbits(16)
    question = b"".join(bytes([len(label)]) + label.encode("ascii") for label in TRACE_HOST.split(".")) + b"\0\0\x01\0\x01"
    request = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0) + question
    then = time.monotonic()
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as conn:
            conn.settimeout(2)
            conn.connect((address, port))
            conn.send(request)
            data = conn.recv(4096)
    except OSError:
        raise ProbeFailure("The local DNS proxy did not answer.") from None
    if len(data) <= 12 + len(question):
        raise ProbeFailure("The local DNS proxy returned an incomplete answer.")
    reply, flags, questions, answers = struct.unpack(">HHHH", data[:8])
    if reply != tid or flags & 0x8000 == 0 or flags & 0x020f or questions != 1 or not answers:
        raise ProbeFailure("The local DNS proxy returned no usable answer.")
    if data[12:12 + len(question)].lower() != question:
        raise ProbeFailure("The local DNS proxy answered a different question.")
    offset = 12 + len(question)
    for _ in range(answers):
        while offset < len(data) and 0 < data[offset] < 64:
            offset += 1 + data[offset]
        if offset >= len(data):
            break
        name_end = offset + (2 if data[offset] & 0xc0 == 0xc0 else 1)
        if name_end + 10 > len(data):
            break
        kind, rclass, _, size = struct.unpack(">HHIH", data[name_end:name_end + 10])
        offset = name_end + 10 + size
        if offset <= len(data) and (kind, rclass, size) == (1, 1, 4):
            return (time.monotonic() - then) * 1000
    raise ProbeFailure("The local DNS proxy response contained no address record.")
