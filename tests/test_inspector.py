import contextlib
import ipaddress
import json
import socket
import ssl
import struct
import subprocess
import threading
from types import SimpleNamespace

import pytest
from click.testing import CliRunner

from vpnctl import connectivity, inspector
from vpnctl.cli import main


@pytest.fixture(scope="module")
def cert(tmp_path_factory):
    folder = tmp_path_factory.mktemp("fixture-tls")
    public, private = folder / "cert.pem", folder / "key.pem"
    result = subprocess.run(
        ["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "2", "-subj",
         "/CN=vpnctl-fixture.test", "-keyout", str(private), "-out", str(public)],
        capture_output=True,
    )
    if result.returncode:
        pytest.fail("Could not create the disposable TLS fixture.")
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(public, private)
    return server, ssl.create_default_context(cafile=str(public))


@contextlib.contextmanager
def test_service(context, handler=None, *, response=b"warp=on\nip=192.0.2.22\n"):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(3)

        def serve():
            try:
                conn, _ = listener.accept()
                with conn:
                    conn.settimeout(2)
                    if handler:
                        handler(conn)
                    with context.wrap_socket(conn, server_side=True) as encrypted:
                        encrypted.recv(2048)
                        encrypted.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: "
                                          + str(len(response)).encode() + b"\r\n\r\n" + response)
            except (ssl.SSLError, TimeoutError, BrokenPipeError, ConnectionResetError):
                pass

        worker = threading.Thread(target=serve, daemon=True)
        worker.start()
        yield listener.getsockname()
        worker.join(timeout=4)


test_service.__test__ = False


def test_tls_trust_hostname_and_provider_evidence(cert):
    server, client = cert
    with test_service(server) as address:
        value = connectivity.sample(socket.AF_INET, address, host="vpnctl-fixture.test", context=client)
    assert value.tls.startswith("TLS")
    assert value.expires and value.issuer == "vpnctl-fixture.test"
    assert connectivity.trace_fields(value)["warp"] == "on"


@pytest.mark.parametrize("trusted", [False, True])
def test_tls_rejects_bad_certificate_or_wrong_hostname(cert, trusted):
    server, client = cert
    expected = "hostname" if trusted else "certificate"
    with test_service(server) as address, pytest.raises(connectivity.ProbeFailure, match=expected):
        connectivity.sample(socket.AF_INET, address, host="bogus.test", context=client if trusted else None)


def test_http_success_alone_does_not_verify_warp(cert):
    server, client = cert
    with test_service(server, response=b"ordinary success") as address:
        value = connectivity.sample(socket.AF_INET, address, host="vpnctl-fixture.test", context=client)
    assert value.http_status == 200 and not connectivity.trace_fields(value)


def test_socks_checks_really_use_the_proxy(cert):
    server, client = cert
    requests = []

    def proxy(sock):
        assert connectivity._read_exact(sock, 3) == b"\x05\x01\x00"
        sock.sendall(b"\x05\x00")
        assert connectivity._read_exact(sock, 4) == b"\x05\x01\x00\x03"
        length = connectivity._read_exact(sock, 1)[0]
        requests.append(connectivity._read_exact(sock, length))
        assert connectivity._read_exact(sock, 2) == b"\x01\xbb"
        sock.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x01\xbb")

    with test_service(server, proxy) as address:
        value = connectivity.sample(socket.AF_INET, address, host="vpnctl-fixture.test", context=client, proxy=True)
    assert requests == [b"vpnctl-fixture.test"]
    assert connectivity.trace_fields(value)["warp"] == "on"


@pytest.mark.parametrize("wrong_question", [False, True])
def test_controlled_dns_proxy_reply(wrong_question):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.settimeout(3)

        def serve():
            request, remote = listener.recvfrom(2048)
            question = request[12:]
            if wrong_question:
                question = question.replace(b"www", b"abc", 1)
            reply = request[:2] + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0) + question
            reply += b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 30, 4) + ipaddress.IPv4Address("192.0.2.22").packed
            listener.sendto(reply, remote)

        worker = threading.Thread(target=serve, daemon=True)
        worker.start()
        if wrong_question:
            with pytest.raises(connectivity.ProbeFailure, match="different question"):
                connectivity.dns_stub(*listener.getsockname())
        else:
            assert connectivity.dns_stub(*listener.getsockname()) >= 0
        worker.join(timeout=4)


def test_drop_and_unavailable_dns(monkeypatch):
    monkeypatch.setattr(connectivity.subprocess, "run", lambda *args, **kw: (
        _ for _ in ()).throw(subprocess.TimeoutExpired("lookup", 1)))
    with pytest.raises(connectivity.ProbeFailure, match="timed out"):
        connectivity.resolve("fixture.test")
    def no_connection(*_, **__):
        raise ConnectionRefusedError
    monkeypatch.setattr(connectivity, "dial", no_connection)
    with pytest.raises(connectivity.ProbeFailure, match="reached"):
        connectivity.sample(socket.AF_INET6, ("::1", 443))


def test_mac_readback_recognizes_scoped_dns_ipv6_and_counter_shape():
    interfaces = inspector.mac_interfaces(
        "en0: flags=8863<UP,BROADCAST> mtu 1500\n\tether ca:fe:aa:aa:aa:aa\n"
        "\tinet 192.0.2.55 netmask 0xffffff00\n\tinet6 fe80::1%en0 prefixlen 64\n\tstatus: active")
    assert interfaces["en0"] == {"mtu": 1500, "v4": ["192.0.2.55"], "v6": ["fe80::1"], "state": "active"}
    routes = inspector.mac_routes("Internet:\ndefault 192.0.2.1 UGScg en0\nInternet6:\ndefault fe80::1%utun1 UGcIg utun1")
    assert routes["v6"] == [{"gateway": "fe80::1", "interface": "utun1", "scoped": True}]
    groups = inspector.mac_resolvers(
        "DNS configuration\nresolver #1\n nameserver[0] : 127.0.2.2\n"
        "DNS configuration (for scoped queries)\nresolver #1\n domain : internal.invalid\n"
        " nameserver[0] : fd01:db8:1111::3\n if_index : 11 (en0)\n")
    assert groups[1] == {"scope": "scoped", "interface": "en0", "servers": ["fd01:db8:1111::3"], "domain": True}
    proxies = inspector.mac_proxies("  HTTPSProxy : user:password@proxy.invalid\n  SO CKS : 0\n  HTTPSEnable : 1")
    assert proxies == ["HTTPS"]
    assert inspector.mac_counters(
        "Name Mtu Network Address Ipkts Ierrs Ibytes Opkts Oerrs Obytes Coll\n"
        "utun1 1280 <Link#1> 10 0 900 15 0 1000 0\n"
        "utun1 1280 192.0.2 192.0.2.8 10 - 0 15 - 0 -\n") == {"utun1": [900, 1000]}


def test_deltas_do_not_roll_over_or_subtract_stale_counters():
    assert inspector.counter_change([2, 8], [5, 9], 0.5) == [3, 1]
    assert inspector.counter_change([2, 8], [1, 9], 0.5) is None
    assert inspector.counter_change(None, [1, 9], 0.5) is None


def state(mode):
    return SimpleNamespace(snapshot=lambda: {
        "warp": {"status": "connected", "mode": mode, "protocol": "MASQUE", "message": "", "proxy_port": None},
        "wireguard": {"ready": False, "state": "missing", "interface": ""},
    })


@pytest.fixture
def local_data(monkeypatch):
    links = {"en0": {"mtu": 1500, "state": "active", "v4": ["192.0.2.55"], "v6": ["fe80::1"]}}
    routes = {"v4": [{"gateway": "192.0.2.1", "interface": "en0", "scoped": False}]}
    servers = [{"scope": "scoped", "servers": ["127.0.2.2", "192.0.2.1"], "domain": True,
                "interface": "org-test-secret"}]
    monkeypatch.setattr(inspector, "_read_local", lambda: (links, routes, servers, "Fixture", ["SOCKS"]))
    monkeypatch.setattr(inspector, "mac_wifi", lambda: {})
    monkeypatch.setattr(inspector, "_command", lambda *args: "")


def test_redacted_report_hides_private_identifiers_and_keeps_typed_evidence(local_data):
    redacted = inspector.inspect_network(controls=state("doh"))
    data = json.dumps(redacted)
    for token in ("192.0.2.1", "192.0.2.55", "fe80::1", "org-test-secret", "127.0.2.2"):
        assert token not in data
    assert redacted["redacted"] and redacted["schema"] == 1
    rows = {row["id"]: row for row in redacted["rows"]}
    assert rows["warp-dns"]["state"] == "configured"
    assert rows["system-dns"]["data"]["scoped_groups"] == 1
    assert rows["default-v6"]["state"] == "unavailable"
    assert all(row["source"] and row["timestamp"] for row in rows.values())
    assert "192.0.2.55" in json.dumps(inspector.inspect_network(controls=state("doh"), show_addresses=True))


def test_proxy_with_no_port_does_not_use_direct_https(local_data, monkeypatch):
    def unexpected(*args, **kwargs):
        raise AssertionError("Probe should never fall back to direct mode")
    monkeypatch.setattr(connectivity, "sample", unexpected)
    monkeypatch.setattr(connectivity, "resolve", unexpected)
    report = inspector.inspect_network(controls=state("proxy"), active=True)
    assert any(row["id"] == "proxy-test" and row["state"] == "inconclusive" for row in report["rows"])


def test_ipv6_mismatch_is_reported_for_that_request_only(local_data, monkeypatch):
    monkeypatch.setattr(connectivity, "resolve", lambda _host: ({
        socket.AF_INET: ("192.0.2.12", 443), socket.AF_INET6: ("2001:db8::12", 443, 0, 0),
    }, 3))
    monkeypatch.setattr(connectivity, "sample", lambda family, address, **kwargs: connectivity.Sample(
        "TLSv1.3", "Fixture CA", "", 2, 3, 200, b"warp=on" if family == socket.AF_INET else b"warp=off", 0.2,
    ))
    monkeypatch.setattr(inspector, "_timings", lambda *args: None)
    monkeypatch.setattr(inspector, "_packet_loss", lambda *args: None)
    report = inspector.inspect_network(controls=state("tunnel_only"), active=True)
    status = {row["id"]: row["state"] for row in report["rows"]}
    assert status["tls-v6"] == "verified"
    assert status["trace-v4"] == "verified" and status["trace-v6"] == "failed"


def test_compare_reflects_only_typed_changes(local_data):
    first = inspector.inspect_network(controls=state("doh"))
    first["rows"][0]["value"] = "private-test-token"
    second = inspector.inspect_network(controls=state("dot"), baseline=first)
    assert "private-test-token" not in json.dumps(second)
    assert any(row["id"] == "compare-warp-state" and row["data"]["changed"] for row in second["rows"])


def test_cli_inspector_json_works_without_active_check(local_data, monkeypatch):
    monkeypatch.setattr(inspector, "Controls", lambda: state("doh"))
    output = CliRunner().invoke(main, ["inspect", "--json"])
    assert output.exit_code == 0 and json.loads(output.output)["redacted"]


def test_opt_in_egress_metadata_keeps_only_operator_and_asn(monkeypatch):
    calls = []
    monkeypatch.setattr(connectivity, "resolve", lambda _: ({socket.AF_INET: ("192.0.2.4", 443)}, 1))
    monkeypatch.setattr(connectivity, "sample", lambda *args, **kwargs: connectivity.Sample(
        "TLSv1.3", "Fixture CA", "", 1, 1, 200,
        b'{"asn": 64512, "asOrganization": "Test Network", "ip": "192.0.2.9", "city": "Secret City"}', 1,
    ))
    inspector._network_operator(lambda *args, **fields: calls.append((args, fields)), None)
    assert calls[0][1] == {"asn": 64512, "operator": "Test Network"}
    assert "192.0.2.9" not in str(calls) and "Secret City" not in str(calls)
