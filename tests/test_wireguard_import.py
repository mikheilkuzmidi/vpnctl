import base64
import os

import pytest

from vpnctl import profile
from vpnctl.config import load_config
from vpnctl.selector import build_providers


PRIVATE, PUBLIC, PSK = [base64.b64encode(bytes([byte]) * 32).decode() for byte in (1, 2, 3)]
CONFIG = f"""[Interface]
PrivateKey = {PRIVATE}
Address = 10.42.0.2/32, fd00:42::2/128
DNS = 10.42.0.1, fd00:42::1
MTU = 1420

[Peer]
PublicKey = {PUBLIC}
PresharedKey = {PSK}
Endpoint = [2001:db8::2]:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 12
"""


def test_import_stores_credentials_privately_and_preserves_config(tmp_path, monkeypatch):
    cfg = tmp_path / "settings" / "config.toml"
    cfg.parent.mkdir()
    cfg.write_text("[policy]\nprobe_interval_minutes=17\n")
    monkeypatch.setattr("vpnctl.config._CONFIG_FILE", cfg)
    monkeypatch.setattr("vpnctl.controls.wireguard_state", lambda _: {"state": "disconnected"})
    incoming = tmp_path / "incoming.conf"
    incoming.write_text(CONFIG)
    profile.import_profile(incoming)
    loaded = load_config(create=False)
    assert loaded.policy.probe_interval_minutes == 17
    assert PRIVATE not in cfg.read_text() and PSK not in cfg.read_text()
    assert os.stat(loaded.wg_custom.key_file).st_mode & 0o777 == 0o600
    assert os.stat(loaded.wg_custom.preshared_key_file).st_mode & 0o777 == 0o600
    adapter = next(p for p in build_providers(loaded) if p.provider_id == "wireguard-custom")
    rendered = adapter.render_config()
    assert f"PresharedKey = {PSK}" in rendered
    assert "PersistentKeepalive = 12" in rendered
    assert "AllowedIPs = 0.0.0.0/0, ::/0" in rendered


@pytest.mark.parametrize("bad", [
    "\nPostUp = arbitrary-hook",
    "\nSaveConfig = true",
    "\n[Peer]\nEndpoint = localhost:443",
    "\nTable = off",
    "\nEndpoint = localhost:3000",
])
def test_import_rejects_hooks_route_directives_and_duplicate_values(bad):
    with pytest.raises(profile.ProfileError):
        profile.parse_profile(CONFIG + bad)


def test_import_does_not_replace_live_profile(tmp_path, monkeypatch):
    cfg = tmp_path / "config.toml"
    monkeypatch.setattr("vpnctl.config._CONFIG_FILE", cfg)
    monkeypatch.setattr("vpnctl.controls.wireguard_state", lambda _: {"state": "connected"})
    incoming = tmp_path / "profile.conf"
    incoming.write_text(CONFIG)
    with pytest.raises(profile.ProfileError, match="Disconnect"):
        profile.import_profile(incoming)
    assert not cfg.exists()
    assert not (tmp_path / "wireguard-profiles").exists()


def test_profile_defaults_keep_system_dns_and_rejects_shell_like_endpoints():
    text = CONFIG.replace("DNS = 10.42.0.1, fd00:42::1\n", "")
    assert profile.parse_profile(text)["dns"] == ""
    with pytest.raises(profile.ProfileError):
        profile.parse_profile(text.replace("[2001:db8::2]:51820", "endpoint;unexpected:51820"))
