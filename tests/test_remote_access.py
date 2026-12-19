"""2.25.0: Built-in userspace Tailscale HTTPS (remote_access + ProxyHeaders + UI)."""
from __future__ import annotations

import io
import json
import sys
from pathlib import Path, PurePosixPath
from unittest.mock import patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "filter"))

import backup
import dashboard as ui
import passkeys
import remote_access
import tailscale_fetch
import ui_admin  # noqa: F401 - registers admin routes
from fakes_ui import csrf_of, login, post
from fakes_ui_admin import make_admin_env


class FakeProc:
    def __init__(self, stdout_bytes: bytes = b"", returncode: int | None = None):
        self.stdout = io.BytesIO(stdout_bytes)
        self.returncode = returncode
        self.terminated = False

    def poll(self):
        return self.returncode

    def communicate(self, timeout=None):
        if self.returncode is None:
            self.returncode = 0
        return self.stdout.getvalue(), b""

    def send_signal(self, sig):
        self.terminated = True
        self.returncode = 0

    def wait(self, timeout=None):
        if self.returncode is None:
            self.returncode = 0
        return self.returncode

    def kill(self):
        self.returncode = -9


def _make_manager(tmp_path: Path, kv: dict[str, str]):
    bin_dir = tmp_path / "fakebin"
    bin_dir.mkdir()
    for name in ("tailscale", "tailscaled"):
        p = bin_dir / name
        p.write_text("#!/bin/sh\nexit 0\n")
        p.chmod(0o755)
    audits: list[tuple[str, str]] = []
    mgr = remote_access.RemoteAccess(
        get_setting=lambda k: kv.get(k),
        set_setting=lambda k, v: kv.__setitem__(k, v),
        state_dir=tmp_path / "state",
        app_port=8080,
        audit=lambda a, d: audits.append((a, d)),
    )
    return mgr, bin_dir, audits


def test_tailscale_fetch_arch_and_checksum(tmp_path, monkeypatch):
    assert tailscale_fetch.normalize_arch("x86_64") == "amd64"
    assert tailscale_fetch.normalize_arch("aarch64") == "arm64"
    assert tailscale_fetch.normalize_arch("mips") is None

    class BadResp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return b"corrupted-archive"

    monkeypatch.setattr(tailscale_fetch.urllib.request, "urlopen", lambda *a, **kw: BadResp())
    with pytest.raises(ValueError, match="checksum mismatch"):
        tailscale_fetch.fetch("amd64", tmp_path / "out")
    assert not (tmp_path / "out" / "tailscale").exists()


def test_remote_access_lifecycle_and_external_url_sync(tmp_path, monkeypatch):
    kv: dict[str, str] = {}
    mgr, bin_dir, audits = _make_manager(tmp_path, kv)
    monkeypatch.setenv("SPAMFILTER_TAILSCALE_BIN_DIR", str(bin_dir))

    status_payload = {"BackendState": "NeedsLogin", "AuthURL": "https://login.tailscale.com/a/abc123"}
    calls: list[list[str]] = []

    def fake_popen(argv, **kw):
        calls.append(list(argv))
        if argv[0].endswith("tailscaled"):
            return FakeProc(returncode=None)
        if "status" in argv:
            return FakeProc(json.dumps(status_payload).encode(), returncode=0)
        if "up" in argv:
            return FakeProc(b"To authenticate, visit:\n\thttps://login.tailscale.com/a/abc123\n", returncode=0)
        if "serve" in argv:
            return FakeProc(b"Available within your tailnet\n", returncode=0)
        if "logout" in argv:
            return FakeProc(b"", returncode=0)
        return FakeProc(b"", returncode=0)

    monkeypatch.setattr(remote_access, "_popen", fake_popen)
    # Prevent background polling thread from racing assertions
    monkeypatch.setattr(mgr, "_ensure_loop", lambda: None)

    st = mgr.enable("My Spamfilter!")
    assert st["enabled"] is True
    assert st["hostname"] == "my-spamfilter"
    assert st["state"] == "needs_login"
    assert st["login_url"] == "https://login.tailscale.com/a/abc123"
    assert kv.get("external_url", "") == ""

    # User completes login, HTTPS certs enabled
    status_payload = {
        "BackendState": "Running",
        "Self": {"DNSName": "my-spamfilter.example.ts.net."},
        "CurrentTailnet": {"Name": "example.ts.net"},
        "CertDomains": ["my-spamfilter.example.ts.net"],
    }
    mgr.refresh()
    st = mgr.status()
    assert st["state"] == "running"
    assert st["https_ok"] is True
    assert st["served"] is True
    assert st["url"] == "https://my-spamfilter.example.ts.net"
    assert kv["external_url"] == "https://my-spamfilter.example.ts.net"
    assert any("serve" in c and "--https=443" in c for c in calls)

    # Disabling clears external_url because Tailscale set it
    st = mgr.disable()
    assert st["state"] == "off"
    assert kv["external_url"] == ""

    # Custom external_url is never overwritten or cleared by Tailscale
    kv["external_url"] = "https://custom.example.dk"
    mgr.enable("my-spamfilter")
    assert kv["external_url"] == "https://custom.example.dk"
    mgr.logout()
    assert kv["external_url"] == "https://custom.example.dk"
    assert not mgr.dir.exists()


def test_remote_access_needs_https_and_approval(tmp_path, monkeypatch):
    kv: dict[str, str] = {"tailscale_enabled": "1"}
    mgr, bin_dir, _ = _make_manager(tmp_path, kv)
    monkeypatch.setenv("SPAMFILTER_TAILSCALE_BIN_DIR", str(bin_dir))
    monkeypatch.setattr(mgr, "_ensure_loop", lambda: None)

    payload = {
        "BackendState": "Running",
        "Self": {"DNSName": "spamfilter.example.ts.net."},
        "CurrentTailnet": {"Name": "example.ts.net"},
        "CertDomains": [],
    }

    def fake_popen(argv, **kw):
        if argv[0].endswith("tailscaled"):
            return FakeProc(returncode=None)
        if "status" in argv:
            return FakeProc(json.dumps(payload).encode(), returncode=0)
        if "serve" in argv:
            return FakeProc(b"Enable HTTPS: https://login.tailscale.com/f/serve?node=123\n", returncode=0)
        return FakeProc(b"", returncode=0)

    monkeypatch.setattr(remote_access, "_popen", fake_popen)
    mgr.refresh()
    if mgr._consent_thread:
        mgr._consent_thread.join(timeout=2)
    st = mgr.status()
    assert st["state"] == "running"
    assert st["https_ok"] is False
    assert st["https_url"] == "https://login.tailscale.com/f/serve?node=123"
    assert st["url"] == ""

    payload = {"BackendState": "NeedsMachineAuth"}
    mgr.refresh()
    assert mgr.status()["state"] == "needs_approval"
    mgr.disable(remember=False)


def test_proxy_headers_tailscale_loopback_only(monkeypatch):
    env_ok = {
        "REMOTE_ADDR": "127.0.0.1",
        "HTTP_X_FORWARDED_PROTO": "https",
        "HTTP_X_FORWARDED_HOST": "spamfilter.example.ts.net",
        "HTTP_X_FORWARDED_FOR": "100.64.1.20",
        "HTTP_TAILSCALE_USER_LOGIN": "alice@example.com",
    }
    assert remote_access.request_via_tailscale_environ(env_ok, active=False) == (False, "")
    assert remote_access.request_via_tailscale_environ(env_ok, active=True) == (True, "alice@example.com")

    env_spoof = dict(env_ok, REMOTE_ADDR="192.168.1.50")
    assert remote_access.request_via_tailscale_environ(env_spoof, active=True) == (False, "")


def test_backup_skips_tailscale_dirs_and_sockets():
    assert backup._skip_state(PurePosixPath("tailscale/tailscaled.sock")) is True
    assert backup._skip_state(PurePosixPath("tailscale/tailscaled.state")) is True
    assert backup._skip_state(PurePosixPath("tailscale-bin/tailscale")) is True
    assert backup._skip_state(PurePosixPath("other.sock")) is True


def test_ui_routes_and_passkeys_over_tailscale(tmp_path, monkeypatch):
    make_admin_env(tmp_path, monkeypatch)
    client = ui.app.test_client()
    login(client)
    monkeypatch.setattr(remote_access, "is_active", lambda: True)
    ui.settings_set("external_url", "https://spamfilter.example.ts.net")

    ts_env = {
        "REMOTE_ADDR": "127.0.0.1",
        "HTTP_X_FORWARDED_PROTO": "https",
        "HTTP_X_FORWARDED_HOST": "spamfilter.example.ts.net",
        "HTTP_X_FORWARDED_FOR": "100.80.1.5",
        "HTTP_TAILSCALE_USER_LOGIN": "alice@example.com",
    }

    r = client.get("/api/remote-access/status", environ_base=ts_env)
    assert r.status_code == 200
    data = r.get_json()
    assert data["ok"] is True
    assert "state" in data and "hostname" in data

    # Settings page shows built-in Tailscale panel, HTTPS via Tailscale, and marks request as external (not local)
    r2 = client.get("/settings", environ_base=ts_env)
    assert r2.status_code == 200
    html = r2.get_data(as_text=True)
    assert "Indbygget Tailscale HTTPS" in html
    assert "Via indbygget Tailscale" in html
    assert "alice@example.com" in html
    assert "Nej – udefra" in html

    # Spoofed Tailscale headers from non-loopback LAN IP are ignored
    spoof_env = dict(ts_env, REMOTE_ADDR="192.168.1.50")
    r_spoof = client.get("/settings", environ_base=spoof_env)
    assert r_spoof.status_code == 200
    spoof_html = r_spoof.get_data(as_text=True)
    assert "Via indbygget Tailscale" not in spoof_html
    assert "Proxy ikke betroet" in spoof_html

    # POST without CSRF is rejected
    r_nocsrf = client.post("/settings/tailscale/disable")
    assert r_nocsrf.status_code == 400

    # POST with valid CSRF works
    tok = csrf_of(client)
    r_dis = client.post("/settings/tailscale/disable", data={"csrf": tok})
    assert r_dis.status_code in (200, 302)

    # Verify passkeys RP works under Tailscale HTTPS host
    with ui.app.test_request_context("/me", base_url="https://spamfilter.example.ts.net"):
        assert passkeys.rp_for_request() == (
            "spamfilter.example.ts.net",
            "https://spamfilter.example.ts.net",
        )

    # Unauthenticated client cannot access remote-access status
    anon = ui.app.test_client()
    r_anon = anon.get("/api/remote-access/status")
    assert r_anon.status_code in (302, 401, 403)
