"""Remote access via built-in userspace Tailscale (opt-in, admin only, 2.25.0).

When switched on, Spamfilter runs its own little Tailscale node inside the
container (as the regular filter user, no root or /dev/net/tun needed):

    tailscaled --tun=userspace-networking --state=<state>/tailscale/tailscaled.state
               --statedir=<state>/tailscale --socket=<state>/tailscale/tailscaled.sock
               --port=0

``tailscale up`` runs without an auth key: the one-time login link it prints is
shown in the admin UI (never logged at INFO). Once logged in,
``tailscale serve --bg --https=443 http://127.0.0.1:<port>`` puts the WebUI on
https://<hostname>.<tailnet>.ts.net with a real TLS certificate, which also
unlocks Passkeys (WebAuthn) and Web Push notifications without Cloudflare Tunnel
or port forwarding.
"""
from __future__ import annotations

import contextlib
import ipaddress
import json
import logging
import os
import platform
import re
import shutil
import signal
import subprocess
import threading
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import tailscale_fetch

log = logging.getLogger("spamfilter.remote_access")

# Indirection so tests can replace subprocess launching.
_popen = subprocess.Popen

DEFAULT_HOSTNAME = "spamfilter"
HOSTNAME_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
URL_RE = re.compile(r"https://[^\s\"'<>]+")
TS_USER_RE = re.compile(r"^[\w.@+-]{1,254}$")

K_ENABLED = "tailscale_enabled"
K_HOSTNAME = "tailscale_hostname"
K_OWN_URL = "tailscale_public_url"
K_EXTERNAL = "external_url"

HTTPS_HINT = (
    'Slå "HTTPS Certificates" til i Tailscale: åbn login.tailscale.com → DNS → '
    "HTTPS Certificates → Enable. Så får adressen et gyldigt certifikat."
)
HTTPS_LINK_HINT = (
    "HTTPS mangler at blive slået til på dit Tailscale-netværk. Brug linket herunder "
    "til at slå det til med ét klik."
)
APPROVAL_HINT = "Enheden venter på at blive godkendt i Tailscale (login.tailscale.com → Machines)."
MISSING_HINT = (
    "Tailscale er ikke med til denne CPU-arkitektur i denne installation "
    "(eller brug en separat Tailscale-container)."
)
INSTALL_FAILED = "Tailscale kunne ikke hentes lige nu. Spamfilter prøver selv igen."


def normalize_hostname(value: Any) -> str:
    h = str(value or "").strip().lower()
    h = re.sub(r"[^a-z0-9-]+", "-", h).strip("-")[:63].strip("-")
    return h or DEFAULT_HOSTNAME


def _is_loopback(addr: str) -> bool:
    if not addr:
        return False
    try:
        ip = ipaddress.ip_address(addr.strip())
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_loopback


def request_via_tailscale_environ(environ: Mapping[str, Any], *, active: bool) -> tuple[bool, str]:
    """Return (is_via_tailscale, tailscale_user) for a WSGI environ.

    Only ever True when our built-in Tailscale manager is active AND the direct
    TCP peer is loopback (127.0.0.1 / ::1) AND Tailscale or proxy headers are
    present. A LAN or WAN client can never connect from loopback.
    """
    if not active:
        return False, ""
    peer = str(environ.get("REMOTE_ADDR") or "")
    if not _is_loopback(peer):
        return False, ""
    ts_login = str(environ.get("HTTP_TAILSCALE_USER_LOGIN") or "").strip()
    ts_name = str(environ.get("HTTP_TAILSCALE_USER_NAME") or "").strip()
    if ts_login or ts_name:
        user = ts_login or ts_name
        if not TS_USER_RE.fullmatch(user):
            user = ts_login if TS_USER_RE.fullmatch(ts_login) else ""
        return True, user[:254]
    has_fwd = any(
        environ.get(k)
        for k in ("HTTP_X_FORWARDED_FOR", "HTTP_X_FORWARDED_PROTO", "HTTP_X_FORWARDED_HOST")
    )
    return bool(has_fwd), ""


def _terminate(proc: Any, wait_s: float = 5.0) -> None:
    if proc is None or proc.poll() is not None:
        return
    with contextlib.suppress(ProcessLookupError, OSError):
        proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=wait_s)
    except (subprocess.TimeoutExpired, Exception):
        with contextlib.suppress(ProcessLookupError, OSError):
            proc.kill()
        with contextlib.suppress(Exception):
            proc.wait(timeout=2.0)


class RemoteAccess:
    """Thread-safe supervisor for embedded userspace Tailscale."""

    POLL_S = 4.0
    POLL_UP_S = 20.0

    def __init__(
        self,
        get_setting: Callable[[str], str | None],
        set_setting: Callable[[str, str], None],
        state_dir: Path,
        app_port: int = 8080,
        audit: Callable[[str, str], None] | None = None,
    ) -> None:
        self._get = get_setting
        self._set = set_setting
        self._audit = audit
        self.state_dir = Path(state_dir)
        self.app_port = int(app_port)
        self.state = "off"
        self.auth_url = ""
        self.dns_name = ""
        self.tailnet = ""
        self.https_ok: bool | None = None
        self.https_url = ""
        self.served = False
        self.error = ""
        self._daemon: Any = None
        self._up: Any = None
        self._up_thread: threading.Thread | None = None
        self._consent: Any = None
        self._consent_thread: threading.Thread | None = None
        self._next_consent = 0.0
        self._install_fails = 0
        self._next_install = 0.0
        self._restarts = 0
        self._next_daemon_start = 0.0
        self._lock = threading.RLock()
        self._refresh_lock = threading.Lock()
        self._stop_evt = threading.Event()
        self._loop_thread: threading.Thread | None = None

    @property
    def dir(self) -> Path:
        return self.state_dir / "tailscale"

    @property
    def bin_dir(self) -> Path:
        return self.state_dir / "tailscale-bin"

    @property
    def state_file(self) -> Path:
        return self.dir / "tailscaled.state"

    @property
    def socket(self) -> Path:
        return self.dir / "tailscaled.sock"

    def _image_bin(self, name: str) -> str | None:
        d = os.environ.get("SPAMFILTER_TAILSCALE_BIN_DIR")
        if d and (Path(d) / name).is_file():
            return str(Path(d) / name)
        return shutil.which(name)

    def _bin(self, name: str) -> str | None:
        found = self._image_bin(name)
        if found is None and tailscale_fetch.installed_version(self.bin_dir):
            found = str(self.bin_dir / name)
        return found

    @property
    def installed(self) -> bool:
        return bool(self._bin("tailscaled") and self._bin("tailscale"))

    @property
    def available(self) -> bool:
        return self.installed or tailscale_fetch.normalize_arch(platform.machine()) is not None

    def _needs_install(self) -> bool:
        if self._image_bin("tailscaled") and self._image_bin("tailscale"):
            return False
        return tailscale_fetch.installed_version(self.bin_dir) != tailscale_fetch.VERSION

    def _install(self) -> bool:
        arch = tailscale_fetch.normalize_arch(platform.machine())
        if arch is None:
            if not self.installed:
                self.state = "missing"
            return self.installed
        now = time.monotonic()
        if now < self._next_install:
            return self.installed
        if not self.installed:
            self.state = "installing"
        log.info("Tailscale: henter version %s", tailscale_fetch.VERSION)
        try:
            tailscale_fetch.fetch(arch, self.bin_dir)
        except Exception as exc:
            self._install_fails += 1
            self._next_install = time.monotonic() + min(600.0, 15.0 * 2 ** min(self._install_fails, 6))
            log.warning("Tailscale: kunne ikke hentes: %s: %s", type(exc).__name__, exc)
            if not self.installed:
                self.state, self.error = "error", INSTALL_FAILED
            return self.installed
        self._install_fails, self._next_install = 0, 0.0
        log.info("Tailscale: hentet og verificeret")
        return True

    def daemon_argv(self) -> list[str]:
        return [
            self._bin("tailscaled") or "tailscaled",
            "--tun=userspace-networking",
            f"--state={self.state_file}",
            f"--statedir={self.dir}",
            f"--socket={self.socket}",
            "--port=0",
        ]

    def cli_argv(self, *args: str) -> list[str]:
        return [self._bin("tailscale") or "tailscale", f"--socket={self.socket}", *args]

    def serve_argv(self) -> list[str]:
        return self.cli_argv("serve", "--bg", "--https=443", f"http://127.0.0.1:{self.app_port}")

    def _cmd(self, *args: str, timeout: float = 20.0) -> tuple[int, str]:
        proc = None
        try:
            proc = _popen(
                self.cli_argv(*args),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
            )
            out, _ = proc.communicate(timeout=timeout)
            return proc.returncode or 0, (out or b"").decode("utf-8", "replace")
        except subprocess.TimeoutExpired:
            _terminate(proc)
            return 1, "timeout"
        except OSError as exc:
            return 1, str(exc)

    # --- settings ---
    @property
    def enabled(self) -> bool:
        try:
            return (self._get(K_ENABLED) or "0").strip() == "1"
        except Exception:
            return False

    @property
    def hostname(self) -> str:
        try:
            raw = self._get(K_HOSTNAME)
        except Exception:
            raw = None
        return normalize_hostname(raw or DEFAULT_HOSTNAME)

    def public_url(self) -> str:
        return f"https://{self.dns_name}" if self.dns_name else ""

    @property
    def active(self) -> bool:
        """True while embedded tailscaled is enabled and alive (for ProxyHeaders)."""
        return self.enabled and (self._daemon_alive() or self.served or self.state == "running")

    def _sync_external_url(self) -> None:
        url = self.public_url()
        if not url or not self.https_ok:
            return
        cur = (self._get(K_EXTERNAL) or "").strip()
        ours = (self._get(K_OWN_URL) or "").strip()
        if cur == url:
            if ours != url:
                self._set(K_OWN_URL, url)
            return
        if not cur or cur == ours:
            self._set(K_EXTERNAL, url)
            self._set(K_OWN_URL, url)
            log.info("Tailscale: ekstern adresse sat til %s", url)

    def _clear_external_url(self) -> None:
        ours = (self._get(K_OWN_URL) or "").strip()
        if ours and (self._get(K_EXTERNAL) or "").strip() == ours:
            self._set(K_EXTERNAL, "")
        if ours:
            self._set(K_OWN_URL, "")

    # --- status for API & UI ---
    def status(self) -> dict[str, Any]:
        enabled = self.enabled
        available = self.available
        state = "missing" if not available else (self.state if enabled else "off")
        if state == "missing" and available:
            state = "off"
        return {
            "enabled": enabled,
            "available": available,
            "hostname": self.hostname,
            "state": state,
            "logged_in": state == "running",
            "login_url": self.auth_url if state == "needs_login" else "",
            "dns_name": self.dns_name if state == "running" else "",
            "tailnet": self.tailnet if state == "running" else "",
            "url": self.public_url() if state == "running" and self.https_ok else "",
            "https_ok": self.https_ok,
            "https_hint": (
                (HTTPS_LINK_HINT if self.https_url else HTTPS_HINT)
                if state == "running" and self.https_ok is False
                else ""
            ),
            "https_url": self.https_url if state == "running" and self.https_ok is False else "",
            "served": self.served,
            "message": self._message(state),
        }

    def _message(self, state: str) -> str:
        return {
            "off": "Indbygget Tailscale er slået fra.",
            "installing": "Henter Tailscale. Det tager normalt under et minut …",
            "starting": "Starter Tailscale …",
            "needs_login": "Log på Tailscale for at give Spamfilter en sikker HTTPS-adresse.",
            "needs_approval": APPROVAL_HINT,
            "running": (
                "Klar. Åbn HTTPS-adressen på en enhed med Tailscale tændt – så virker Passkeys og push-notifikationer."
                if self.https_ok
                else "Logget på, men adressen mangler et HTTPS-certifikat."
            ),
            "missing": MISSING_HINT,
            "error": self.error or "Tailscale svarer ikke lige nu.",
        }.get(state, "")

    # --- actions ---
    def enable(self, hostname: str | None = None) -> dict[str, Any]:
        if not self.available:
            self.state = "missing"
            return self.status()
        with self._lock:
            old = self.hostname
            h = normalize_hostname(hostname) if hostname else old
            self._set(K_ENABLED, "1")
            self._set(K_HOSTNAME, h)
            if self._audit:
                self._audit("tailscale_enable", f"hostname={h}")
            if h != old and self._daemon_alive() and self.state == "running":
                self._cmd("set", f"--hostname={h}")
            if h != old and self._up is not None:
                self._stop_up()
            self._next_install = 0.0
            installing = self._needs_install()
            if installing and not self.installed:
                self.state = "installing"
            else:
                self.state = "starting"
            self._ensure_loop()
        if not installing:
            self.refresh()
        return self.status()

    def disable(self, *, remember: bool = True) -> dict[str, Any]:
        with self._lock:
            if remember:
                self._set(K_ENABLED, "0")
                self._clear_external_url()
                if self._audit:
                    self._audit("tailscale_disable", "slået fra")
            self._stop_loop()
            with self._refresh_lock:
                if self._daemon_alive() and self.served:
                    self._cmd("serve", "reset", timeout=10)
                self._stop_up()
                self._stop_consent()
                self._stop_daemon()
                self._reset_runtime("off")
        return self.status()

    def logout(self) -> dict[str, Any]:
        with self._lock:
            self._stop_loop()
            with self._refresh_lock:
                if self._daemon_alive():
                    if self.served:
                        self._cmd("serve", "reset", timeout=10)
                    self._cmd("logout", timeout=20)
                self._stop_up()
                self._stop_consent()
                self._stop_daemon()
                self._set(K_ENABLED, "0")
                self._clear_external_url()
                with contextlib.suppress(FileNotFoundError):
                    shutil.rmtree(self.dir)
                self._reset_runtime("off")
                if self._audit:
                    self._audit("tailscale_logout", "logget ud og glemt")
        return self.status()

    def autostart(self) -> None:
        try:
            if self.enabled:
                if not self.available:
                    self.state = "missing"
                    log.warning("Tailscale er slået til, men findes ikke til denne arkitektur")
                    return
                self.state = "starting"
                self._ensure_loop()
        except Exception:
            log.exception("Tailscale: autostart fejlede")

    def shutdown(self) -> None:
        with contextlib.suppress(Exception):
            self.disable(remember=False)

    # --- supervision ---
    def _reset_runtime(self, state: str) -> None:
        self.state = state
        self.auth_url = ""
        self.dns_name = ""
        self.tailnet = ""
        self.https_ok = None
        self.https_url = ""
        self.served = False
        self.error = ""
        self._restarts = 0
        self._next_daemon_start = 0.0

    def _daemon_alive(self) -> bool:
        return self._daemon is not None and self._daemon.poll() is None

    def _ensure_loop(self) -> None:
        if self._loop_thread is not None and self._loop_thread.is_alive():
            return
        self._stop_evt.clear()
        self._loop_thread = threading.Thread(
            target=self._run_loop, name="spamfilter-tailscale", daemon=True
        )
        self._loop_thread.start()

    def _stop_loop(self) -> None:
        self._stop_evt.set()
        t, self._loop_thread = self._loop_thread, None
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=3.0)

    def _run_loop(self) -> None:
        while not self._stop_evt.is_set():
            try:
                self.refresh()
            except Exception as exc:
                self.state, self.error = "error", "Tailscale svarer ikke lige nu."
                log.warning("Tailscale: fejl i overvågning: %s", type(exc).__name__)
            if self.state == "missing" or not self.enabled:
                return
            delay = self.POLL_UP_S if self.state == "running" and self.served else self.POLL_S
            self._stop_evt.wait(delay)

    def _start_daemon(self) -> bool:
        now = time.monotonic()
        if now < self._next_daemon_start:
            return False
        if self._needs_install() and not self._install():
            return False
        self.dir.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(self.dir, 0o700)
        if self.socket.exists() and not self._daemon_alive():
            with contextlib.suppress(OSError):
                self.socket.unlink()
        try:
            self._daemon = _popen(
                self.daemon_argv(),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
            )
        except OSError as exc:
            self.state, self.error = "error", "Tailscale kunne ikke startes."
            log.warning("Tailscale: tailscaled kunne ikke startes: %s", exc)
            return False
        self._restarts += 1
        self._next_daemon_start = now + min(300.0, 2.0 ** min(self._restarts, 9))
        if self._restarts > 1:
            log.warning("Tailscale: tailscaled startet igen (forsøg %d)", self._restarts)
        else:
            log.info("Tailscale: tailscaled startet")
        if self._restarts > 3:
            self.state, self.error = "error", "Tailscale stopper med det samme. Spamfilter prøver selv igen."
        else:
            self.state = "starting"
        return True

    def _stop_daemon(self) -> None:
        p, self._daemon = self._daemon, None
        _terminate(p)

    def _start_up(self) -> None:
        if self._up is not None and self._up.poll() is None:
            return
        try:
            self._up = _popen(
                self.cli_argv("up", f"--hostname={self.hostname}", "--accept-dns=false", "--accept-routes=false", "--reset"),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
            )
        except OSError:
            return
        self._up_thread = threading.Thread(
            target=self._read_up, args=(self._up,), name="tailscale-up-reader", daemon=True
        )
        self._up_thread.start()

    def _read_up(self, proc: Any) -> None:
        stream = getattr(proc, "stdout", None)
        if stream is None:
            return
        with contextlib.suppress(Exception):
            for raw in stream:
                m = URL_RE.search(raw.decode("utf-8", "replace"))
                if m:
                    self.auth_url = m.group(0)
                    if self.state in ("starting", "needs_login", "error"):
                        self.state = "needs_login"
                    log.debug("Tailscale: login-link modtaget")

    def _stop_up(self) -> None:
        p, self._up = self._up, None
        self._up_thread = None
        _terminate(p)

    def _start_consent(self) -> None:
        if self._consent is not None and self._consent.poll() is None:
            return
        now = time.monotonic()
        if now < self._next_consent:
            return
        self._next_consent = now + 60.0
        self._stop_consent()
        try:
            self._consent = _popen(
                self.serve_argv(),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
            )
        except OSError:
            return
        self._consent_thread = threading.Thread(
            target=self._read_consent, args=(self._consent,), name="tailscale-consent-reader", daemon=True
        )
        self._consent_thread.start()

    def _read_consent(self, proc: Any) -> None:
        stream = getattr(proc, "stdout", None)
        if stream is None:
            return
        with contextlib.suppress(Exception):
            for raw in stream:
                m = URL_RE.search(raw.decode("utf-8", "replace"))
                if m and m.group(0).startswith("https://login.tailscale.com/"):
                    self.https_url = m.group(0)

    def _stop_consent(self) -> None:
        p, self._consent = self._consent, None
        self._consent_thread = None
        _terminate(p)

    def refresh(self) -> None:
        with self._refresh_lock:
            self._refresh()

    def _refresh(self) -> None:
        if not self.enabled:
            return
        if not self._daemon_alive():
            if self._daemon is not None:
                log.warning("Tailscale: tailscaled stoppede (kode %s)", self._daemon.returncode)
                self._daemon = None
                self.served = False
            self._start_daemon()
            if not self._daemon_alive():
                return
        rc, out = self._cmd("status", "--json", timeout=10)
        if rc != 0 and not out.strip().startswith("{"):
            if self.state != "needs_login" and self._restarts <= 3:
                self.state = "starting"
            return
        try:
            st = json.loads(out)
        except ValueError:
            self.state = "starting"
            return
        self._apply_status(st)

    def _apply_status(self, st: dict[str, Any]) -> None:
        backend = st.get("BackendState") or ""
        if st.get("AuthURL"):
            self.auth_url = st["AuthURL"]
        if backend == "Running":
            self._stop_up()
            self._restarts = 0
            self.auth_url = ""
            self_ = st.get("Self") or {}
            self.dns_name = str(self_.get("DNSName") or "").rstrip(".")
            tn = st.get("CurrentTailnet") or {}
            self.tailnet = str(tn.get("Name") or tn.get("MagicDNSSuffix") or "")
            self.https_ok = bool(st.get("CertDomains"))
            if self.state != "running" and self._audit:
                self._audit("tailscale_ready", f"dns={self.dns_name}")
            self.state = "running"
            if not self.https_ok:
                self._start_consent()
            elif self._consent is not None:
                self._stop_consent()
                self.https_url = ""
            if self.https_ok and not self.served:
                rc, out = self._cmd(*self.serve_argv()[2:], timeout=30)
                if rc == 0:
                    self.served = True
                    log.info("Tailscale: HTTPS-adressen er klar")
                else:
                    log.warning("Tailscale: tailscale serve fejlede: %s", URL_RE.sub("<link>", out.strip())[:200])
            self._sync_external_url()
        elif backend == "NeedsMachineAuth":
            self.state = "needs_approval"
        elif backend in ("NeedsLogin", "NoState", "Stopped", ""):
            self.served = False
            self._start_up()
            self.state = "needs_login"
        else:
            if self.state != "needs_login":
                self.state = "starting"


# --- Module singleton wired by dashboard.py ---

_MANAGER: RemoteAccess | None = None


def manager() -> RemoteAccess | None:
    return _MANAGER


def configure(
    get_setting: Callable[[str], str | None],
    set_setting: Callable[[str, str], None],
    state_dir: Path,
    app_port: int = 8080,
    audit: Callable[[str, str], None] | None = None,
) -> RemoteAccess:
    global _MANAGER
    if _MANAGER is not None:
        _MANAGER.shutdown()
    _MANAGER = RemoteAccess(get_setting, set_setting, state_dir, app_port=app_port, audit=audit)
    return _MANAGER


def is_active() -> bool:
    return bool(_MANAGER is not None and _MANAGER.active)


def is_tailscale_serve_peer(environ: Mapping[str, Any]) -> tuple[bool, str]:
    return request_via_tailscale_environ(environ, active=is_active())
