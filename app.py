#!/usr/bin/env python3
"""NetMerge Desktop — runnable standalone multi-connection network & security app."""
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import traceback
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict

# A windowless (--noconsole) Windows build has no stdout/stderr. Remember that, then send output to a log file
# so print() never crashes and problems can be diagnosed.
WINDOWLESS = sys.stdout is None or sys.stderr is None
LOG_FILE = Path.home() / ".netmerge" / "netmerge.log"


def _setup_logging() -> None:
    if not WINDOWLESS:
        return
    try:
        LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        if LOG_FILE.exists() and LOG_FILE.stat().st_size > 512_000:
            LOG_FILE.unlink()
        log = open(LOG_FILE, "a", buffering=1, encoding="utf-8")
        log.write(f"\n===== NetMerge started {time.strftime('%Y-%m-%d %H:%M:%S')} =====\n")
    except Exception:
        log = open(os.devnull, "w")
    if sys.stdout is None:
        sys.stdout = log
    if sys.stderr is None:
        sys.stderr = log


_setup_logging()

from netmerge.adapters import AdapterManager, HAS_PSUTIL
from netmerge.balancer import MultiInterfaceSocks5
from netmerge.config import ConfigStore
from netmerge.cyber import (
    apply_dns_preset,
    flush_dns,
    get_active_connections,
    get_arp_table,
    get_dns_info,
    inspect_tls_and_headers,
    scan_ports,
)
from netmerge.identity import IdentityManager, generate_mac
from netmerge.speedtest import SpeedTester
from netmerge.vpn import VPNManager

BASE_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))  # _MEIPASS = unpacked files of a PyInstaller exe
UI_FILE = BASE_DIR / "ui" / "index.html"
ASSETS_DIR = BASE_DIR / "assets"

ASSET_MIME = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
}

config = ConfigStore()
manager = AdapterManager(config)
identity = IdentityManager(manager, config)
vpn = VPNManager(config)
speedtester = SpeedTester(manager)
socks = MultiInterfaceSocks5(
    config.data.get("socksHost", "127.0.0.1"),
    int(config.data.get("socksPort", 1080)),
    manager,
    config,
)
socks_started = False


def find_free_port(preferred: int) -> int:
    for p in range(preferred, preferred + 20):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", p))
                return p
            except OSError:
                continue
    return 0


def build_status_payload() -> Dict[str, Any]:
    return {
        "live": True,
        "hasPsutil": HAS_PSUTIL,
        "socksRunning": socks_started,
        "socksAddress": f"{socks.host}:{socks.port}",
        "userPaused": bool(config.data.get("userPaused", False)),
        "settings": config.data.get("settings", {}),
        "adapters": [a.to_dict() for a in manager.list_all()],
        "skipped": manager.skipped,
        "appRules": config.data.get("appRules", []),
        "vpn": vpn.get_state(),
        "speedtest": speedtester.get_state(),
    }


def _serve_asset(handler: BaseHTTPRequestHandler, rel_name: str) -> bool:
    safe_name = os.path.basename(rel_name.split("?", 1)[0])
    if not safe_name:
        return False
    target = ASSETS_DIR / safe_name
    if not target.is_file():
        return False
    ext = target.suffix.lower()
    ctype = ASSET_MIME.get(ext, "application/octet-stream")
    data = target.read_bytes()
    handler.send_response(200)
    handler.send_header("Content-Type", ctype)
    handler.send_header("Content-Length", str(len(data)))
    handler.send_header("Cache-Control", "no-cache")
    handler.end_headers()
    handler.wfile.write(data)
    return True


class NetMergeHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: Any) -> None:
        return  # Quiet console

    def _send_json(self, payload: Dict[str, Any], code: int = 200) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        try:
            return json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception:
            return {}

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]

        if path == "/" or path == "/index.html":
            if not UI_FILE.exists():
                self.send_error(404, "UI file missing")
                return
            html = UI_FILE.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
            return

        if path.startswith("/assets/"):
            if _serve_asset(self, path[len("/assets/"):]):
                return
            self.send_error(404, "Asset not found")
            return

        if path == "/api/status":
            self._send_json(build_status_payload())
            return

        if path == "/api/speedtest":
            self._send_json(speedtester.get_state())
            return

        if path == "/api/identity":
            self._send_json(identity.get_state(force=False))
            return

        if path == "/api/cyber/connections":
            self._send_json(get_active_connections(limit=250))
            return

        if path == "/api/cyber/arp":
            self._send_json(get_arp_table())
            return

        if path == "/api/cyber/dns":
            self._send_json(get_dns_info())
            return

        if path == "/api/cyber/export":
            snapshot = {
                "generatedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "adapters": [a.to_dict() for a in manager.list_all()],
                "identity": identity.get_state(force=False),
                "dns": get_dns_info(),
                "arp": get_arp_table(),
                "connections": get_active_connections(limit=250),
                "vpn": vpn.get_state(),
            }
            self._send_json(snapshot)
            return

        self.send_error(404, "Not found")

    def do_POST(self) -> None:
        body = self._read_json()

        if self.path == "/api/shutdown":
            # Lets a newer copy of NetMerge replace this one. The custom header can't be sent by a
            # random web page (it would need a CORS preflight, which we never answer).
            if self.headers.get("X-NetMerge") != "1":
                self.send_error(403, "Forbidden")
                return
            self._send_json({"ok": True})

            def _quit() -> None:
                time.sleep(0.3)
                try:
                    speedtester.cancel()
                    vpn.stop()
                    socks.stop()
                    _quit_event.set()
                    time.sleep(2.0)
                finally:
                    os._exit(0)

            threading.Thread(target=_quit, daemon=True).start()
            return

        if self.path == "/api/pause":
            config.data["userPaused"] = bool(body.get("paused", False))
            config.save()
            self._send_json({"ok": True, "userPaused": config.data["userPaused"]})
            return

        if self.path == "/api/adapter/update":
            aid = str(body.get("id", ""))
            adapter = manager.adapters.get(aid)
            if not adapter:
                self._send_json({"ok": False, "error": "adapter not found"}, 404)
                return
            updates: Dict[str, Any] = {}
            if "enabled" in body:
                adapter.enabled = bool(body["enabled"])
                updates["enabled"] = adapter.enabled
            if "capMbps" in body:
                adapter.capMbps = max(0.0, round(float(body["capMbps"]), 1))
                updates["capMbps"] = adapter.capMbps
            config.set_override(aid, **updates)
            self._send_json({"ok": True, "adapter": adapter.to_dict()})
            return

        if self.path == "/api/settings":
            settings = config.data.setdefault("settings", {})
            for key in ("autoPause", "autoStart", "ipv6AllOnly", "strategy", "darkMode"):
                if key in body:
                    settings[key] = body[key]
            config.save()
            self._send_json({"ok": True, "settings": settings})
            return

        if self.path == "/api/rules":
            if isinstance(body.get("appRules"), list):
                config.data["appRules"] = body["appRules"]
                config.save()
            self._send_json({"ok": True, "appRules": config.data["appRules"]})
            return

        if self.path == "/api/reset":
            config.reset()
            for a in manager.adapters.values():
                a.enabled = True
                a.capMbps = 0.0
            self._send_json({"ok": True})
            return

        # --- Identity: IP & MAC Changer ---
        if self.path == "/api/identity/public-ip":
            self._send_json(identity.fetch_public_ip(force=bool(body.get("force", True))))
            return

        if self.path == "/api/identity/mac/generate":
            vendor = str(body.get("vendor", "random"))
            self._send_json({"ok": True, "mac": generate_mac(vendor), "vendor": vendor})
            return

        if self.path == "/api/identity/mac/apply":
            res = identity.apply_mac(str(body.get("id", "")), str(body.get("mac", "")))
            res["identity"] = identity.get_state(force=True)
            self._send_json(res, 200 if res.get("ok") else 400)
            return

        if self.path == "/api/identity/mac/restore":
            res = identity.restore_mac(str(body.get("id", "")))
            res["identity"] = identity.get_state(force=True)
            self._send_json(res, 200 if res.get("ok") else 400)
            return

        if self.path == "/api/identity/ip/renew":
            res = identity.renew_dhcp(str(body.get("id", "")))
            manager.refresh(force_probe=False)
            res["identity"] = identity.get_state(force=True)
            self._send_json(res, 200 if res.get("ok") else 400)
            return

        if self.path == "/api/identity/ip/static":
            res = identity.set_static_ip(
                str(body.get("id", "")),
                str(body.get("ip", "")),
                str(body.get("netmask", "255.255.255.0")),
                str(body.get("gateway", "")),
                str(body.get("dns", "")),
            )
            manager.refresh(force_probe=False)
            res["identity"] = identity.get_state(force=True)
            self._send_json(res, 200 if res.get("ok") else 400)
            return

        if self.path == "/api/identity/ip/dhcp":
            res = identity.set_dhcp_ip(str(body.get("id", "")))
            manager.refresh(force_probe=False)
            res["identity"] = identity.get_state(force=True)
            self._send_json(res, 200 if res.get("ok") else 400)
            return

        # --- Cybersecurity Toolkit ---
        if self.path == "/api/cyber/dns/flush":
            res = flush_dns()
            self._send_json(res, 200 if res.get("ok") else 400)
            return

        if self.path == "/api/cyber/dns/set":
            aid = str(body.get("id", ""))
            adapter = manager.adapters.get(aid)
            iface = adapter.iface if adapter else str(body.get("iface", ""))
            if not iface:
                self._send_json({"ok": False, "error": "Select a network adapter first."}, 400)
                return
            res = apply_dns_preset(iface, str(body.get("primary", "")), str(body.get("secondary", "")))
            res["dns"] = get_dns_info()
            self._send_json(res, 200 if res.get("ok") else 400)
            return

        if self.path == "/api/cyber/portscan":
            res = scan_ports(str(body.get("target", "127.0.0.1")), str(body.get("ports", "")))
            self._send_json(res, 200 if res.get("ok") else 400)
            return

        if self.path == "/api/cyber/tls-inspect":
            res = inspect_tls_and_headers(str(body.get("url", "")))
            self._send_json(res, 200 if res.get("ok") else 400)
            return

        # --- VPN ---
        if self.path == "/api/vpn/toggle":
            state_out = vpn.toggle(bool(body.get("enabled", False)))
            self._send_json({"ok": True, "vpn": state_out})
            return

        if self.path == "/api/vpn/settings":
            vpn_cfg = config.data.setdefault("vpn", {})
            for key in ("protocol", "profileName", "splitTunnel", "killSwitch", "autoConnect", "serverLabel"):
                if key in body:
                    vpn_cfg[key] = body[key]
            config.save()
            self._send_json({"ok": True, "vpn": vpn.get_state()})
            return

        if self.path == "/api/vpn/upload":
            res = vpn.save_profile(str(body.get("filename", "")), str(body.get("content", "")))
            res["vpn"] = vpn.get_state()
            self._send_json(res, 200 if res.get("ok") else 400)
            return

        if self.path == "/api/speedtest/start":
            res = speedtester.start(str(body.get("id", "all")))
            res["speedtest"] = speedtester.get_state()
            self._send_json(res)
            return

        if self.path == "/api/speedtest/cancel":
            speedtester.cancel()
            self._send_json({"ok": True})
            return

        if self.path == "/api/refresh":
            manager.refresh(force_probe=True)
            self._send_json(build_status_payload())
            return

        self.send_error(404, "Not found")


def _poll_adapters_loop() -> None:
    last_err = ""
    while True:
        time.sleep(1.2)
        try:
            manager.refresh(force_probe=False)
            last_err = ""
        except Exception:
            err = traceback.format_exc()
            if err != last_err:
                print("[NetMerge] Adapter scan error:\n" + err)
                last_err = err


def _browser_candidates() -> list:
    found = []
    for exe in ("msedge", "google-chrome", "chromium", "chromium-browser", "microsoft-edge", "brave-browser", "chrome"):
        path = shutil.which(exe)
        if path:
            found.append(path)
    if sys.platform == "win32":
        roots = [os.environ.get(k, "") for k in ("PROGRAMFILES(X86)", "PROGRAMFILES", "LOCALAPPDATA")]
        rels = (r"Microsoft\Edge\Application\msedge.exe", r"Google\Chrome\Application\chrome.exe",
                r"BraveSoftware\Brave-Browser\Application\brave.exe")
        for root in roots:
            for rel in rels:
                if root and os.path.exists(os.path.join(root, rel)):
                    found.append(os.path.join(root, rel))
    elif sys.platform == "darwin":
        for app in ("Google Chrome", "Microsoft Edge", "Brave Browser"):
            path = f"/Applications/{app}.app/Contents/MacOS/{app}"
            if os.path.exists(path):
                found.append(path)
    return found


def _launch_desktop_window(url: str, native: bool = True) -> bool:
    """Open as a desktop window (pywebview -> Edge/Chrome app mode -> default browser)."""
    if native:
        try:
            import webview  # type: ignore
            webview.create_window("NetMerge", url, width=1220, height=790, min_size=(760, 560))
            webview.start()
            return True
        except Exception:
            pass

    for path in _browser_candidates():
        try:
            subprocess.Popen([path, f"--app={url}", "--window-size=1240,800"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return False
        except Exception:
            continue

    webbrowser.open(url)
    return False


_quit_event = threading.Event()


def _start_tray(url: str):
    """System-tray icon with Open / Quit."""
    try:
        import pystray  # type: ignore
        from PIL import Image, ImageDraw  # type: ignore

        logo_png = ASSETS_DIR / "logo.png"
        if logo_png.is_file():
            img = Image.open(logo_png).convert("RGBA").resize((64, 64))
        else:
            img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
            d = ImageDraw.Draw(img)
            d.ellipse((2, 2, 62, 62), fill=(6, 182, 212, 255))
            d.line((16, 46, 32, 18, 48, 46), fill=(255, 255, 255, 255), width=7, joint="curve")
        menu = pystray.Menu(
            pystray.MenuItem("Open NetMerge", lambda icon, item: _launch_desktop_window(url, native=False), default=True),
            pystray.MenuItem("Quit NetMerge", lambda icon, item: (_quit_event.set(), icon.stop())),
        )
        icon = pystray.Icon("NetMerge", img, "NetMerge - merging connections", menu)
        icon.run_detached()
        return icon
    except Exception:
        print("[NetMerge] Tray icon unavailable:\n" + traceback.format_exc())
        return None


def _alert(message: str) -> None:
    print(message)
    if WINDOWLESS and sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.user32.MessageBoxW(0, message, "NetMerge", 0x10)
        except Exception:
            pass


def _is_netmerge(port: int) -> bool:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/status", timeout=1.5) as r:
            return "socksRunning" in json.loads(r.read().decode("utf-8", "replace"))
    except Exception:
        return False


def _replace_running_instances(base_port: int) -> bool:
    running = [p for p in range(base_port, base_port + 6) if _is_netmerge(p)]
    if not running:
        return True
    print(f"[NetMerge] Another NetMerge is already running (UI port {', '.join(map(str, running))}). Asking it to quit...")
    for p in running:
        try:
            req = urllib.request.Request(f"http://127.0.0.1:{p}/api/shutdown", data=b"{}", method="POST",
                                         headers={"X-NetMerge": "1", "Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=2).read()
        except Exception:
            pass
    for _ in range(40):
        time.sleep(0.25)
        if not any(_is_netmerge(p) for p in running):
            time.sleep(0.5)
            return True
    return False


def main() -> None:
    global socks_started
    open_ui = "--no-browser" not in sys.argv

    base_port = int(config.data.get("uiPort", 17420))
    closed_old = _replace_running_instances(base_port)
    if "--quit" in sys.argv:
        return
    if not closed_old:
        _alert("An older copy of NetMerge is still running and could not be closed automatically.\n\n"
               "Close its window / console, or end the 'python' or 'NetMerge' process in Task Manager "
               "(Activity Monitor on Mac), then start NetMerge again.")
        sys.exit(1)

    server = None
    for candidate in list(range(base_port, base_port + 20)) + [0]:
        try:
            server = ThreadingHTTPServer(("127.0.0.1", candidate), NetMergeHandler)
            break
        except OSError:
            continue
    if server is None:
        _alert("NetMerge could not open a local port for its window.")
        sys.exit(1)
    actual_port = server.server_address[1]
    url = f"http://127.0.0.1:{actual_port}/"

    socks_started = socks.start()
    threading.Thread(target=_poll_adapters_loop, daemon=True).start()

    print("=" * 52)
    print("  NetMerge Desktop v2.0 (Cyber Edition)")
    print(f"  App UI:       {url}")
    if socks_started:
        print(f"  SOCKS5 Proxy: socks5://{socks.host}:{socks.port}")
    else:
        print(f"  SOCKS5 Proxy: unavailable (port {socks.port} busy)")
    print(f"  Adapters:     {len(manager.get_working())} working / {len(manager.list_all())} detected")
    print("  Press Ctrl+C to quit.")
    print("=" * 52)

    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    tray = _start_tray(url) if (WINDOWLESS or "--tray" in sys.argv) else None
    try:
        if open_ui:
            if _launch_desktop_window(url, native=tray is None) and tray is None:
                print("NetMerge window closed - shutting down.")
                return
        while not _quit_event.is_set():
            time.sleep(0.5)
        print("Quit requested from the tray icon.")
    except KeyboardInterrupt:
        print("\nShutting down NetMerge...")
    finally:
        if tray is not None:
            try:
                tray.stop()
            except Exception:
                pass
        speedtester.cancel()
        vpn.stop()
        socks.stop()
        server.shutdown()


if __name__ == "__main__":
    main()
