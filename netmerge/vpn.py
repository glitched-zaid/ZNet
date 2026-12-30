"""Toggleable VPN controller supporting WireGuard, OpenVPN, and profile management."""
import os
import platform
import shutil
import subprocess
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

VPN_DIR = Path.home() / ".netmerge" / "vpn"


class VPNManager:
    def __init__(self, config_store) -> None:
        self.config = config_store
        self._lock = threading.Lock()
        self._proc: Optional[subprocess.Popen] = None
        self.status: str = "disconnected"  # disconnected | connecting | connected | error | unconfigured
        self.last_error: str = ""
        self.active_profile: str = ""
        VPN_DIR.mkdir(parents=True, exist_ok=True)

    def detect_tools(self) -> Dict[str, bool]:
        return {
            "wireguard": bool(shutil.which("wg-quick") or shutil.which("wireguard")),
            "openvpn": bool(shutil.which("openvpn")),
            "ssh": bool(shutil.which("ssh")),
        }

    def list_profiles(self) -> List[Dict[str, str]]:
        profiles: List[Dict[str, str]] = []
        try:
            VPN_DIR.mkdir(parents=True, exist_ok=True)
            for p in sorted(VPN_DIR.iterdir()):
                if p.suffix.lower() in (".conf", ".ovpn"):
                    proto = "wireguard" if p.suffix.lower() == ".conf" else "openvpn"
                    profiles.append({"name": p.name, "protocol": proto, "path": str(p)})
        except Exception:
            pass
        return profiles

    def save_profile(self, filename: str, content: str) -> Dict[str, Any]:
        safe_name = os.path.basename(filename.strip())
        if not safe_name.lower().endswith((".conf", ".ovpn")):
            return {"ok": False, "error": "Only .conf (WireGuard) or .ovpn (OpenVPN) files are supported."}
        VPN_DIR.mkdir(parents=True, exist_ok=True)
        dest = VPN_DIR / safe_name
        dest.write_text(content, encoding="utf-8")
        vpn_cfg = self.config.data.setdefault("vpn", {})
        vpn_cfg["profileName"] = safe_name
        vpn_cfg["protocol"] = "wireguard" if safe_name.lower().endswith(".conf") else "openvpn"
        self.config.save()
        return {"ok": True, "profile": safe_name, "protocol": vpn_cfg["protocol"]}

    def get_state(self) -> Dict[str, Any]:
        vpn_cfg = self.config.data.setdefault("vpn", {})
        return {
            "enabled": bool(vpn_cfg.get("enabled", False)),
            "status": self.status,
            "protocol": vpn_cfg.get("protocol", "wireguard"),
            "profileName": vpn_cfg.get("profileName", ""),
            "splitTunnel": bool(vpn_cfg.get("splitTunnel", True)),
            "killSwitch": bool(vpn_cfg.get("killSwitch", False)),
            "autoConnect": bool(vpn_cfg.get("autoConnect", False)),
            "serverLabel": vpn_cfg.get("serverLabel", "Custom Config"),
            "lastError": self.last_error,
            "tools": self.detect_tools(),
            "profiles": self.list_profiles(),
        }

    def toggle(self, enable: bool) -> Dict[str, Any]:
        with self._lock:
            vpn_cfg = self.config.data.setdefault("vpn", {})
            vpn_cfg["enabled"] = enable
            self.last_error = ""

            if not enable:
                self._stop_tunnel_locked()
                self.status = "disconnected"
                self.active_profile = ""
                self.config.save()
                return self.get_state()

            proto = vpn_cfg.get("protocol", "wireguard")
            profile_name = vpn_cfg.get("profileName", "")
            profile_path = VPN_DIR / profile_name if profile_name else None
            tools = self.detect_tools()

            if not profile_path or not profile_path.exists():
                self.status = "unconfigured"
                self.last_error = "Import a WireGuard (.conf) or OpenVPN (.ovpn) profile to connect."
                vpn_cfg["enabled"] = False
                self.config.save()
                return self.get_state()

            if proto == "wireguard" and not tools["wireguard"]:
                self.status = "error"
                self.last_error = "WireGuard CLI (wg-quick) is not installed on this system."
                vpn_cfg["enabled"] = False
                self.config.save()
                return self.get_state()

            if proto == "openvpn" and not tools["openvpn"]:
                self.status = "error"
                self.last_error = "OpenVPN CLI is not installed on this system."
                vpn_cfg["enabled"] = False
                self.config.save()
                return self.get_state()

            self.status = "connecting"
            try:
                if proto == "wireguard":
                    if platform.system() == "Windows":
                        subprocess.Popen(["wireguard", "/installtunnelservice", str(profile_path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    else:
                        subprocess.check_call(["wg-quick", "up", str(profile_path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
                elif proto == "openvpn":
                    self._proc = subprocess.Popen(
                        ["openvpn", "--config", str(profile_path)],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                self.active_profile = str(profile_path)
                self.status = "connected"
            except Exception as exc:
                self.status = "error"
                self.last_error = f"Could not start VPN ({exc}). Check permissions or config file."
                vpn_cfg["enabled"] = False

            self.config.save()
            return self.get_state()

    def _stop_tunnel_locked(self) -> None:
        if self._proc:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=4)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass
            self._proc = None

        if self.active_profile and self.active_profile.lower().endswith(".conf"):
            try:
                if platform.system() == "Windows":
                    tunnel_name = Path(self.active_profile).stem
                    subprocess.Popen(["wireguard", "/uninstalltunnelservice", tunnel_name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                else:
                    subprocess.run(["wg-quick", "down", self.active_profile], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
            except Exception:
                pass

    def stop(self) -> None:
        with self._lock:
            self._stop_tunnel_locked()
            self.status = "disconnected"
