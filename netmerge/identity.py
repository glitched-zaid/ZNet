"""Cross-platform IP address changer and MAC address spoofer / restorer."""
import ipaddress
import json
import os
import platform
import random
import re
import subprocess
import threading
import time
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

VENDOR_OUIS: Dict[str, List[str]] = {
    "random": [],
    "apple": ["02:1B:63", "02:23:32", "02:25:00", "06:3E:A7", "0A:50:E4"],
    "intel": ["02:13:E8", "02:15:00", "02:1B:77", "06:21:6A", "0A:AA:12"],
    "samsung": ["02:12:47", "02:16:32", "06:1A:8A", "0A:24:90"],
    "dell": ["02:14:22", "02:18:8B", "06:21:70", "0A:4E:01"],
    "realtek": ["02:E0:4C", "06:4C:34", "0A:E0:4C"],
    "cisco": ["02:00:0C", "02:12:DA", "06:1B:D5"],
}

MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}$")


def normalize_mac(mac: str) -> Optional[str]:
    """Return uppercase colon-separated MAC (XX:XX:XX:XX:XX:XX) or None if invalid."""
    raw = mac.strip().upper().replace("-", ":")
    if re.fullmatch(r"[0-9A-F]{12}", raw):
        raw = ":".join(raw[i : i + 2] for i in range(0, 12, 2))
    if not MAC_RE.match(raw):
        return None
    parts = raw.split(":")
    if len(parts) != 6 or any(len(p) != 2 for p in parts):
        return None
    return ":".join(parts)


def generate_mac(vendor: str = "random") -> str:
    """Generate a valid unicast locally-administered MAC address."""
    v = (vendor or "random").lower().strip()
    prefixes = VENDOR_OUIS.get(v)
    if prefixes:
        prefix = random.choice(prefixes).split(":")
        tail = [f"{random.randint(0, 255):02X}" for _ in range(3)]
        return ":".join(prefix + tail)
    # Set locally-administered bit (0x02) and clear multicast bit (0x01)
    first = (random.randint(0, 255) & 0xFC) | 0x02
    rest = [random.randint(0, 255) for _ in range(5)]
    return ":".join(f"{b:02X}" for b in [first] + rest)


def is_admin() -> bool:
    try:
        if platform.system() == "Windows":
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def _run_cmd(cmd: List[str], timeout: int = 12) -> Tuple[int, str, str]:
    try:
        kwargs: Dict[str, Any] = {
            "capture_output": True,
            "text": True,
            "timeout": timeout,
            "errors": "replace",
        }
        if platform.system() == "Windows":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        proc = subprocess.run(cmd, **kwargs)
        return proc.returncode, (proc.stdout or "").strip(), (proc.stderr or "").strip()
    except FileNotFoundError:
        return 127, "", f"Command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"Command timed out: {' '.join(cmd)}"
    except Exception as exc:
        return 1, "", str(exc)


def read_mac_address(iface: str) -> str:
    """Best-effort cross-platform MAC address lookup for a given interface name."""
    system = platform.system()
    if system == "Linux":
        sys_path = f"/sys/class/net/{iface}/address"
        try:
            if os.path.exists(sys_path):
                val = open(sys_path, "r", encoding="utf-8").read().strip()
                norm = normalize_mac(val)
                if norm:
                    return norm
        except Exception:
            pass
        rc, out, _ = _run_cmd(["ip", "link", "show", iface], timeout=4)
        if rc == 0:
            m = re.search(r"link/ether\s+([0-9a-fA-F:]{17})", out)
            if m:
                return m.group(1).upper()
        return ""

    if system == "Darwin":
        rc, out, _ = _run_cmd(["ifconfig", iface], timeout=4)
        if rc == 0:
            m = re.search(r"\bether\s+([0-9a-fA-F:]{17})", out)
            if m:
                return m.group(1).upper()
        return ""

    if system == "Windows":
        ps = f"(Get-NetAdapter -Name '{iface.replace(chr(39), chr(39)*2)}' -ErrorAction SilentlyContinue).MacAddress"
        rc, out, _ = _run_cmd(["powershell", "-NoProfile", "-Command", ps], timeout=6)
        if rc == 0 and out:
            norm = normalize_mac(out.splitlines()[0])
            if norm:
                return norm
        rc, out, _ = _run_cmd(["getmac", "/v", "/fo", "csv", "/nh"], timeout=6)
        if rc == 0:
            for line in out.splitlines():
                if iface.lower() in line.lower():
                    m = re.search(r"([0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5})", line)
                    if m:
                        norm = normalize_mac(m.group(1))
                        if norm:
                            return norm
        return ""
    return ""


def read_ip_config(iface: str) -> Dict[str, Any]:
    """Read current IPv4, gateway, netmask, and DHCP status for an interface."""
    info: Dict[str, Any] = {"gateway": "", "netmask": "", "dhcp": None, "dns": []}
    system = platform.system()
    if system == "Linux":
        rc, out, _ = _run_cmd(["ip", "-j", "route", "show", "dev", iface], timeout=4)
        if rc == 0 and out:
            try:
                for route in json.loads(out):
                    if route.get("dst") == "default" and route.get("gateway"):
                        info["gateway"] = route["gateway"]
                        break
            except Exception:
                pass
        rc, out, _ = _run_cmd(["ip", "-j", "addr", "show", "dev", iface], timeout=4)
        if rc == 0 and out:
            try:
                items = json.loads(out)
                if items:
                    for ai in items[0].get("addr_info", []):
                        if ai.get("family") == "inet":
                            prefix = ai.get("prefixlen", 24)
                            info["netmask"] = str(ipaddress.IPv4Network(f"0.0.0.0/{prefix}").netmask)
                            info["dhcp"] = bool(ai.get("dynamic", False))
                            break
            except Exception:
                pass
        return info

    if system == "Windows":
        safe = iface.replace("'", "''")
        ps = (
            f"$ip = Get-NetIPConfiguration -InterfaceAlias '{safe}' -ErrorAction SilentlyContinue; "
            f"$iface = Get-NetIPInterface -InterfaceAlias '{safe}' -AddressFamily IPv4 -ErrorAction SilentlyContinue; "
            f"$addr = Get-NetIPAddress -InterfaceAlias '{safe}' -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1; "
            f"[PSCustomObject]@{{ gw = $ip.IPv4DefaultGateway.NextHop; prefix = $addr.PrefixLength; "
            f"dhcp = if ($iface) {{ $iface.Dhcp -eq 'Enabled' }} else {{ $null }}; "
            f"dns = @($ip.DNSServer | Where-Object {{$_.AddressFamily -eq 2}} | ForEach-Object {{$_.ServerAddresses}}) }} | ConvertTo-Json -Compress"
        )
        rc, out, _ = _run_cmd(["powershell", "-NoProfile", "-Command", ps], timeout=7)
        if rc == 0 and out:
            try:
                data = json.loads(out)
                info["gateway"] = data.get("gw") or ""
                if data.get("prefix"):
                    info["netmask"] = str(ipaddress.IPv4Network(f"0.0.0.0/{int(data['prefix'])}").netmask)
                info["dhcp"] = data.get("dhcp")
                dns = data.get("dns")
                if isinstance(dns, list):
                    info["dns"] = [str(d) for d in dns if d]
                elif isinstance(dns, str) and dns:
                    info["dns"] = [dns]
            except Exception:
                pass
        return info

    if system == "Darwin":
        rc, out, _ = _run_cmd(["ipconfig", "getpacket", iface], timeout=4)
        if rc == 0 and out:
            info["dhcp"] = "BOOTP" in out or "DHCP" in out
            m_gw = re.search(r"router \(ip_mult\): \{([^}]+)\}", out)
            if m_gw:
                info["gateway"] = m_gw.group(1).split(",")[0].strip()
            m_nm = re.search(r"subnet_mask \(ip\): (\d+\.\d+\.\d+\.\d+)", out)
            if m_nm:
                info["netmask"] = m_nm.group(1)
            m_dns = re.search(r"domain_name_server \(ip_mult\): \{([^}]+)\}", out)
            if m_dns:
                info["dns"] = [d.strip() for d in m_dns.group(1).split(",") if d.strip()]
        return info
    return info


class IdentityManager:
    def __init__(self, adapter_manager, config_store) -> None:
        self.manager = adapter_manager
        self.config = config_store
        self._lock = threading.Lock()
        self._public_ip_cache: Dict[str, Any] = {
            "ip": "",
            "isp": "",
            "city": "",
            "region": "",
            "country": "",
            "timezone": "",
            "org": "",
            "updatedAt": 0.0,
            "error": "",
        }
        self._mac_cache: Dict[str, Tuple[float, str]] = {}
        self._ipcfg_cache: Dict[str, Tuple[float, Dict[str, Any]]] = {}

    def _log_event(self, kind: str, iface: str, detail: str, ok: bool) -> None:
        with self._lock:
            hist = self.config.data.setdefault("identityHistory", [])
            hist.insert(0, {
                "ts": time.strftime("%H:%M:%S"),
                "date": time.strftime("%Y-%m-%d"),
                "kind": kind,
                "iface": iface,
                "detail": detail,
                "ok": ok,
            })
            self.config.data["identityHistory"] = hist[:30]
        self.config.save()

    def fetch_public_ip(self, force: bool = False) -> Dict[str, Any]:
        now = time.time()
        with self._lock:
            if not force and self._public_ip_cache["ip"] and (now - self._public_ip_cache["updatedAt"] < 60):
                return dict(self._public_ip_cache)

        result: Dict[str, Any] = {
            "ip": "",
            "isp": "",
            "city": "",
            "region": "",
            "country": "",
            "timezone": "",
            "org": "",
            "updatedAt": now,
            "error": "",
        }
        # Primary: ipinfo.io/json
        try:
            req = urllib.request.Request("https://ipinfo.io/json", headers={"User-Agent": "NetMerge/2.0"})
            with urllib.request.urlopen(req, timeout=5) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
                result["ip"] = str(data.get("ip", ""))
                result["city"] = str(data.get("city", ""))
                result["region"] = str(data.get("region", ""))
                result["country"] = str(data.get("country", ""))
                result["org"] = str(data.get("org", ""))
                result["isp"] = str(data.get("org", ""))
                result["timezone"] = str(data.get("timezone", ""))
        except Exception:
            # Fallback: api.ipify.org
            try:
                req = urllib.request.Request("https://api.ipify.org?format=json", headers={"User-Agent": "NetMerge/2.0"})
                with urllib.request.urlopen(req, timeout=5) as resp:
                    data = json.loads(resp.read().decode("utf-8", "replace"))
                    result["ip"] = str(data.get("ip", ""))
            except Exception as exc:
                result["error"] = f"Could not reach public IP service ({exc})"

        with self._lock:
            self._public_ip_cache = result
        return dict(result)

    def _get_mac_cached(self, iface: str, force: bool = False) -> str:
        now = time.monotonic()
        cached = self._mac_cache.get(iface)
        if not force and cached and (now - cached[0] < 10.0):
            return cached[1]
        mac = read_mac_address(iface)
        self._mac_cache[iface] = (now, mac)
        if mac:
            orig_map = self.config.data.setdefault("originalMacs", {})
            if iface not in orig_map:
                orig_map[iface] = mac
                self.config.save()
        return mac

    def _get_ipcfg_cached(self, iface: str, force: bool = False) -> Dict[str, Any]:
        now = time.monotonic()
        cached = self._ipcfg_cache.get(iface)
        if not force and cached and (now - cached[0] < 12.0):
            return cached[1]
        cfg = read_ip_config(iface)
        self._ipcfg_cache[iface] = (now, cfg)
        return cfg

    def get_state(self, force: bool = False) -> Dict[str, Any]:
        adapters_out = []
        orig_map = self.config.data.get("originalMacs", {})
        for a in self.manager.list_all():
            mac = self._get_mac_cached(a.iface, force=force)
            orig = orig_map.get(a.iface, mac)
            ipcfg = self._get_ipcfg_cached(a.iface, force=force)
            adapters_out.append({
                "id": a.id,
                "name": a.name,
                "iface": a.iface,
                "type": a.type,
                "color": a.color,
                "ipv4": a.ipv4,
                "connected": a.connected,
                "mac": mac or "Unavailable",
                "originalMac": orig or "Unavailable",
                "spoofed": bool(mac and orig and mac != orig),
                "gateway": ipcfg.get("gateway", ""),
                "netmask": ipcfg.get("netmask", ""),
                "dhcp": ipcfg.get("dhcp"),
                "dns": ipcfg.get("dns", []),
                "manualMacCmd": self._manual_mac_command(a.iface, generate_mac("random")),
            })
        return {
            "platform": platform.system(),
            "isAdmin": is_admin(),
            "publicIp": dict(self._public_ip_cache),
            "adapters": adapters_out,
            "history": list(self.config.data.get("identityHistory", [])[:20]),
            "vendors": list(VENDOR_OUIS.keys()),
        }

    def _manual_mac_command(self, iface: str, mac: str) -> str:
        system = platform.system()
        hex_mac = mac.replace(":", "")
        if system == "Windows":
            return f'Set-NetAdapterAdvancedProperty -Name "{iface}" -RegistryKeyword "NetworkAddress" -RegistryValue "{hex_mac}" -NoRestart; Restart-NetAdapter -Name "{iface}"'
        if system == "Darwin":
            return f"sudo ifconfig {iface} ether {mac.lower()}"
        return f"sudo ip link set dev {iface} down && sudo ip link set dev {iface} address {mac.lower()} && sudo ip link set dev {iface} up"

    def apply_mac(self, adapter_id: str, new_mac: str) -> Dict[str, Any]:
        adapter = self.manager.adapters.get(adapter_id)
        if not adapter:
            return {"ok": False, "error": "Adapter not found."}
        norm = normalize_mac(new_mac)
        if not norm:
            return {"ok": False, "error": "Invalid MAC format. Use AA:BB:CC:DD:EE:FF."}

        iface = adapter.iface
        # Ensure original MAC is recorded before changing
        self._get_mac_cached(iface, force=True)
        system = platform.system()
        hex_mac = norm.replace(":", "")
        manual_cmd = self._manual_mac_command(iface, norm)

        if not is_admin():
            msg = (
                "Administrator / root privileges are required to change a MAC address. "
                "Restart NetMerge as Administrator (or run the command below)."
            )
            self._log_event("MAC", iface, f"Blocked (needs admin) -> {norm}", False)
            return {"ok": False, "error": msg, "requiresAdmin": True, "manualCmd": manual_cmd, "targetMac": norm}

        if system == "Linux":
            rc1, _, err1 = _run_cmd(["ip", "link", "set", "dev", iface, "down"])
            rc2, _, err2 = _run_cmd(["ip", "link", "set", "dev", iface, "address", norm.lower()])
            rc3, _, err3 = _run_cmd(["ip", "link", "set", "dev", iface, "up"])
            if rc1 == 0 and rc2 == 0 and rc3 == 0:
                self._mac_cache.pop(iface, None)
                self._log_event("MAC", iface, f"Spoofed to {norm}", True)
                return {"ok": True, "mac": norm, "message": f"MAC address for {iface} updated to {norm}."}
            err = err2 or err1 or err3 or "Failed to update MAC address."
            self._log_event("MAC", iface, f"Failed -> {norm}: {err}", False)
            return {"ok": False, "error": err, "manualCmd": manual_cmd}

        if system == "Darwin":
            rc, _, err = _run_cmd(["ifconfig", iface, "ether", norm.lower()])
            if rc == 0:
                self._mac_cache.pop(iface, None)
                self._log_event("MAC", iface, f"Spoofed to {norm}", True)
                return {"ok": True, "mac": norm, "message": f"MAC address for {iface} updated to {norm}."}
            self._log_event("MAC", iface, f"Failed -> {norm}: {err}", False)
            return {"ok": False, "error": err or "macOS rejected the MAC change.", "manualCmd": manual_cmd}

        if system == "Windows":
            safe = iface.replace("'", "''")
            ps = (
                f"Set-NetAdapterAdvancedProperty -Name '{safe}' -RegistryKeyword 'NetworkAddress' "
                f"-RegistryValue '{hex_mac}' -ErrorAction Stop; "
                f"Restart-NetAdapter -Name '{safe}' -ErrorAction Stop"
            )
            rc, _, err = _run_cmd(["powershell", "-NoProfile", "-Command", ps], timeout=20)
            if rc == 0:
                self._mac_cache.pop(iface, None)
                self._log_event("MAC", iface, f"Spoofed to {norm}", True)
                return {"ok": True, "mac": norm, "message": f"MAC address for {iface} updated to {norm} (adapter restarted)."}
            self._log_event("MAC", iface, f"Failed -> {norm}: {err}", False)
            return {"ok": False, "error": err or "Windows driver may not allow MAC spoofing.", "manualCmd": manual_cmd}

        return {"ok": False, "error": f"Unsupported OS: {system}", "manualCmd": manual_cmd}

    def restore_mac(self, adapter_id: str) -> Dict[str, Any]:
        adapter = self.manager.adapters.get(adapter_id)
        if not adapter:
            return {"ok": False, "error": "Adapter not found."}
        iface = adapter.iface
        orig = self.config.data.get("originalMacs", {}).get(iface, "")
        if not orig:
            return {"ok": False, "error": "No original MAC address saved for this adapter yet."}
        return self.apply_mac(adapter_id, orig)

    def renew_dhcp(self, adapter_id: str) -> Dict[str, Any]:
        adapter = self.manager.adapters.get(adapter_id)
        if not adapter:
            return {"ok": False, "error": "Adapter not found."}
        iface = adapter.iface
        system = platform.system()
        if system == "Windows":
            manual = f'ipconfig /release "{iface}" && ipconfig /renew "{iface}"'
            rc1, _, e1 = _run_cmd(["ipconfig", "/release", iface], timeout=15)
            rc2, _, e2 = _run_cmd(["ipconfig", "/renew", iface], timeout=20)
            if rc2 == 0:
                self._ipcfg_cache.pop(iface, None)
                self._log_event("IP", iface, "DHCP lease renewed", True)
                return {"ok": True, "message": f"Renewed DHCP lease for {iface}.", "manualCmd": manual}
            msg = e2 or e1 or "Could not renew DHCP lease."
            self._log_event("IP", iface, f"DHCP renew failed: {msg}", False)
            return {"ok": False, "error": msg, "manualCmd": manual}

        if system == "Linux":
            manual = f"sudo dhclient -r {iface} && sudo dhclient {iface}"
            if not is_admin():
                return {"ok": False, "error": "Root privileges required to renew DHCP.", "requiresAdmin": True, "manualCmd": manual}
            rc1, _, _ = _run_cmd(["dhclient", "-r", iface], timeout=12)
            rc2, _, e2 = _run_cmd(["dhclient", iface], timeout=20)
            if rc2 == 0:
                self._ipcfg_cache.pop(iface, None)
                self._log_event("IP", iface, "DHCP lease renewed", True)
                return {"ok": True, "message": f"Renewed DHCP lease for {iface}."}
            return {"ok": False, "error": e2 or "Could not renew DHCP lease.", "manualCmd": manual}

        if system == "Darwin":
            manual = f"sudo ipconfig set {iface} DHCP"
            if not is_admin():
                return {"ok": False, "error": "Admin privileges required to renew DHCP.", "requiresAdmin": True, "manualCmd": manual}
            rc, _, e = _run_cmd(["ipconfig", "set", iface, "DHCP"], timeout=15)
            if rc == 0:
                self._ipcfg_cache.pop(iface, None)
                self._log_event("IP", iface, "DHCP lease renewed", True)
                return {"ok": True, "message": f"Renewed DHCP lease for {iface}."}
            return {"ok": False, "error": e or "DHCP renew failed.", "manualCmd": manual}
        return {"ok": False, "error": f"Unsupported OS: {system}"}

    def set_static_ip(self, adapter_id: str, ip: str, netmask: str, gateway: str, dns: str = "") -> Dict[str, Any]:
        adapter = self.manager.adapters.get(adapter_id)
        if not adapter:
            return {"ok": False, "error": "Adapter not found."}
        try:
            ip_obj = ipaddress.IPv4Address(ip.strip())
            nm_obj = ipaddress.IPv4Address((netmask or "255.255.255.0").strip())
            gw_obj = ipaddress.IPv4Address(gateway.strip()) if gateway.strip() else None
            prefix = ipaddress.IPv4Network(f"0.0.0.0/{nm_obj}").prefixlen
        except Exception as exc:
            return {"ok": False, "error": f"Invalid IPv4 configuration: {exc}"}

        iface = adapter.iface
        system = platform.system()
        if system == "Windows":
            manual = f'netsh interface ip set address name="{iface}" static {ip_obj} {nm_obj}' + (f" {gw_obj}" if gw_obj else "")
            if not is_admin():
                return {"ok": False, "error": "Administrator privileges required to set a static IP.", "requiresAdmin": True, "manualCmd": manual}
            cmd = ["netsh", "interface", "ip", "set", "address", f"name={iface}", "static", str(ip_obj), str(nm_obj)]
            if gw_obj:
                cmd.append(str(gw_obj))
            rc, _, err = _run_cmd(cmd, timeout=15)
            if rc == 0 and dns.strip():
                _run_cmd(["netsh", "interface", "ip", "set", "dns", f"name={iface}", "static", dns.strip().split(",")[0].strip()], timeout=10)
            if rc == 0:
                self._ipcfg_cache.pop(iface, None)
                self._log_event("IP", iface, f"Static IP set to {ip_obj}/{prefix}", True)
                return {"ok": True, "message": f"Static IP set to {ip_obj} on {iface}."}
            return {"ok": False, "error": err or "netsh failed.", "manualCmd": manual}

        if system == "Linux":
            manual = f"sudo ip addr flush dev {iface} && sudo ip addr add {ip_obj}/{prefix} dev {iface}" + (f" && sudo ip route add default via {gw_obj}" if gw_obj else "")
            if not is_admin():
                return {"ok": False, "error": "Root privileges required to set a static IP.", "requiresAdmin": True, "manualCmd": manual}
            _run_cmd(["ip", "addr", "flush", "dev", iface])
            rc, _, err = _run_cmd(["ip", "addr", "add", f"{ip_obj}/{prefix}", "dev", iface])
            if rc == 0 and gw_obj:
                _run_cmd(["ip", "route", "replace", "default", "via", str(gw_obj), "dev", iface])
            if rc == 0:
                self._ipcfg_cache.pop(iface, None)
                self._log_event("IP", iface, f"Static IP set to {ip_obj}/{prefix}", True)
                return {"ok": True, "message": f"Static IP set to {ip_obj}/{prefix} on {iface}."}
            return {"ok": False, "error": err or "Could not apply static IP.", "manualCmd": manual}

        return {"ok": False, "error": f"Static IP apply not automated on {system} yet."}

    def set_dhcp_ip(self, adapter_id: str) -> Dict[str, Any]:
        adapter = self.manager.adapters.get(adapter_id)
        if not adapter:
            return {"ok": False, "error": "Adapter not found."}
        iface = adapter.iface
        system = platform.system()
        if system == "Windows":
            manual = f'netsh interface ip set address name="{iface}" dhcp'
            if not is_admin():
                return {"ok": False, "error": "Administrator privileges required to reset to DHCP.", "requiresAdmin": True, "manualCmd": manual}
            rc, _, err = _run_cmd(["netsh", "interface", "ip", "set", "address", f"name={iface}", "dhcp"], timeout=15)
            _run_cmd(["netsh", "interface", "ip", "set", "dns", f"name={iface}", "dhcp"], timeout=10)
            if rc == 0:
                self._ipcfg_cache.pop(iface, None)
                self._log_event("IP", iface, "Reset to Automatic DHCP", True)
                return {"ok": True, "message": f"{iface} reset to automatic DHCP."}
            return {"ok": False, "error": err or "Failed to enable DHCP.", "manualCmd": manual}
        return self.renew_dhcp(adapter_id)
