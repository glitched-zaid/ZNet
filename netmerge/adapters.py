"""Cross-platform network adapter discovery, reachability probes, and live throughput stats."""
import ipaddress
import json
import platform
import re
import socket
import struct
import subprocess
import threading
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

try:
    import psutil  # type: ignore
    HAS_PSUTIL = True
except Exception:
    HAS_PSUTIL = False

PALETTE = ["#10b981", "#2563eb", "#7c3aed", "#f59e0b", "#ec4899", "#14b8a6", "#f97316", "#6366f1"]

SKIP_PATTERNS = [
    (re.compile(r"^(lo|loopback)", re.I), "loopback interface"),
    (re.compile(r"(docker|veth|br-|virbr|vmnet|vboxnet|vethernet|wsl)", re.I), "virtual bridge interface"),
    (re.compile(r"(tailscale|wg|wireguard|tun|tap|utun|ppp|zt|nordlynx|proton)", re.I), "tunnel / VPN adapter"),
    (re.compile(r"(awdl|llw|anpi|bridge)", re.I), "system / peer-to-peer link"),
    (re.compile(r"(bluetooth|bnep)", re.I), "Bluetooth PAN"),
]


def _classify_type(name: str, ip: str = "") -> str:
    # iPhone Personal Hotspot over USB always hands out 172.20.10.x; Android USB tether uses 192.168.42.x
    if ip.startswith("172.20.10.") or ip.startswith("192.168.42."):
        return "mobile"
    low = name.lower()
    if any(k in low for k in ("wlan", "wi-fi", "wifi", "airport", "wlp", "wlx")):
        return "wifi"
    if any(k in low for k in ("usb", "rndis", "feth", "ncm", "iphone", "ipheth", "android", "wwan", "cellular", "rmnet")):
        return "mobile"
    if any(k in low for k in ("eth", "enp", "eno", "ens", "ethernet", "lan", "local area")):
        return "ethernet"
    # macOS en0 is typically Wi-Fi, en1+ often Thunderbolt/USB/Ethernet
    if low == "en0" and platform.system() == "Darwin":
        return "wifi"
    return "ethernet"


def _is_usable_ipv4(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return isinstance(addr, ipaddress.IPv4Address) and not addr.is_loopback and not addr.is_link_local
    except ValueError:
        return False


def _match_skip_reason(name: str) -> Optional[str]:
    for pattern, reason in SKIP_PATTERNS:
        if pattern.search(name):
            return reason
    return None


# ---------------------------------------------------------------------------
# Interface pinning
#
# Binding a socket to an adapter's IP address only sets the *source* address.
# On Windows/macOS (and Linux without policy routing) the OS still picks the
# outgoing interface from the routing table, so traffic from a phone-tether IP
# usually leaves through Wi-Fi/Ethernet instead and gets dropped. Pinning the
# socket to the interface itself fixes that, with no admin rights needed.
# ---------------------------------------------------------------------------
IP_UNICAST_IF = 31   # Windows
IP_BOUND_IF = 25     # macOS
SO_BINDTODEVICE = getattr(socket, "SO_BINDTODEVICE", 25)  # Linux


def get_interface_index(iface: str) -> int:
    """Return the OS interface index for an adapter name, or 0 if unknown."""
    try:
        if platform.system() == "Windows":
            import ctypes
            iphlpapi = ctypes.WinDLL("iphlpapi")
            luid = ctypes.c_uint64()
            if iphlpapi.ConvertInterfaceAliasToLuid(ctypes.c_wchar_p(iface), ctypes.byref(luid)) != 0:
                return 0
            idx = ctypes.c_ulong()
            if iphlpapi.ConvertInterfaceLuidToIndex(ctypes.byref(luid), ctypes.byref(idx)) != 0:
                return 0
            return int(idx.value)
        return int(socket.if_nametoindex(iface))
    except Exception:
        return 0


def bind_to_adapter(sock: socket.socket, iface: str, ipv4: str, ifindex: int = 0, pin: bool = True) -> None:
    """Force a socket out of a specific adapter (interface pin + source IP)."""
    if pin:
        system = platform.system()
        try:
            if system == "Windows":
                idx = ifindex or get_interface_index(iface)
                if idx:
                    # IP_UNICAST_IF wants the index in network byte order
                    sock.setsockopt(socket.IPPROTO_IP, IP_UNICAST_IF, struct.pack("!I", idx))
            elif system == "Darwin":
                idx = ifindex or get_interface_index(iface)
                if idx:
                    sock.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, idx)
            elif system == "Linux":
                sock.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, iface.encode() + b"\0")
        except OSError:
            pass  # fall back to plain source-address binding below
    sock.bind((ipv4, 0))



@dataclass
class AdapterInfo:
    id: str
    name: str
    iface: str
    type: str
    color: str
    ipv4: str
    ipv6: bool = False
    connected: bool = True
    hasInternet: bool = True
    latencyMs: int = 20
    enabled: bool = True
    capMbps: float = 0.0
    maxDown: float = 100.0
    maxUp: float = 50.0
    down: float = 0.0
    up: float = 0.0
    flows: int = 0
    dataTodayGb: float = 0.0
    checking: bool = False
    last_rx: int = field(default=0, repr=False)
    last_tx: int = field(default=0, repr=False)
    last_ts: float = field(default=0.0, repr=False)
    ifindex: int = field(default=0, repr=False)
    pin: bool = field(default=True, repr=False)
    probing: bool = field(default=False, repr=False)
    probe_fail: int = field(default=0, repr=False)
    next_probe: float = field(default=0.0, repr=False)
    gone_since: float = field(default=0.0, repr=False)

    def to_dict(self) -> Dict:
        return {
            "id": self.id,
            "name": self.name,
            "iface": self.iface,
            "type": self.type,
            "color": self.color,
            "ipv4": self.ipv4,
            "ipv6": self.ipv6,
            "connected": self.connected,
            "hasInternet": self.hasInternet,
            "checking": self.checking,
            "latencyMs": self.latencyMs,
            "enabled": self.enabled,
            "capMbps": self.capMbps,
            "maxDown": self.maxDown,
            "maxUp": self.maxUp,
            "down": round(self.down, 2),
            "up": round(self.up, 2),
            "flows": self.flows,
            "dataTodayGb": round(self.dataTodayGb, 4),
        }


def _discover_raw() -> Tuple[List[Dict], List[Dict]]:
    """Return (usable_raw_list, skipped_list)."""
    usable: List[Dict] = []
    skipped: List[Dict] = []
    seen_ifaces = set()

    if HAS_PSUTIL:
        addrs = psutil.net_if_addrs()
        stats = psutil.net_if_stats()
        for iface, addr_list in addrs.items():
            seen_ifaces.add(iface)
            reason = _match_skip_reason(iface)
            if reason:
                skipped.append({"name": iface, "reason": reason})
                continue
            st = stats.get(iface)
            if st and not st.isup:
                skipped.append({"name": iface, "reason": "interface is down"})
                continue
            ipv4 = None
            has_v6 = False
            for a in addr_list:
                if a.family == socket.AF_INET and _is_usable_ipv4(a.address):
                    ipv4 = a.address
                elif a.family == socket.AF_INET6 and not a.address.startswith("fe80"):
                    has_v6 = True
            if not ipv4:
                skipped.append({"name": iface, "reason": "no IPv4 address"})
                continue
            speed = getattr(st, "speed", 0) or 100
            usable.append({"iface": iface, "ipv4": ipv4, "ipv6": has_v6, "speed": speed})
        return usable, skipped

    system = platform.system()
    if system == "Linux":
        try:
            out = subprocess.check_output(["ip", "-j", "addr", "show"], text=True, timeout=3)
            for item in json.loads(out):
                iface = item.get("ifname", "")
                reason = _match_skip_reason(iface)
                if reason:
                    skipped.append({"name": iface, "reason": reason})
                    continue
                if "UP" not in item.get("flags", []):
                    skipped.append({"name": iface, "reason": "interface is down"})
                    continue
                ipv4 = None
                has_v6 = False
                for ai in item.get("addr_info", []):
                    if ai.get("family") == "inet" and _is_usable_ipv4(ai.get("local", "")):
                        ipv4 = ai["local"]
                    elif ai.get("family") == "inet6" and ai.get("scope") == "global":
                        has_v6 = True
                if not ipv4:
                    skipped.append({"name": iface, "reason": "no IPv4 address"})
                    continue
                usable.append({"iface": iface, "ipv4": ipv4, "ipv6": has_v6, "speed": 100})
            return usable, skipped
        except Exception:
            pass

    if system == "Darwin":
        try:
            out = subprocess.check_output(["ifconfig"], text=True, timeout=3)
            blocks = re.split(r"(?m)^(?=[a-zA-Z0-9._-]+: )", out)
            for blk in blocks:
                m_name = re.match(r"^([a-zA-Z0-9._-]+):", blk)
                if not m_name:
                    continue
                iface = m_name.group(1)
                reason = _match_skip_reason(iface)
                if reason:
                    skipped.append({"name": iface, "reason": reason})
                    continue
                if "status: active" not in blk and "flags=" in blk:
                    if "<UP," not in blk:
                        skipped.append({"name": iface, "reason": "interface is down"})
                        continue
                m_ip = re.search(r"\binet (\d+\.\d+\.\d+\.\d+)", blk)
                if not m_ip or not _is_usable_ipv4(m_ip.group(1)):
                    skipped.append({"name": iface, "reason": "no IPv4 address"})
                    continue
                has_v6 = bool(re.search(r"\binet6 (?!fe80)[0-9a-f:]+", blk))
                usable.append({"iface": iface, "ipv4": m_ip.group(1), "ipv6": has_v6, "speed": 100})
            return usable, skipped
        except Exception:
            pass

    if system == "Windows":
        try:
            out = subprocess.check_output(["ipconfig"], text=True, errors="replace", timeout=4)
            sections = re.split(r"\r?\n(?=\S.*adapter )", out)
            for sec in sections:
                m_head = re.match(r"^(.+?adapter\s+([^:]+)):", sec, re.I)
                if not m_head:
                    continue
                iface = m_head.group(2).strip()
                reason = _match_skip_reason(iface)
                if reason:
                    skipped.append({"name": iface, "reason": reason})
                    continue
                m_ip = re.search(r"IPv4 Address[.\s]*:\s*(\d+\.\d+\.\d+\.\d+)", sec)
                if not m_ip or not _is_usable_ipv4(m_ip.group(1)):
                    skipped.append({"name": iface, "reason": "no default gateway / IPv4"})
                    continue
                has_v6 = "Global" in sec or "IPv6 Address" in sec
                usable.append({"iface": iface, "ipv4": m_ip.group(1), "ipv6": has_v6, "speed": 100})
            return usable, skipped
        except Exception:
            pass

    # Fallback: detect primary outbound IP
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        if _is_usable_ipv4(ip):
            usable.append({"iface": "primary", "ipv4": ip, "ipv6": False, "speed": 100})
    except Exception:
        pass
    return usable, skipped


def _read_os_counters() -> Dict[str, Tuple[int, int]]:
    """Return mapping iface -> (rx_bytes, tx_bytes)."""
    if HAS_PSUTIL:
        try:
            raw = psutil.net_io_counters(pernic=True)
            return {k: (v.bytes_recv, v.bytes_sent) for k, v in raw.items()}
        except Exception:
            return {}
    if platform.system() == "Linux":
        out: Dict[str, Tuple[int, int]] = {}
        try:
            with open("/proc/net/dev", "r", encoding="utf-8") as f:
                lines = f.readlines()[2:]
            for line in lines:
                parts = line.split(":")
                if len(parts) != 2:
                    continue
                iface = parts[0].strip()
                fields = parts[1].split()
                if len(fields) >= 9:
                    out[iface] = (int(fields[0]), int(fields[8]))
        except Exception:
            pass
        return out
    return {}


PROBE_TARGETS = (("1.1.1.1", 443), ("8.8.8.8", 53), ("9.9.9.9", 443))
GRACE_SECONDS = 5.0          # keep an adapter that blinked out of discovery (DHCP / re-enumeration)
PRUNE_SECONDS = 90.0         # forget adapters that have been gone this long
PROBE_OK_INTERVAL = 12.0
PROBE_RETRY_INTERVAL = 3.0
FAIL_THRESHOLD = 2           # consecutive failed probes before a healthy link is marked offline


def _try_probe(local_ip: str, iface: str, ifindex: int, pin: bool, timeout: float) -> Tuple[bool, int]:
    for target in PROBE_TARGETS:
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            bind_to_adapter(sock, iface, local_ip, ifindex, pin)
            t0 = time.monotonic()
            sock.connect(target)
            return True, max(1, int((time.monotonic() - t0) * 1000))
        except Exception:
            continue
        finally:
            if sock:
                try:
                    sock.close()
                except Exception:
                    pass
    return False, 999


def probe_internet(local_ip: str, iface: str = "", ifindex: int = 0, timeout: float = 2.5) -> Tuple[bool, int, bool]:
    """Check if an adapter reaches the internet. Returns (ok, latency_ms, needs_interface_pin)."""
    ok, ms = _try_probe(local_ip, iface, ifindex, True, timeout)
    if ok:
        return True, ms, True
    ok, ms = _try_probe(local_ip, iface, ifindex, False, timeout)  # old behaviour as a fallback
    return ok, ms, False


class AdapterManager:
    def __init__(self, config_store) -> None:
        self.config = config_store
        self.adapters: Dict[str, AdapterInfo] = {}
        self.skipped: List[Dict] = []
        self._lock = threading.RLock()
        self.refresh(force_probe=True)

    # -- probing ---------------------------------------------------------
    def _start_probe(self, a: AdapterInfo) -> None:
        """Run a reachability probe in the background (caller holds the lock)."""
        if a.probing:
            return
        a.probing = True
        ip, iface, ifindex = a.ipv4, a.iface, a.ifindex

        def run() -> None:
            try:
                ok, ms, pinned = probe_internet(ip, iface, ifindex)
            except Exception:
                ok, ms, pinned = False, 999, True
            with self._lock:
                a.probing = False
                a.checking = False
                if a.ipv4 != ip:      # IP changed while probing; result is stale
                    a.next_probe = 0.0
                    return
                if ok:
                    a.hasInternet = True
                    a.latencyMs = ms
                    a.pin = pinned
                    a.probe_fail = 0
                    a.next_probe = time.monotonic() + PROBE_OK_INTERVAL
                else:
                    a.probe_fail += 1
                    # one blip on a healthy link is tolerated; a new/unhealthy link is offline right away
                    if a.probe_fail >= FAIL_THRESHOLD or not a.hasInternet:
                        a.hasInternet = False
                    a.next_probe = time.monotonic() + PROBE_RETRY_INTERVAL

        threading.Thread(target=run, daemon=True).start()

    def wait_for_probes(self, timeout: float = 4.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._lock:
                if not any(a.probing for a in self.adapters.values()):
                    return
            time.sleep(0.05)

    # -- discovery -------------------------------------------------------
    def refresh(self, force_probe: bool = False) -> None:
        raw_usable, skipped = _discover_raw()
        counters = _read_os_counters()
        now = time.monotonic()

        with self._lock:
            self.skipped = skipped
            seen_ids = set()
            for item in raw_usable:
                iface = item["iface"]
                aid = re.sub(r"[^a-zA-Z0-9_-]", "_", iface).lower()
                seen_ids.add(aid)
                ov = self.config.get_override(aid)
                rx, tx = counters.get(iface, (0, 0))
                ifindex = get_interface_index(iface)

                a = self.adapters.get(aid)
                if a is None:
                    atype = _classify_type(iface, item["ipv4"])
                    label_type = "Wi-Fi" if atype == "wifi" else "Ethernet" if atype == "ethernet" else "Mobile Tether"
                    if item["ipv4"].startswith("172.20.10."):
                        display_name = f"iPhone Tether ({iface})"
                    else:
                        display_name = iface if len(iface) > 10 else f"{label_type} ({iface})"
                    a = AdapterInfo(
                        id=aid,
                        name=display_name,
                        iface=iface,
                        type=atype,
                        color=PALETTE[len(self.adapters) % len(PALETTE)],
                        ipv4=item["ipv4"],
                        ipv6=item["ipv6"],
                        connected=True,
                        hasInternet=False,   # unverified until the first probe finishes
                        checking=True,
                        latencyMs=999,
                        enabled=ov.get("enabled", True),
                        capMbps=float(ov.get("capMbps", 0.0)),
                        maxDown=float(min(max(item.get("speed", 100), 25), 1000)),
                        maxUp=float(min(max(item.get("speed", 50) * 0.5, 10), 500)),
                        ifindex=ifindex,
                        last_rx=rx, last_tx=tx, last_ts=now,
                    )
                    self.adapters[aid] = a
                    self._start_probe(a)
                    continue

                # Known adapter
                came_back = a.gone_since > 0 or not a.connected
                ip_changed = a.ipv4 != item["ipv4"]
                a.gone_since = 0.0
                a.connected = True
                a.ipv4 = item["ipv4"]
                a.ipv6 = item["ipv6"]
                a.ifindex = ifindex
                a.enabled = ov.get("enabled", a.enabled)
                a.capMbps = float(ov.get("capMbps", a.capMbps))
                if came_back or ip_changed:
                    # re-plugged or got a new DHCP lease: re-verify straight away
                    a.hasInternet = False
                    a.checking = True
                    a.probe_fail = 0
                    a.next_probe = 0.0
                    a.last_ts = 0.0
                if a.last_ts > 0 and counters:
                    dt = max(0.1, now - a.last_ts)
                    d_rx = max(0, rx - a.last_rx)
                    d_tx = max(0, tx - a.last_tx)
                    a.down = (d_rx * 8.0) / (dt * 1_000_000.0)
                    a.up = (d_tx * 8.0) / (dt * 1_000_000.0)
                    a.dataTodayGb += (d_rx + d_tx) / 1_000_000_000.0
                a.last_rx, a.last_tx, a.last_ts = rx, tx, now
                if force_probe or now >= a.next_probe:
                    self._start_probe(a)

            # Adapters missing from discovery: ride out brief blips, then disconnect, then forget
            for aid in list(self.adapters.keys()):
                if aid in seen_ids:
                    continue
                a = self.adapters[aid]
                if a.gone_since == 0.0:
                    a.gone_since = now
                a.down = 0.0
                a.up = 0.0
                a.flows = 0
                gone_for = now - a.gone_since
                if gone_for >= GRACE_SECONDS:
                    a.connected = False
                if gone_for >= PRUNE_SECONDS:
                    del self.adapters[aid]

        if force_probe:
            self.wait_for_probes(4.0)

    def get_working(self) -> List[AdapterInfo]:
        with self._lock:
            return [a for a in self.adapters.values()
                    if a.connected and a.enabled and a.hasInternet and a.gone_since == 0.0]

    def list_all(self) -> List[AdapterInfo]:
        with self._lock:
            return list(self.adapters.values())
