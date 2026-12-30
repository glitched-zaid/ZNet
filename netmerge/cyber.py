"""Cybersecurity diagnostic & hardening toolkit for NetMerge."""
import concurrent.futures
import ipaddress
import os
import platform
import re
import socket
import ssl
import subprocess
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

try:
    import psutil  # type: ignore
    HAS_PSUTIL = True
except Exception:
    HAS_PSUTIL = False

DNS_PRESETS: List[Dict[str, str]] = [
    {"id": "cloudflare", "name": "Cloudflare (Fast & Private)", "primary": "1.1.1.1", "secondary": "1.0.0.1", "note": "No logging · DoH/DoT capable"},
    {"id": "quad9", "name": "Quad9 (Malware Blocking)", "primary": "9.9.9.9", "secondary": "149.112.112.112", "note": "Blocks known malicious domains"},
    {"id": "adguard", "name": "AdGuard (Ad & Tracker Block)", "primary": "94.140.14.14", "secondary": "94.140.15.15", "note": "Blocks ads, trackers & phishing"},
    {"id": "google", "name": "Google Public DNS", "primary": "8.8.8.8", "secondary": "8.8.4.4", "note": "Global anycast DNSSEC"},
    {"id": "opendns", "name": "OpenDNS (Cisco)", "primary": "208.67.222.222", "secondary": "208.67.220.220", "note": "Phishing protection"},
    {"id": "dhcp", "name": "Automatic (ISP / Router DHCP)", "primary": "", "secondary": "", "note": "Revert to default network DNS"},
]

COMMON_PORTS: Dict[int, str] = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
    110: "POP3", 135: "MSRPC", 139: "NetBIOS", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1723: "PPTP",
    3000: "Dev/Web", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 6379: "Redis", 8000: "HTTP-Alt", 8080: "HTTP-Proxy",
    8443: "HTTPS-Alt", 9000: "App/Sonar", 27017: "MongoDB",
}

OUI_VENDORS: Dict[str, str] = {
    "00:1A:2B": "Ayecom", "00:50:56": "VMware", "08:00:27": "VirtualBox",
    "B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi", "E4:5F:01": "Raspberry Pi",
    "00:0C:29": "VMware", "00:15:5D": "Microsoft Hyper-V", "00:1B:63": "Apple",
    "28:CF:E9": "Apple", "3C:22:FB": "Apple", "F0:18:98": "Apple",
    "A4:5E:60": "Apple", "D8:BB:C1": "Micro-Star/MSI", "00:E0:4C": "Realtek",
    "70:85:C2": "ASRock", "04:D4:C4": "ASUSTek", "18:31:BF": "ASUSTek",
    "50:EB:F6": "ASUSTek", "34:97:F6": "ASUSTek", "00:1E:C2": "Apple",
    "54:E1:AD": "Lenovo", "00:21:6A": "Intel", "3C:FD:FE": "Intel",
    "A0:36:9F": "Intel", "E8:B1:FC": "Intel", "8C:85:90": "Apple",
    "64:16:7F": "Cisco", "00:14:22": "Dell", "18:66:DA": "Dell",
    "B4:2E:99": "Giga-Byte", "D4:3D:7E": "MSI", "24:0A:C4": "Espressif (IoT)",
    "30:AE:A4": "Espressif (IoT)", "AC:67:B2": "Espressif (IoT)",
    "EC:08:6B": "TP-Link", "50:C7:BF": "TP-Link", "B0:BE:76": "TP-Link",
    "C0:56:27": "Belkin/Linksys", "20:AA:4B": "Cisco/Linksys",
    "9C:3D:CF": "Netgear", "A4:2B:8C": "Netgear", "74:DA:38": "Edimax",
    "00:17:88": "Philips Hue", "18:B4:30": "Nest", "44:07:0B": "Google",
    "F4:F5:D8": "Google", "3C:5A:B4": "Google", "FC:A1:83": "Amazon",
}

SEC_HEADERS = [
    ("Strict-Transport-Security", "HSTS", 20, "Enforces HTTPS connections."),
    ("Content-Security-Policy", "CSP", 25, "Mitigates XSS and injection attacks."),
    ("X-Frame-Options", "X-Frame-Options", 15, "Prevents clickjacking."),
    ("X-Content-Type-Options", "X-Content-Type-Options", 15, "Prevents MIME sniffing."),
    ("Referrer-Policy", "Referrer-Policy", 15, "Controls referrer leakage."),
    ("Permissions-Policy", "Permissions-Policy", 10, "Restricts browser APIs."),
]


def _run_cmd(cmd: List[str], timeout: int = 8) -> Tuple[int, str, str]:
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
    except Exception as exc:
        return 1, "", str(exc)


def lookup_vendor(mac: str) -> str:
    clean = mac.upper().replace("-", ":")
    parts = clean.split(":")
    if len(parts) < 3:
        return "Unknown"
    oui = ":".join(parts[:3])
    if oui in OUI_VENDORS:
        return OUI_VENDORS[oui]
    try:
        first_byte = int(parts[0], 16)
        if first_byte & 0x02:
            return "Locally Administered / Randomized"
    except ValueError:
        pass
    return "Unknown Vendor"


def get_dns_info() -> Dict[str, Any]:
    servers: List[str] = []
    system = platform.system()
    if system == "Windows":
        rc, out, _ = _run_cmd(["ipconfig", "/all"], timeout=5)
        if rc == 0:
            in_dns = False
            for line in out.splitlines():
                if re.search(r"DNS Servers", line, re.I):
                    in_dns = True
                    m = re.findall(r"\d+\.\d+\.\d+\.\d+", line)
                    servers.extend(m)
                elif in_dns:
                    stripped = line.strip()
                    if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", stripped):
                        servers.append(stripped)
                    else:
                        in_dns = False
    else:
        try:
            with open("/etc/resolv.conf", "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if line.startswith("nameserver"):
                        parts = line.split()
                        if len(parts) >= 2:
                            servers.append(parts[1])
        except Exception:
            pass
    # Deduplicate preserving order
    seen = set()
    uniq = []
    for s in servers:
        if s not in seen:
            seen.add(s)
            uniq.append(s)
    return {"servers": uniq, "presets": DNS_PRESETS, "platform": system}


def flush_dns() -> Dict[str, Any]:
    system = platform.system()
    if system == "Windows":
        rc, out, err = _run_cmd(["ipconfig", "/flushdns"], timeout=8)
        return {"ok": rc == 0, "message": out or "DNS cache flushed." if rc == 0 else (err or "Flush failed.")}
    if system == "Darwin":
        rc, _, err = _run_cmd(["dscacheutil", "-flushcache"], timeout=8)
        _run_cmd(["killall", "-HUP", "mDNSResponder"], timeout=5)
        return {"ok": rc == 0, "message": "DNS cache flushed." if rc == 0 else err}
    rc, _, err = _run_cmd(["resolvectl", "flush-caches"], timeout=8)
    if rc == 0:
        return {"ok": True, "message": "systemd-resolved DNS cache flushed."}
    return {"ok": False, "error": err or "Could not flush DNS cache (may require sudo or systemd-resolved)."}


def apply_dns_preset(iface: str, primary: str, secondary: str = "") -> Dict[str, Any]:
    system = platform.system()
    if system == "Windows":
        if not primary:
            cmd = ["netsh", "interface", "ip", "set", "dns", f"name={iface}", "dhcp"]
            manual = f'netsh interface ip set dns name="{iface}" dhcp'
        else:
            cmd = ["netsh", "interface", "ip", "set", "dns", f"name={iface}", "static", primary]
            manual = f'netsh interface ip set dns name="{iface}" static {primary}'
            if secondary:
                manual += f' && netsh interface ip add dns name="{iface}" {secondary} index=2'
        rc, _, err = _run_cmd(cmd, timeout=10)
        if rc == 0 and primary and secondary:
            _run_cmd(["netsh", "interface", "ip", "add", "dns", f"name={iface}", secondary, "index=2"], timeout=10)
        if rc == 0:
            flush_dns()
            return {"ok": True, "message": f"DNS updated on {iface} to {primary or 'DHCP Auto'}."}
        return {"ok": False, "error": err or "Administrator privileges required.", "manualCmd": manual}

    if system == "Darwin":
        cmd_str = f"sudo networksetup -setdnsservers Wi-Fi {primary or 'Empty'} {secondary}".strip()
        return {"ok": False, "error": "Run the command below with sudo to update macOS DNS.", "manualCmd": cmd_str}

    manual = f"sudo resolvectl dns {iface} {primary} {secondary}".strip() if primary else f"sudo resolvectl revert {iface}"
    return {"ok": False, "error": "Run the command below with sudo to update Linux DNS.", "manualCmd": manual}


def get_active_connections(limit: int = 200) -> Dict[str, Any]:
    rows: List[Dict[str, Any]] = []
    if HAS_PSUTIL:
        proc_names: Dict[int, str] = {}
        try:
            for c in psutil.net_connections(kind="inet"):
                if len(rows) >= limit:
                    break
                proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
                laddr = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else ""
                raddr = f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "—"
                status = c.status or ("OPEN" if proto == "UDP" else "")
                pid = c.pid or 0
                pname = ""
                if pid:
                    if pid not in proc_names:
                        try:
                            proc_names[pid] = psutil.Process(pid).name()
                        except Exception:
                            proc_names[pid] = ""
                    pname = proc_names[pid]
                rows.append({
                    "proto": proto,
                    "local": laddr,
                    "remote": raddr,
                    "status": status,
                    "pid": pid or "—",
                    "process": pname or "System",
                })
            # Sort LISTEN first, then ESTABLISHED
            order = {"LISTEN": 0, "ESTABLISHED": 1, "SYN_SENT": 2, "TIME_WAIT": 3}
            rows.sort(key=lambda r: (order.get(r["status"], 4), r["proto"], r["local"]))
            return {"ok": True, "source": "psutil", "connections": rows}
        except Exception:
            pass

    # Fallback: ss or netstat
    cmd = ["netstat", "-ano"] if platform.system() == "Windows" else ["ss", "-tuna"]
    rc, out, _ = _run_cmd(cmd, timeout=5)
    if rc == 0 and out:
        for line in out.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 4:
                continue
            if platform.system() == "Windows":
                proto = parts[0]
                local = parts[1]
                remote = parts[2]
                status = parts[3] if proto == "TCP" and len(parts) > 4 else ""
                pid = parts[-1] if parts[-1].isdigit() else "—"
                rows.append({"proto": proto, "local": local, "remote": remote, "status": status, "pid": pid, "process": "—"})
            else:
                proto = parts[0].upper()
                status = parts[1]
                local = parts[4] if len(parts) > 4 else ""
                remote = parts[5] if len(parts) > 5 else "—"
                rows.append({"proto": proto, "local": local, "remote": remote, "status": status, "pid": "—", "process": "—"})
            if len(rows) >= limit:
                break
        return {"ok": True, "source": cmd[0], "connections": rows}
    return {"ok": False, "connections": [], "error": "Could not enumerate sockets (install psutil for full process details)."}


def get_arp_table() -> Dict[str, Any]:
    hosts: List[Dict[str, Any]] = []
    system = platform.system()
    if system == "Linux":
        rc, out, _ = _run_cmd(["ip", "neigh", "show"], timeout=5)
        if rc == 0 and out:
            for line in out.splitlines():
                m_ip = re.match(r"^(\d+\.\d+\.\d+\.\d+)\s+", line)
                m_mac = re.search(r"lladdr\s+([0-9a-fA-F:]{17})", line)
                m_dev = re.search(r"dev\s+(\S+)", line)
                if m_ip and m_mac:
                    mac = m_mac.group(1).upper()
                    hosts.append({
                        "ip": m_ip.group(1),
                        "mac": mac,
                        "vendor": lookup_vendor(mac),
                        "iface": m_dev.group(1) if m_dev else "",
                        "state": line.split()[-1] if line.split() else "REACHABLE",
                    })
            return {"ok": True, "hosts": hosts}

    rc, out, _ = _run_cmd(["arp", "-a"], timeout=5)
    if rc == 0 and out:
        for line in out.splitlines():
            m_ip = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
            m_mac = re.search(r"([0-9a-fA-F]{2}(?:[:\-][0-9a-fA-F]{2}){5})", line)
            if m_ip and m_mac:
                ip = m_ip.group(1)
                mac = m_mac.group(1).upper().replace("-", ":")
                if mac in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00"):
                    continue
                hosts.append({
                    "ip": ip,
                    "mac": mac,
                    "vendor": lookup_vendor(mac),
                    "iface": "",
                    "state": "dynamic" if "dynamic" in line.lower() else "seen",
                })
    return {"ok": True, "hosts": hosts}


def parse_ports(spec: str) -> List[int]:
    ports: List[int] = []
    for chunk in (spec or "").split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            a_s, b_s = chunk.split("-", 1)
            if a_s.strip().isdigit() and b_s.strip().isdigit():
                a, b = int(a_s), int(b_s)
                if a > b:
                    a, b = b, a
                ports.extend(range(max(1, a), min(65535, b) + 1))
        elif chunk.isdigit():
            p = int(chunk)
            if 1 <= p <= 65535:
                ports.append(p)
    # Deduplicate and cap at 256 ports for snappy safety
    return sorted(set(ports))[:256]


def scan_ports(target: str, port_spec: str = "", timeout: float = 0.55) -> Dict[str, Any]:
    target = (target or "127.0.0.1").strip()
    try:
        resolved = socket.gethostbyname(target)
    except Exception as exc:
        return {"ok": False, "error": f"Could not resolve host '{target}': {exc}"}

    ports = parse_ports(port_spec) if port_spec.strip() else sorted(COMMON_PORTS.keys())
    if not ports:
        return {"ok": False, "error": "No valid ports specified (use e.g. 22,80,443 or 1-100)."}

    def probe(port: int) -> Optional[Dict[str, Any]]:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        t0 = time.monotonic()
        try:
            err = s.connect_ex((resolved, port))
            ms = max(1, int((time.monotonic() - t0) * 1000))
            if err == 0:
                return {"port": port, "service": COMMON_PORTS.get(port, "unknown"), "state": "OPEN", "latencyMs": ms}
        except Exception:
            pass
        finally:
            try:
                s.close()
            except Exception:
                pass
        return None

    open_ports: List[Dict[str, Any]] = []
    t_start = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(32, max(1, len(ports)))) as ex:
        for res in ex.map(probe, ports):
            if res:
                open_ports.append(res)
    elapsed_ms = int((time.monotonic() - t_start) * 1000)
    return {
        "ok": True,
        "target": target,
        "resolvedIp": resolved,
        "scannedCount": len(ports),
        "elapsedMs": elapsed_ms,
        "openPorts": sorted(open_ports, key=lambda x: x["port"]),
    }


def inspect_tls_and_headers(raw_url: str) -> Dict[str, Any]:
    url = (raw_url or "").strip()
    if not url:
        return {"ok": False, "error": "Enter a domain or URL to inspect."}
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    parsed = urlparse(url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if not host:
        return {"ok": False, "error": "Invalid URL or hostname."}

    out: Dict[str, Any] = {
        "ok": True,
        "url": url,
        "host": host,
        "port": port,
        "tls": None,
        "headers": [],
        "serverBanner": "",
        "poweredBy": "",
        "statusCode": None,
        "score": 0,
        "grade": "F",
    }

    # 1. TLS certificate info
    if parsed.scheme == "https" or port == 443:
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=5) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    not_after = cert.get("notAfter", "")
                    days_left = None
                    if not_after:
                        try:
                            exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                            days_left = (exp_dt - datetime.now(timezone.utc)).days
                        except Exception:
                            pass
                    subject = dict(x[0] for x in cert.get("subject", ()))
                    issuer = dict(x[0] for x in cert.get("issuer", ()))
                    out["tls"] = {
                        "valid": True,
                        "protocol": ssock.version() or "",
                        "cipher": cipher[0] if cipher else "",
                        "subject": subject.get("commonName", host),
                        "issuer": issuer.get("organizationName") or issuer.get("commonName", ""),
                        "expires": not_after,
                        "daysLeft": days_left,
                    }
        except Exception as exc:
            out["tls"] = {"valid": False, "error": str(exc)}

    # 2. HTTP security headers
    score = 0
    resp_headers: Dict[str, str] = {}
    try:
        req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "NetMerge-CyberAudit/2.0"})
        try:
            with urllib.request.urlopen(req, timeout=6) as resp:
                out["statusCode"] = resp.status
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
        except urllib.error.HTTPError as he:
            out["statusCode"] = he.code
            resp_headers = {k.lower(): v for k, v in he.headers.items()}
        except Exception:
            req = urllib.request.Request(url, method="GET", headers={"User-Agent": "NetMerge-CyberAudit/2.0"})
            with urllib.request.urlopen(req, timeout=6) as resp:
                out["statusCode"] = resp.status
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
    except Exception as exc:
        out["headerError"] = str(exc)

    out["serverBanner"] = resp_headers.get("server", "")
    out["poweredBy"] = resp_headers.get("x-powered-by", "")

    for key, label, weight, desc in SEC_HEADERS:
        val = resp_headers.get(key.lower(), "")
        present = bool(val)
        if present:
            score += weight
        out["headers"].append({
            "name": label,
            "present": present,
            "value": val[:140] if val else "",
            "weight": weight,
            "description": desc,
        })

    out["score"] = score
    out["grade"] = "A" if score >= 85 else "B" if score >= 70 else "C" if score >= 50 else "D" if score >= 30 else "F"
    return out
