"""Real multi-interface SOCKS5 proxy load balancer (binds outbound sockets to each adapter IP)."""
import select
import socket
import struct
import threading
import time
from typing import Dict, Optional

from .adapters import AdapterInfo, AdapterManager, bind_to_adapter


class TokenBucket:
    """Thread-safe speed limiter in Mbit/s."""
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._tokens = 0.0
        self._last = time.monotonic()

    def consume(self, nbytes: int, cap_mbps: float) -> None:
        if cap_mbps <= 0:
            return
        rate_bps = (cap_mbps * 1_000_000.0) / 8.0
        with self._lock:
            now = time.monotonic()
            elapsed = now - self._last
            self._last = now
            self._tokens = min(rate_bps, self._tokens + elapsed * rate_bps)
            if self._tokens >= nbytes:
                self._tokens -= nbytes
                return
            deficit = nbytes - self._tokens
            self._tokens = 0.0
            sleep_for = min(0.5, deficit / rate_bps)
        if sleep_for > 0:
            time.sleep(sleep_for)


class MultiInterfaceSocks5:
    def __init__(self, host: str, port: int, manager: AdapterManager, config_store) -> None:
        self.host = host
        self.port = port
        self.manager = manager
        self.config = config_store
        self._running = False
        self._server: Optional[socket.socket] = None
        self._rr_index = 0
        self._lock = threading.Lock()
        self._buckets: Dict[str, TokenBucket] = {}
        self.flow_counts: Dict[str, int] = {}

    def _get_bucket(self, aid: str) -> TokenBucket:
        with self._lock:
            if aid not in self._buckets:
                self._buckets[aid] = TokenBucket()
            return self._buckets[aid]

    def _choose_adapter(self, exclude=()) -> Optional[AdapterInfo]:
        working = [a for a in self.manager.get_working() if a.id not in exclude]
        if not working:
            return None
        user_paused = self.config.data.get("userPaused", False)
        auto_pause = self.config.data.get("settings", {}).get("autoPause", True)
        if user_paused or (auto_pause and len(working) < 2):
            return working[0]

        strategy = self.config.data.get("settings", {}).get("strategy", "smart")
        with self._lock:
            if strategy == "latency":
                return sorted(working, key=lambda a: (a.latencyMs, self.flow_counts.get(a.id, 0)))[0]
            if strategy == "roundrobin":
                choice = working[self._rr_index % len(working)]
                self._rr_index += 1
                return choice
            # Smart weighted: pick link with lowest (active_flows / effective_weight)
            def score(a: AdapterInfo) -> float:
                weight = a.capMbps if a.capMbps > 0 else max(a.maxDown, 25.0)
                return (self.flow_counts.get(a.id, 0) + 0.5) / weight
            return min(working, key=score)

    def start(self) -> bool:
        try:
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind((self.host, self.port))
            srv.listen(128)
            srv.settimeout(1.0)
            self._server = srv
            self._running = True
            t = threading.Thread(target=self._accept_loop, daemon=True)
            t.start()
            return True
        except Exception as exc:
            print(f"[NetMerge] Could not start SOCKS5 proxy on {self.host}:{self.port}: {exc}")
            return False

    def stop(self) -> None:
        self._running = False
        if self._server:
            try:
                self._server.close()
            except Exception:
                pass

    def _accept_loop(self) -> None:
        while self._running and self._server:
            try:
                client, _ = self._server.accept()
            except socket.timeout:
                continue
            except Exception:
                break
            threading.Thread(target=self._handle_client, args=(client,), daemon=True).start()

    def _recv_exact(self, sock: socket.socket, n: int) -> Optional[bytes]:
        buf = bytearray()
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf)

    def _handle_client(self, client: socket.socket) -> None:
        upstream: Optional[socket.socket] = None
        chosen: Optional[AdapterInfo] = None
        try:
            client.settimeout(15.0)
            # SOCKS5 greeting
            hdr = self._recv_exact(client, 2)
            if not hdr or hdr[0] != 5:
                return
            nmethods = hdr[1]
            self._recv_exact(client, nmethods)
            client.sendall(b"\x05\x00")  # No auth

            # SOCKS5 request
            req = self._recv_exact(client, 4)
            if not req or req[0] != 5 or req[1] != 1:
                client.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                return

            atyp = req[3]
            if atyp == 1:  # IPv4
                raw_ip = self._recv_exact(client, 4)
                if not raw_ip:
                    return
                dest_host = socket.inet_ntoa(raw_ip)
            elif atyp == 3:  # Domain
                dlen_b = self._recv_exact(client, 1)
                if not dlen_b:
                    return
                domain_b = self._recv_exact(client, dlen_b[0])
                if not domain_b:
                    return
                dest_host = domain_b.decode("utf-8", errors="ignore")
            elif atyp == 4:  # IPv6
                raw_v6 = self._recv_exact(client, 16)
                if not raw_v6:
                    return
                dest_host = socket.inet_ntop(socket.AF_INET6, raw_v6)
            else:
                return

            port_b = self._recv_exact(client, 2)
            if not port_b:
                return
            dest_port = struct.unpack("!H", port_b)[0]

            if ":" in dest_host:
                # IPv6 literal: our links are bound by IPv4 address. "Address type not supported" makes
                # clients retry over IPv4 immediately.
                client.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                return

            # Try the preferred link first; if it can't connect (flaky tether, link just dropped),
            # fall back to the other working links instead of failing the app's request.
            tried = set()
            while True:
                chosen = self._choose_adapter(exclude=tried)
                if not chosen:
                    client.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00" if not tried
                                   else b"\x05\x04\x00\x01\x00\x00\x00\x00\x00\x00")
                    return
                tried.add(chosen.id)
                upstream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                upstream.settimeout(8.0 if len(self.manager.get_working()) > 1 else 12.0)
                try:
                    bind_to_adapter(upstream, chosen.iface, chosen.ipv4, chosen.ifindex, chosen.pin)
                    upstream.connect((dest_host, dest_port))
                    break
                except Exception:
                    try:
                        upstream.close()
                    except Exception:
                        pass
                    upstream = None
                    chosen.next_probe = 0.0   # re-check this link's health right away
                    chosen = None
            client.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")

            with self._lock:
                self.flow_counts[chosen.id] = self.flow_counts.get(chosen.id, 0) + 1
                chosen.flows = self.flow_counts[chosen.id]

            bucket = self._get_bucket(chosen.id)
            client.settimeout(None)
            upstream.settimeout(None)
            socks = [client, upstream]
            while self._running:
                r, _, _ = select.select(socks, [], [], 300.0)
                if not r:
                    break
                for s in r:
                    data = s.recv(32768)
                    if not data:
                        return
                    if chosen.capMbps > 0:
                        bucket.consume(len(data), chosen.capMbps)
                    dst = upstream if s is client else client
                    dst.sendall(data)
        except Exception:
            try:
                client.sendall(b"\x05\x04\x00\x01\x00\x00\x00\x00\x00\x00")
            except Exception:
                pass
        finally:
            if chosen:
                with self._lock:
                    self.flow_counts[chosen.id] = max(0, self.flow_counts.get(chosen.id, 1) - 1)
                    chosen.flows = self.flow_counts[chosen.id]
            for s in (upstream, client):
                if s:
                    try:
                        s.close()
                    except Exception:
                        pass
