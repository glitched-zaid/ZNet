"""Per-adapter speed test: latency, download and upload measured *through one specific connection*.

Every socket is pinned to the adapter being tested (same mechanism the SOCKS5 balancer uses), so the
numbers describe that link alone, not whichever connection the OS routing table happens to prefer.
Adapters are tested one at a time so the tests don't steal bandwidth from each other.
"""
import os
import socket
import ssl
import statistics
import threading
import time
from typing import Dict, List, Optional

from .adapters import AdapterInfo, AdapterManager, bind_to_adapter

HOST = "speed.cloudflare.com"
PORT = 443
USE_TLS = True            # (tests point this at a local plain-HTTP mock)
DOWN_PATH = "/__down?bytes=50000000"
UP_PATH = "/__up"

PING_COUNT = 6
DOWN_SECONDS = 7.0
UP_SECONDS = 6.0
WARMUP_SECONDS = 1.0       # TCP slow start is excluded from the final number
STREAMS = 4                # parallel connections, needed to fill fast links
UP_CHUNK = 1_000_000       # bytes per upload request


class _Cancelled(Exception):
    pass


class SpeedTester:
    def __init__(self, manager: AdapterManager) -> None:
        self.manager = manager
        self._lock = threading.Lock()
        self._cancel = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._payload = os.urandom(UP_CHUNK)
        self._server_ip: Optional[str] = None
        self.running = False
        self.queue: List[str] = []
        self.current: Optional[str] = None
        self.phase = ""
        self.live_mbps = 0.0
        self.progress = 0.0
        self.results: Dict[str, Dict] = {}

    # ------------------------------------------------------------------ public
    def get_state(self) -> Dict:
        with self._lock:
            return {
                "running": self.running,
                "current": self.current,
                "phase": self.phase,
                "liveMbps": round(self.live_mbps, 1),
                "progress": round(self.progress, 3),
                "queue": list(self.queue),
                "results": {k: dict(v) for k, v in self.results.items()},
            }

    def start(self, target: str) -> Dict:
        """target = adapter id, or 'all' for every connected adapter."""
        with self._lock:
            if self.running:
                return {"ok": False, "error": "A speed test is already running"}
        if target == "all":
            ids = [a.id for a in self.manager.list_all() if a.connected and a.enabled]
        else:
            a = self.manager.adapters.get(target)
            if not a:
                return {"ok": False, "error": "adapter not found"}
            ids = [target]
        if not ids:
            return {"ok": False, "error": "No connected adapters to test"}

        self._cancel.clear()
        with self._lock:
            self.running = True
            self.queue = list(ids)
            self.current = None
            self.phase = "starting"
            self.progress = 0.0
            self.live_mbps = 0.0
            for aid in ids:
                self.results[aid] = {"status": "queued"}
        self._thread = threading.Thread(target=self._run_queue, args=(ids,), daemon=True)
        self._thread.start()
        return {"ok": True}

    def cancel(self) -> None:
        self._cancel.set()

    # ------------------------------------------------------------------ queue
    def _run_queue(self, ids: List[str]) -> None:
        try:
            self._server_ip = self._resolve()
            for aid in ids:
                if self._cancel.is_set():
                    with self._lock:
                        self.results[aid] = {"status": "cancelled"}
                    continue
                self._test_one(aid)
        finally:
            with self._lock:
                self.running = False
                self.current = None
                self.phase = ""
                self.live_mbps = 0.0
                self.progress = 0.0
                self.queue = []

    def _resolve(self) -> Optional[str]:
        try:
            return socket.getaddrinfo(HOST, PORT, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
        except Exception:
            return None

    def _set(self, **kw) -> None:
        with self._lock:
            for k, v in kw.items():
                setattr(self, k, v)

    def _test_one(self, aid: str) -> None:
        a = self.manager.adapters.get(aid)
        with self._lock:
            self.current = aid
            if aid in self.queue:
                self.queue.remove(aid)
        if not a or not a.connected:
            with self._lock:
                self.results[aid] = {"status": "error", "error": "Adapter is not connected"}
            return

        res: Dict = {"status": "running", "ts": time.time()}
        with self._lock:
            self.results[aid] = dict(res)
        try:
            self._set(phase="latency", progress=0.0, live_mbps=0.0)
            lat, jitter = self._measure_latency(a)
            res.update(latencyMs=lat, jitterMs=jitter)
            self._publish(aid, res)

            self._set(phase="download", progress=0.0, live_mbps=0.0)
            res["downMbps"] = round(self._run_transfer(a, upload=False, seconds=DOWN_SECONDS), 2)
            self._publish(aid, res)

            self._set(phase="upload", progress=0.0, live_mbps=0.0)
            res["upMbps"] = round(self._run_transfer(a, upload=True, seconds=UP_SECONDS), 2)
            res["status"] = "done"
        except _Cancelled:
            res["status"] = "cancelled"
        except Exception as exc:
            res["status"] = "error"
            res["error"] = str(exc) or exc.__class__.__name__
        res["ts"] = time.time()
        self._publish(aid, res)

    def _publish(self, aid: str, res: Dict) -> None:
        with self._lock:
            self.results[aid] = dict(res)

    # ------------------------------------------------------------------ sockets
    def _open(self, a: AdapterInfo, timeout: float) -> socket.socket:
        """TCP connect pinned to the adapter, then TLS."""
        ip = self._server_ip or HOST
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw.settimeout(timeout)
        try:
            bind_to_adapter(raw, a.iface, a.ipv4, a.ifindex, a.pin)
            raw.connect((ip, PORT))
            if not USE_TLS:
                return raw
            try:
                return ssl.create_default_context().wrap_socket(raw, server_hostname=HOST)
            except ssl.SSLCertVerificationError:
                # Some Python installs (e.g. macOS python.org builds) lack CA certs. The speed test only moves
                # random bytes, so fall back to an unverified context rather than failing the whole test.
                raw.close()
                raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                raw.settimeout(timeout)
                bind_to_adapter(raw, a.iface, a.ipv4, a.ifindex, a.pin)
                raw.connect((ip, PORT))
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                return ctx.wrap_socket(raw, server_hostname=HOST)
        except Exception:
            try:
                raw.close()
            except Exception:
                pass
            raise

    def _measure_latency(self, a: AdapterInfo):
        ip = self._server_ip or HOST
        samples: List[float] = []
        last_err: Optional[Exception] = None
        for _ in range(PING_COUNT):
            if self._cancel.is_set():
                raise _Cancelled()
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(3.0)
            try:
                bind_to_adapter(s, a.iface, a.ipv4, a.ifindex, a.pin)
                t0 = time.monotonic()
                s.connect((ip, PORT))
                samples.append((time.monotonic() - t0) * 1000.0)
            except Exception as exc:
                last_err = exc
            finally:
                s.close()
            self._set(progress=len(samples) / PING_COUNT)
        if not samples:
            raise RuntimeError(f"Could not reach the test server through this connection ({last_err})")
        samples.sort()
        median = statistics.median(samples)
        jitter = statistics.pstdev(samples) if len(samples) > 1 else 0.0
        return max(1, int(round(median))), int(round(jitter))

    # ------------------------------------------------------------------ transfer
    def _run_transfer(self, a: AdapterInfo, upload: bool, seconds: float) -> float:
        counter = {"bytes": 0, "errors": 0, "ok_streams": 0}
        clock = threading.Lock()
        stop = threading.Event()
        deadline = time.monotonic() + seconds

        def add(n: int) -> None:
            with clock:
                counter["bytes"] += n

        def worker() -> None:
            try:
                while not stop.is_set() and time.monotonic() < deadline and not self._cancel.is_set():
                    s = self._open(a, 6.0)
                    with clock:
                        counter["ok_streams"] += 1
                    try:
                        if upload:
                            self._upload_loop(s, add, stop, deadline)
                        else:
                            self._download_once(s, add, stop, deadline)
                    finally:
                        try:
                            s.close()
                        except Exception:
                            pass
            except Exception:
                with clock:
                    counter["errors"] += 1

        threads = [threading.Thread(target=worker, daemon=True) for _ in range(STREAMS)]
        t_start = time.monotonic()
        for t in threads:
            t.start()

        warm_bytes: Optional[int] = None
        warm_time = t_start + WARMUP_SECONDS
        last_bytes, last_t = 0, t_start
        try:
            while time.monotonic() < deadline:
                if self._cancel.is_set():
                    raise _Cancelled()
                time.sleep(0.25)
                now = time.monotonic()
                with clock:
                    b = counter["bytes"]
                if warm_bytes is None and now >= warm_time:
                    warm_bytes = b
                    warm_time = now
                dt = max(0.001, now - last_t)
                self._set(live_mbps=((b - last_bytes) * 8.0) / (dt * 1_000_000.0),
                          progress=min(1.0, (now - t_start) / seconds))
                last_bytes, last_t = b, now
        finally:
            stop.set()

        end = time.monotonic()
        for t in threads:
            t.join(timeout=1.5)
        with clock:
            total = counter["bytes"]
            ok_streams = counter["ok_streams"]
        if ok_streams == 0 or total == 0:
            raise RuntimeError("No data could be transferred through this connection")
        if warm_bytes is None:
            warm_bytes, warm_time = 0, t_start
        span = max(0.5, end - warm_time)
        return ((total - warm_bytes) * 8.0) / (span * 1_000_000.0)

    def _download_once(self, s: ssl.SSLSocket, add, stop: threading.Event, deadline: float) -> None:
        req = (f"GET {DOWN_PATH} HTTP/1.1\r\nHost: {HOST}\r\nUser-Agent: NetMerge-SpeedTest\r\n"
               f"Accept: */*\r\nConnection: close\r\n\r\n").encode()
        s.sendall(req)
        s.settimeout(5.0)
        header = b""
        while b"\r\n\r\n" not in header:
            chunk = s.recv(16384)
            if not chunk:
                return
            header += chunk
            if len(header) > 65536:
                return
        head, _, body = header.partition(b"\r\n\r\n")
        if b" 200" not in head.split(b"\r\n", 1)[0]:
            raise RuntimeError("Test server rejected the request")
        add(len(body))
        while not stop.is_set() and time.monotonic() < deadline and not self._cancel.is_set():
            chunk = s.recv(262144)
            if not chunk:
                return
            add(len(chunk))

    def _upload_loop(self, s: ssl.SSLSocket, add, stop: threading.Event, deadline: float) -> None:
        # Keep-alive POSTs; bytes are only counted once the server has answered, so socket
        # buffering can't inflate the result.
        s.settimeout(8.0)
        req = (f"POST {UP_PATH} HTTP/1.1\r\nHost: {HOST}\r\nUser-Agent: NetMerge-SpeedTest\r\n"
               f"Content-Type: application/octet-stream\r\nContent-Length: {UP_CHUNK}\r\n\r\n").encode()
        while not stop.is_set() and time.monotonic() < deadline and not self._cancel.is_set():
            s.sendall(req + self._payload)
            resp = b""
            while b"\r\n\r\n" not in resp:
                chunk = s.recv(8192)
                if not chunk:
                    return
                resp += chunk
            head, _, rest = resp.partition(b"\r\n\r\n")
            if b" 200" not in head.split(b"\r\n", 1)[0]:
                raise RuntimeError("Test server rejected the upload")
            # drain the (tiny) response body so the next request starts clean
            clen = 0
            for line in head.split(b"\r\n")[1:]:
                if line.lower().startswith(b"content-length:"):
                    clen = int(line.split(b":", 1)[1].strip() or 0)
            remaining = clen - len(rest)
            while remaining > 0:
                chunk = s.recv(min(8192, remaining))
                if not chunk:
                    return
                remaining -= len(chunk)
            add(UP_CHUNK)
