import json
import os
import threading
from pathlib import Path
from typing import Any, Dict

CONFIG_DIR = Path.home() / ".netmerge"
CONFIG_FILE = CONFIG_DIR / "config.json"

DEFAULT_CONFIG: Dict[str, Any] = {
    "userPaused": False,
    "socksHost": "127.0.0.1",
    "socksPort": 1080,
    "uiPort": 17420,
    "settings": {
        "autoPause": True,
        "autoStart": False,
        "ipv6AllOnly": True,
        "strategy": "smart",
        "darkMode": False,
    },
    "vpn": {
        "enabled": False,
        "protocol": "wireguard",
        "profileName": "",
        "splitTunnel": True,
        "killSwitch": False,
        "autoConnect": False,
        "serverLabel": "Custom Config",
    },
    "originalMacs": {},      # iface_name -> original MAC address
    "identityHistory": [],   # recent IP/MAC change events
    "adapterOverrides": {},  # iface_id -> {"enabled": bool, "capMbps": float}
    "appRules": [
        {"id": "app-steam", "name": "Steam", "category": "Game Downloads", "mode": "merge", "icon": "gamepad-2", "todayGb": 0.0},
        {"id": "app-chrome", "name": "Chrome / Edge", "category": "Browsing & Downloads", "mode": "merge", "icon": "globe", "todayGb": 0.0},
        {"id": "app-drive", "name": "Google Drive", "category": "Cloud Sync", "mode": "fallback", "icon": "cloud-upload", "todayGb": 0.0},
        {"id": "app-qbit", "name": "qBittorrent", "category": "Torrents", "mode": "merge", "icon": "hard-drive-download", "todayGb": 0.0},
        {"id": "app-aria", "name": "aria2c / IDM", "category": "Download Manager", "mode": "merge", "icon": "download", "todayGb": 0.0},
    ],
}


class ConfigStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.data: Dict[str, Any] = self._load()

    def _load(self) -> Dict[str, Any]:
        try:
            if CONFIG_FILE.exists():
                loaded = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
                merged = json.loads(json.dumps(DEFAULT_CONFIG))
                for k, v in loaded.items():
                    if k in ("settings", "vpn") and isinstance(v, dict):
                        merged[k].update(v)
                    else:
                        merged[k] = v
                return merged
        except Exception:
            pass
        return json.loads(json.dumps(DEFAULT_CONFIG))

    def save(self) -> None:
        with self._lock:
            try:
                CONFIG_DIR.mkdir(parents=True, exist_ok=True)
                CONFIG_FILE.write_text(json.dumps(self.data, indent=2), encoding="utf-8")
            except Exception:
                pass

    def get_override(self, adapter_id: str) -> Dict[str, Any]:
        return self.data.get("adapterOverrides", {}).get(adapter_id, {})

    def set_override(self, adapter_id: str, **kwargs: Any) -> None:
        with self._lock:
            overrides = self.data.setdefault("adapterOverrides", {})
            entry = overrides.setdefault(adapter_id, {})
            entry.update(kwargs)
        self.save()

    def reset(self) -> None:
        with self._lock:
            orig_macs = self.data.get("originalMacs", {})
            self.data = json.loads(json.dumps(DEFAULT_CONFIG))
            self.data["originalMacs"] = orig_macs
        self.save()
