from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path


@dataclass
class Config:
    host: str = "127.0.0.1"
    port: int = 8765
    interface: str = "auto"
    satellite_ip: str | None = None
    satellite_label: str = "Satellite / Gateway"
    monitor_node: str = "Office"
    mesh_nodes: list[dict] = field(default_factory=lambda: [
        {"name": "Living room", "role": "Gateway", "ip": "gateway", "mac": None},
        {"name": "Bedroom", "role": "Satellite", "ip": None, "mac": None},
        {"name": "Office", "role": "Satellite", "ip": None, "mac": None},
    ])
    internet_probe: str = "1.1.1.1"
    probe_targets: list[dict] = field(default_factory=lambda: [
        {"id": "office", "name": "Office", "type": "local_satellite", "address": "mesh:Office", "enabled": True, "interval_seconds": 2, "timeout_seconds": 1.5, "warning_ms": 20, "critical_ms": 80},
        {"id": "living", "name": "Living room", "type": "mesh_gateway", "address": "gateway", "enabled": True, "interval_seconds": 2, "timeout_seconds": 1.5, "warning_ms": 30, "critical_ms": 100},
        {"id": "bedroom", "name": "Bedroom", "type": "local_satellite", "address": "mesh:Bedroom", "enabled": True, "interval_seconds": 2, "timeout_seconds": 1.5, "warning_ms": 20, "critical_ms": 80},
        {"id": "vodafone", "name": "Upstream router", "type": "router", "address": None, "enabled": False, "interval_seconds": 2, "timeout_seconds": 1.5, "warning_ms": 40, "critical_ms": 120},
        {"id": "cloudflare", "name": "Cloudflare", "type": "internet", "address": "1.1.1.1", "enabled": True, "interval_seconds": 2, "timeout_seconds": 1.5, "warning_ms": 100, "critical_ms": 250},
        {"id": "google", "name": "Google DNS", "type": "internet", "address": "8.8.8.8", "enabled": True, "interval_seconds": 2, "timeout_seconds": 1.5, "warning_ms": 100, "critical_ms": 250},
    ])
    active_configuration: dict = field(default_factory=lambda: {
        "id": "config-a", "name": "Current baseline",
        "description": "Wireless mesh topology",
        "connection_type": "wireless-mesh",
        "notes": "Ubuntu PC connected by Ethernet to Office satellite",
    })
    sample_interval_seconds: float = 2.0
    spike_minimum_mbps: float = 5.0
    spike_sigma: float = 3.0
    spike_ratio: float = 2.5
    spike_cooldown_seconds: float = 20.0
    retention_days: int = 14
    process_top_n: int = 12
    wifi_sensor_interface: str = "auto"
    rf_scan_interval_seconds: float = 120.0
    rf_bssid_mappings: list[dict] = field(default_factory=list)
    llm_enabled: bool = False
    llm_base_url: str = "http://127.0.0.1:11434"
    llm_model: str = "qwen3.5:4b"
    llm_timeout_seconds: float = 90.0


def load_config(path: Path) -> Config:
    path.parent.mkdir(parents=True, exist_ok=True)
    defaults = Config()
    if not path.exists():
        path.write_text(json.dumps(asdict(defaults), indent=2, ensure_ascii=False) + "\n")
        return defaults

    raw = json.loads(path.read_text())
    known = {key: value for key, value in raw.items() if hasattr(defaults, key)}
    config = Config(**known)
    merged = asdict(config)
    if any(key not in raw for key in merged):
        path.write_text(json.dumps({**raw, **merged}, indent=2, ensure_ascii=False) + "\n")
    return config
