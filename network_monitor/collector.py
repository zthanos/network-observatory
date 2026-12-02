from __future__ import annotations

import json
import math
import os
import random
import re
import shutil
import statistics
import subprocess
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from .config import Config
from .db import Database
from .discovery import active_arp_candidates, satellite_candidates
from .incidents import IncidentTracker
from .probes import probe_all, resolve_targets
from .privacy import sanitize_application_name
from .rf import scan_wifi, signal_quality, update_sensor_state


def discover_route() -> tuple[str | None, str | None]:
    try:
        output = subprocess.check_output(
            ["ip", "-j", "route", "show", "default"], text=True, timeout=3,
            stderr=subprocess.DEVNULL,
        )
        routes = json.loads(output)
        if routes:
            return routes[0].get("dev"), routes[0].get("gateway")
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError, IndexError):
        pass
    return None, None


def parse_nethogs_line(line: str) -> dict[str, Any] | None:
    match = re.match(r"^(.+?)\s+([0-9]+(?:\.[0-9]+)?)\s+([0-9]+(?:\.[0-9]+)?)$", line.strip())
    if not match or line.startswith(("Refreshing:", "unknown connection")):
        return None
    identity, sent, received = match.groups()
    identity_match = re.match(r"^(.*)/(\d+)/(\d+)$", identity)
    pid = int(identity_match.group(2)) if identity_match else None
    program = identity_match.group(1) if identity_match else identity
    # NetHogs may include the full command line. Persist only the executable
    # basename; arguments can contain tokens, URLs, paths or account data.
    name = sanitize_application_name(program)
    return {"name": name, "pid": pid, "tx_kbps": float(sent), "rx_kbps": float(received)}


class NethogsReader:
    def __init__(self, interface: str, interval: float):
        self.interface = interface
        self.interval = max(1.0, interval)
        self.latest: list[dict[str, Any]] = []
        self.available = bool(shutil.which("nethogs")) and os.geteuid() == 0
        self.error: str | None = None
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if not self.available:
            self.error = "Το NetHogs χρειάζεται εγκατάσταση και εκτέλεση με sudo."
            return
        self._thread = threading.Thread(target=self._run, daemon=True, name="nethogs")
        self._thread.start()

    def _run(self) -> None:
        # View mode 0 reports the last interval as kB/s. Total-MB modes cannot
        # attribute a short spike to the process active at that exact moment.
        command = ["nethogs", "-t", "-v", "0", "-d", str(self.interval), self.interface]
        current: list[dict[str, Any]] = []
        try:
            process = subprocess.Popen(
                command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1,
            )
            assert process.stdout is not None
            for raw in process.stdout:
                if self._stop.is_set():
                    process.terminate()
                    break
                line = raw.strip()
                if line.startswith("Refreshing:"):
                    if current:
                        with self._lock:
                            self.latest = current
                    current = []
                    continue
                parsed = parse_nethogs_line(line)
                if parsed:
                    current.append(parsed)
            if process.returncode not in (None, 0, -15):
                self.error = f"Το NetHogs τερμάτισε με κωδικό {process.returncode}."
        except OSError as exc:
            self.error = str(exc)

    def snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(item) for item in self.latest]

    def stop(self) -> None:
        self._stop.set()


class SpikeDetector:
    def __init__(self, config: Config):
        self.config = config
        self.window: deque[float] = deque(maxlen=60)
        self.last_event = 0.0

    def observe(self, ts: float, total_mbps: float) -> tuple[bool, float]:
        if len(self.window) >= 8:
            mean = statistics.fmean(self.window)
            sigma = statistics.pstdev(self.window)
            adaptive = mean + self.config.spike_sigma * sigma
            ratio_limit = max(mean * self.config.spike_ratio, self.config.spike_minimum_mbps)
            # A perfectly flat baseline has sigma=0; the 35% floor prevents an
            # ordinary equal-valued sample from being classified as a spike.
            threshold = max(
                self.config.spike_minimum_mbps,
                mean * 1.35,
                min(adaptive, ratio_limit),
            )
            is_spike = total_mbps >= threshold and ts - self.last_event >= self.config.spike_cooldown_seconds
        else:
            threshold = self.config.spike_minimum_mbps
            is_spike = False
        self.window.append(total_mbps)
        if is_spike:
            self.last_event = ts
        return is_spike, threshold


def ping_once(target: str | None) -> tuple[bool, float | None]:
    if not target:
        return False, None
    try:
        result = subprocess.run(
            ["ping", "-n", "-c", "1", "-W", "1", target], capture_output=True,
            text=True, timeout=2.5,
        )
        match = re.search(r"time[=<]([0-9.]+)\s*ms", result.stdout)
        return result.returncode == 0, float(match.group(1)) if match else None
    except (OSError, subprocess.SubprocessError):
        return False, None


def interface_bytes(interface: str) -> tuple[int, int]:
    base = Path("/sys/class/net") / interface / "statistics"
    return int((base / "rx_bytes").read_text()), int((base / "tx_bytes").read_text())


def neighbor_ips() -> dict[str, str]:
    """Return known MAC->IPv4 mappings without actively scanning the LAN."""
    found: dict[str, str] = {}
    try:
        lines = Path("/proc/net/arp").read_text().splitlines()[1:]
        for line in lines:
            fields = line.split()
            if len(fields) >= 4 and fields[3] != "00:00:00:00:00:00":
                found[fields[3].lower()] = fields[0]
    except OSError:
        pass
    try:
        output = subprocess.check_output(
            ["ip", "-j", "neigh", "show"], text=True, timeout=3,
            stderr=subprocess.DEVNULL,
        )
        for entry in json.loads(output):
            mac, ip = entry.get("lladdr"), entry.get("dst")
            if mac and ip:
                found[mac.lower()] = ip
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        pass
    return found


def resolve_mesh_nodes(
    config: Config, gateway: str | None, neighbors: dict[str, str] | None = None
) -> list[dict[str, Any]]:
    nodes = []
    neighbors = neighbors or {}
    configured = config.mesh_nodes or [
        {"name": config.satellite_label, "role": "Gateway", "ip": config.satellite_ip or "gateway"}
    ]
    for index, raw in enumerate(configured):
        role = str(raw.get("role") or ("Gateway" if index == 0 else "Satellite"))
        configured_ip = raw.get("ip")
        mac = str(raw.get("mac") or "").lower() or None
        arp_mac = str(raw.get("arp_mac") or "").lower() or None
        # Neighbor-table matches are candidates, not verified management IPs.
        # Only an explicit IP (or the default gateway alias) becomes a probe target.
        ip = gateway if configured_ip == "gateway" else configured_ip
        nodes.append({
            "name": str(raw.get("name") or role),
            "role": role,
            "ip": ip,
            "mac": mac,
            "arp_mac": arp_mac,
            "configured": bool(ip),
        })
    return nodes


class Collector:
    def __init__(self, config: Config, db: Database, demo: bool = False):
        self.config = config
        self.db = db
        detected_interface, gateway = discover_route()
        self.interface = detected_interface if config.interface == "auto" else config.interface
        self.interface = self.interface or "lo"
        self.gateway = gateway
        self.satellite_ip = config.satellite_ip or gateway
        self.mesh_nodes = resolve_mesh_nodes(config, gateway, neighbor_ips())
        self.discovery_candidates = satellite_candidates(config.mesh_nodes, neighbor_ips())
        self.probe_targets = resolve_targets(config.probe_targets, gateway, self.mesh_nodes)
        self.db.sync_targets(self.probe_targets)
        self.configuration_id = self.db.ensure_configuration(config.active_configuration)
        self.incident_tracker = IncidentTracker(db, self.configuration_id)
        self.demo = demo
        self.nethogs = NethogsReader(self.interface, config.sample_interval_seconds)
        self.detector = SpikeDetector(config)
        self.latest: dict[str, Any] = {}
        self.rf_sensor: dict[str, Any] = self._demo_rf_sensor() if demo else {
            "available": False, "status": "waiting", "interface": config.wifi_sensor_interface,
            "readings": [], "error": "Αναμονή πρώτης παθητικής σάρωσης…",
            "scan_mode": "passive", "noise_available": False,
            "expected_radios": config.rf_bssid_mappings, "last_successful_scan": None,
            "consecutive_failures": 0, "stale": False, "missing_bssids": [],
        }
        self._rf_last_readings: list[dict[str, Any]] = list(self.rf_sensor.get("readings", []))
        self._rf_last_success: float | None = self.rf_sensor.get("last_successful_scan")
        self._rf_consecutive_failures = 0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True, name="collector")
        self._rf_thread = threading.Thread(target=self._run_rf_sensor, daemon=True, name="rf-sensor")

    def start(self) -> None:
        if not self.demo:
            self.nethogs.start()
            self._rf_thread.start()
        else:
            self.db.add_rf_scan(self.rf_sensor)
            self.db.add_rf_samples(
                self.rf_sensor["scanned_at"], self.config.wifi_sensor_interface,
                self.rf_sensor["readings"], self.rf_sensor["scan_mode"], self.rf_sensor,
            )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self.nethogs.stop()

    def status(self) -> dict[str, Any]:
        with self._lock:
            data = dict(self.latest)
        data.update({
            "interface": self.interface,
            "gateway": self.gateway,
            "satellite_ip": self.satellite_ip,
            "satellite_label": self.config.satellite_label,
            "mesh_nodes": data.get("mesh_nodes", self.mesh_nodes),
            "monitor_node": self.config.monitor_node,
            "probe_targets": data.get("probe_targets", []),
            "fault_assessment": data.get("fault_assessment"),
            "configuration": self.config.active_configuration,
            "discovery_candidates": data.get("discovery_candidates", self.discovery_candidates),
            "process_attribution": self.demo or self.nethogs.available,
            "collector_warning": None if self.demo else self.nethogs.error,
            "rf_sensor": self.rf_sensor,
            "demo": self.demo,
        })
        return data

    def _demo_rf_sensor(self) -> dict[str, Any]:
        now = time.time()
        rows = [
            ("Office", "02:aa:bb:cc:20:31", "example_mesh_5G", "5 GHz", -38.0, "configured", "client"),
            ("Office", "02:aa:bb:cc:20:32", "example_mesh", "2.4 GHz", -34.0, "configured", "client"),
            ("Bedroom", "02:aa:bb:cc:30:41", "example_mesh_5G", "5 GHz", -57.0, "configured", "client"),
            ("Bedroom", "02:aa:bb:cc:30:42", "example_mesh", "2.4 GHz", -56.0, "configured", "client"),
            ("Living room", "02:aa:bb:cc:10:21", "example_mesh_5G", "5 GHz", -82.0, "configured", "client"),
            ("Living room", "02:aa:bb:cc:10:22", "example_mesh", "2.4 GHz", -70.0, "configured", "client"),
            ("Living room", "12:aa:bb:cc:10:21", None, "5 GHz", -80.0, "inferred", "unknown"),
        ]
        readings = [{"node_name": name, "bssid": bssid, "ssid": ssid, "hidden": not ssid,
                     "band": band, "frequency_mhz": 5240 if band == "5 GHz" else 2437,
                     "channel": 48 if band == "5 GHz" else 6,
                     "channel_width_mhz": 80 if band == "5 GHz" else 20, "signal_dbm": signal,
                     "quality": signal_quality(signal),
                     "noise_dbm": None, "snr_db": None, "noise_available": False,
                     "mapping_status": mapping_status, "network_role": network_role,
                     "association": "explicit_bssid_mapping" if mapping_status == "configured" else "derived_radio_bssid"}
                    for name, bssid, ssid, band, signal, mapping_status, network_role in rows]
        before = {"associated": False, "default_route_interface": self.interface}
        return {"available": True, "status": "success", "interface": self.config.wifi_sensor_interface,
                "started_at": now - 3.2, "completed_at": now, "scanned_at": now,
                "duration_ms": 3200, "scan_mode": "passive", "noise_available": False,
                "error": None, "readings": readings, "expected_radios": self.config.rf_bssid_mappings,
                "last_successful_scan": now, "consecutive_failures": 0, "stale": False,
                "missing_bssids": [], "network_state_before": before,
                "network_state_after": before, "network_state_preserved": True}

    def _run_rf_sensor(self) -> None:
        interval = max(30.0, float(self.config.rf_scan_interval_seconds))
        while not self._stop.is_set():
            with self._lock:
                self.rf_sensor = {**self.rf_sensor, "status": "scanning", "error": None}
            result = scan_wifi(
                self.config.wifi_sensor_interface, self.mesh_nodes, self.config.rf_bssid_mappings
            )
            self.db.add_rf_scan(result)
            result, self._rf_last_readings, self._rf_last_success, self._rf_consecutive_failures = update_sensor_state(
                result, self._rf_last_readings, self._rf_last_success,
                self._rf_consecutive_failures, self.config.rf_bssid_mappings, interval,
            )
            with self._lock:
                self.rf_sensor = result
            if result.get("status") == "success":
                self.db.add_rf_samples(
                    result["scanned_at"], self.config.wifi_sensor_interface,
                    self._rf_last_readings, result.get("scan_mode", "passive"), result,
                )
            self._stop.wait(interval)

    def discover_satellites(self, active: bool = False) -> dict[str, Any]:
        passive = satellite_candidates(self.config.mesh_nodes, neighbor_ips())
        result = {"available": True, "message": "Candidates από το local neighbor table.",
                  "candidates": passive}
        if active:
            result = active_arp_candidates(self.interface, self.config.mesh_nodes)
            by_mac = {item["mac"]: item for item in passive}
            independently_scanned = result.get("method") == "arp_scan"
            for item in result["candidates"]:
                previous = by_mac.get(item["mac"])
                if independently_scanned and previous and previous["candidate_ip"] == item["candidate_ip"]:
                    item["verified"] = True
                    item["verification"] = "neighbor_table+arp_scan"
                by_mac[item["mac"]] = item
            result["candidates"] = list(by_mac.values())
        self.discovery_candidates = result["candidates"]
        return result

    def _demo_values(self, elapsed: float) -> tuple[float, float, list[dict[str, Any]]]:
        wave = 7 + 4 * math.sin(elapsed / 11) + random.random() * 1.5
        spike = 38 if int(elapsed) % 47 in (0, 1, 2) else 0
        rx, tx = max(0.1, wave + spike), max(0.05, wave * 0.16)
        processes = [
            {"name": "firefox", "pid": 2410, "rx_kbps": rx * 82, "tx_kbps": tx * 48},
            {"name": "syncthing", "pid": 3190, "rx_kbps": rx * 27, "tx_kbps": tx * 61},
            {"name": "system", "pid": 1, "rx_kbps": rx * 7, "tx_kbps": tx * 11},
        ]
        return rx, tx, processes

    def _probe_mesh(self) -> tuple[list[dict[str, Any]], bool, float | None, bool, float | None]:
        self.mesh_nodes = resolve_mesh_nodes(self.config, self.gateway, neighbor_ips())
        targets = [node["ip"] for node in self.mesh_nodes] + [self.config.internet_probe]
        with ThreadPoolExecutor(max_workers=max(1, len(targets))) as pool:
            results = list(pool.map(ping_once, targets))
        measured = []
        for node, (ok, latency) in zip(self.mesh_nodes, results[:-1]):
            measured.append({**node, "ok": ok, "latency_ms": latency})
        primary_index = next(
            (i for i, node in enumerate(measured) if node["role"].lower() == "gateway"), 0
        )
        primary = measured[primary_index] if measured else {"ok": False, "latency_ms": None}
        internet_ok, internet_ms = results[-1]
        return measured, primary["ok"], primary["latency_ms"], internet_ok, internet_ms

    def _run(self) -> None:
        previous: tuple[float, int, int] | None = None
        started = time.monotonic()
        prune_at = 0.0
        while not self._stop.is_set():
            cycle_start = time.monotonic()
            ts = time.time()
            if self.demo:
                rx_mbps, tx_mbps, processes = self._demo_values(time.monotonic() - started)
                gateway_ok, gateway_ms = True, 3.5 + random.random() * 2
                internet_ok, internet_ms = True, 24 + random.random() * 12
                mesh_nodes = []
                for index, node in enumerate(self.mesh_nodes):
                    demo_ip = node["ip"] or f"192.168.31.{2 + index}"
                    mesh_nodes.append({
                        **node, "ip": demo_ip, "configured": True, "ok": True,
                        "latency_ms": gateway_ms + index * 2.8 + random.random() * 1.5,
                    })
                self.probe_targets = resolve_targets(self.config.probe_targets, self.gateway, mesh_nodes)
                probe_results = []
                demo_latency = {"office": 6, "living": 11, "bedroom": 8, "vodafone": 13,
                                "cloudflare": 29, "google": 31}
                for target in self.probe_targets:
                    result = dict(target)
                    result["resolved_address"] = result.get("resolved_address") or f"demo:{target['id']}"
                    result.update(status="success", latency_ms=demo_latency.get(target["id"], 20) + random.random() * 4,
                                  started_at=ts, finished_at=ts + .01, duration_ms=10, observed_at=ts)
                    probe_results.append(result)
            else:
                try:
                    rx_bytes, tx_bytes = interface_bytes(self.interface)
                    if previous:
                        dt = max(0.1, ts - previous[0])
                        rx_mbps = max(0.0, (rx_bytes - previous[1]) * 8 / dt / 1_000_000)
                        tx_mbps = max(0.0, (tx_bytes - previous[2]) * 8 / dt / 1_000_000)
                    else:
                        rx_mbps = tx_mbps = 0.0
                    previous = (ts, rx_bytes, tx_bytes)
                except (OSError, ValueError):
                    rx_mbps = tx_mbps = 0.0
                processes = sorted(
                    self.nethogs.snapshot(), key=lambda p: p["rx_kbps"] + p["tx_kbps"], reverse=True
                )[: self.config.process_top_n]
                self.mesh_nodes = resolve_mesh_nodes(self.config, self.gateway, neighbor_ips())
                self.discovery_candidates = satellite_candidates(self.config.mesh_nodes, neighbor_ips())
                self.probe_targets = resolve_targets(self.config.probe_targets, self.gateway, self.mesh_nodes)
                probe_results = probe_all(self.probe_targets)
                result_by_id = {result["id"]: result for result in probe_results}
                mesh_nodes = []
                target_for_node = {"Living room": "living", "Bedroom": "bedroom", "Office": "office"}
                for node in self.mesh_nodes:
                    probe = result_by_id.get(target_for_node.get(node["name"], ""), {})
                    mesh_nodes.append({**node, "ok": probe.get("status") == "success",
                                       "latency_ms": probe.get("latency_ms")})

            for result in probe_results:
                # `ts` is the shared observation-cycle timestamp. Per-probe
                # start/finish times are stored separately for diagnostics.
                result["observed_at"] = ts
            result_by_id = {result["id"]: result for result in probe_results}
            gateway_probe = result_by_id.get("living", {})
            internet_probe = result_by_id.get("cloudflare", {})
            gateway_ok = gateway_probe.get("status") == "success"
            gateway_ms = gateway_probe.get("latency_ms")
            internet_ok = internet_probe.get("status") == "success"
            internet_ms = internet_probe.get("latency_ms")
            self.db.sync_targets(self.probe_targets)
            self.db.add_probe_samples(ts, probe_results, self.configuration_id)
            fault_assessment = self.incident_tracker.observe(ts, probe_results, rx_mbps + tx_mbps)

            sample = {
                "ts": ts, "rx_mbps": round(rx_mbps, 4), "tx_mbps": round(tx_mbps, 4),
                "gateway_ms": gateway_ms, "gateway_ok": gateway_ok,
                "internet_ms": internet_ms, "internet_ok": internet_ok,
            }
            self.db.add_sample(sample, processes)
            is_spike, threshold = self.detector.observe(ts, rx_mbps + tx_mbps)
            if is_spike:
                self.db.add_event({
                    "ts": ts, "kind": "bandwidth_spike", "total_mbps": rx_mbps + tx_mbps,
                    "threshold_mbps": threshold, "rx_mbps": rx_mbps, "tx_mbps": tx_mbps,
                    "top_processes": processes[:5], "gateway_ms": gateway_ms,
                    "internet_ms": internet_ms,
                })
            with self._lock:
                self.latest = {**sample, "threshold_mbps": threshold, "spike": is_spike,
                               "processes": processes, "mesh_nodes": mesh_nodes,
                               "probe_targets": probe_results,
                               "fault_assessment": fault_assessment,
                               "discovery_candidates": self.discovery_candidates}

            if ts >= prune_at:
                self.db.prune(self.config.retention_days)
                prune_at = ts + 3600
            elapsed = time.monotonic() - cycle_start
            self._stop.wait(max(0.1, self.config.sample_interval_seconds - elapsed))
