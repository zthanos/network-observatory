from __future__ import annotations

import re
import shutil
import subprocess
import json
import time
from typing import Any


def signal_quality(signal_dbm: float | None) -> str:
    if signal_dbm is None:
        return "unknown"
    if signal_dbm >= -55:
        return "excellent"
    if signal_dbm >= -67:
        return "good"
    if signal_dbm >= -75:
        return "weak"
    return "critical"


def frequency_band(frequency_mhz: float | None) -> str:
    if frequency_mhz is None:
        return "unknown"
    if 2400 <= frequency_mhz < 2500:
        return "2.4 GHz"
    if 4900 <= frequency_mhz < 5900:
        return "5 GHz"
    if 5925 <= frequency_mhz < 7125:
        return "6 GHz"
    return "other"


def _mac_parts(mac: str | None) -> list[int] | None:
    try:
        parts = [int(value, 16) for value in (mac or "").lower().split(":")]
    except ValueError:
        return None
    return parts if len(parts) == 6 else None


def identify_mesh_radio(
    bssid: str, mesh_nodes: list[dict[str, Any]],
    explicit_mappings: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Associate Xiaomi radio BSSIDs with a node without changing its IP identity.

    Explicit mappings take precedence. MAC-pattern matches are always labelled
    inferred and never establish whether a radio is client-facing or backhaul.
    """
    normalized = bssid.lower()
    for mapping in explicit_mappings or []:
        if str(mapping.get("bssid") or "").lower() == normalized:
            return {
                "node_name": mapping.get("node_name"),
                "radio": mapping.get("band"),
                "mapping_status": mapping.get("verification") or "configured",
                "association": "explicit_bssid_mapping",
                "network_role": mapping.get("network_role") or "unknown",
            }
    observed = _mac_parts(bssid)
    if not observed:
        return {"node_name": None, "radio": None, "mapping_status": "unverified",
                "association": "unmatched", "network_role": "unknown"}
    for node in mesh_nodes:
        base = _mac_parts(node.get("arp_mac"))
        if not base:
            continue
        delta = (observed[5] - base[5]) % 256
        same_tail = observed[1:5] == base[1:5]
        if same_tail and delta in (1, 2):
            return {
                "node_name": node.get("name"),
                "radio": "5 GHz" if delta == 1 else "2.4 GHz",
                "mapping_status": "inferred",
                "association": "derived_radio_bssid",
                "network_role": "unknown",
            }
    return {"node_name": None, "radio": None, "mapping_status": "unverified",
            "association": "unmatched", "network_role": "unknown"}


def parse_iw_scan(
    output: str, mesh_nodes: list[dict[str, Any]],
    explicit_mappings: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    readings: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    in_vht = False

    def finish() -> None:
        nonlocal current
        if not current:
            return
        identity = identify_mesh_radio(current["bssid"], mesh_nodes, explicit_mappings)
        current.update(identity)
        current["band"] = identity.get("radio") or frequency_band(current.get("frequency_mhz"))
        current["quality"] = signal_quality(current.get("signal_dbm"))
        current["noise_dbm"] = None
        current["snr_db"] = None
        current["noise_available"] = False
        readings.append(current)
        current = None

    for raw in output.splitlines():
        line = raw.strip()
        detail = line.lstrip("* ")
        match = re.match(r"BSS\s+([0-9a-fA-F:]{17})(?:\(|\s|$)", line)
        if match:
            finish()
            current = {"bssid": match.group(1).lower(), "ssid": None, "hidden": False,
                       "frequency_mhz": None, "channel": None, "channel_width_mhz": None,
                       "signal_dbm": None}
            in_vht = False
            continue
        if not current:
            continue
        if line.startswith("freq:"):
            try:
                current["frequency_mhz"] = float(line.split(":", 1)[1].strip())
            except ValueError:
                pass
        elif line.startswith("signal:"):
            match = re.search(r"(-?[0-9]+(?:\.[0-9]+)?)\s*dBm", line)
            if match:
                current["signal_dbm"] = float(match.group(1))
        elif line.startswith("SSID:"):
            ssid = line.split(":", 1)[1].strip()
            current["ssid"] = ssid or None
            current["hidden"] = not bool(ssid)
        elif "DS Parameter set: channel" in line:
            match = re.search(r"channel\s+(\d+)", line)
            if match:
                current["channel"] = int(match.group(1))
        elif detail.startswith("primary channel:"):
            try:
                current["channel"] = int(detail.split(":", 1)[1].strip())
            except ValueError:
                pass
        elif line.startswith("VHT operation:"):
            in_vht = True
        elif in_vht and detail.startswith("channel width:"):
            match = re.search(r"\((\d+)\s*MHz\)", detail)
            if match:
                current["channel_width_mhz"] = int(match.group(1))
            elif re.search(r"channel width:\s*1\b", detail):
                current["channel_width_mhz"] = 80
    finish()
    return readings


def update_sensor_state(
    result: dict[str, Any], last_readings: list[dict[str, Any]],
    last_success: float | None, consecutive_failures: int,
    expected_radios: list[dict[str, Any]], interval_seconds: float,
    now: float | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]], float | None, int]:
    """Merge scan health without turning failed scans into missing RSSI samples."""
    now = time.time() if now is None else now
    if result.get("status") == "success":
        last_readings = list(result.get("readings", []))
        last_success = result.get("completed_at")
        consecutive_failures = 0
        observed = {str(item.get("bssid") or "").lower() for item in last_readings}
        missing = [str(item["bssid"]).lower() for item in expected_radios
                   if str(item["bssid"]).lower() not in observed]
    else:
        consecutive_failures += 1
        # A failed scan says nothing about whether an expected BSSID was present.
        missing = []
    age = now - last_success if last_success else None
    stale = age is None or age > interval_seconds * 2.5
    state = {**result, "readings": last_readings, "expected_radios": expected_radios,
             "last_successful_scan": last_success,
             "consecutive_failures": consecutive_failures, "stale": stale,
             "missing_bssids": missing}
    return state, last_readings, last_success, consecutive_failures


def _network_state(interface: str) -> dict[str, Any]:
    state: dict[str, Any] = {"associated": None, "default_route_interface": None}
    try:
        link = subprocess.run(["iw", "dev", interface, "link"], capture_output=True,
                              text=True, timeout=3)
        state["associated"] = link.returncode == 0 and "Not connected" not in link.stdout
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        route = subprocess.run(["ip", "-j", "route", "show", "default"], capture_output=True,
                               text=True, timeout=3)
        rows = json.loads(route.stdout or "[]") if route.returncode == 0 else []
        state["default_route_interface"] = rows[0].get("dev") if rows else None
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError, IndexError):
        pass
    return state


def scan_wifi(
    interface: str, mesh_nodes: list[dict[str, Any]],
    explicit_mappings: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    started = time.time()
    before = _network_state(interface)

    def result(status: str, readings: list[dict[str, Any]], error: str | None = None) -> dict[str, Any]:
        completed = time.time()
        after = _network_state(interface)
        preserved = before == after
        return {
            "available": status == "success", "status": status, "error": error,
            "interface": interface, "started_at": started, "completed_at": completed,
            "scanned_at": completed if status == "success" else None,
            "duration_ms": (completed - started) * 1000, "scan_mode": "passive",
            "noise_available": False, "readings": readings,
            "network_state_before": before, "network_state_after": after,
            "network_state_preserved": preserved,
        }

    if not shutil.which("iw"):
        return result("failed", [], "Το εργαλείο iw δεν είναι εγκατεστημένο.")
    try:
        completed = subprocess.run(
            ["iw", "dev", interface, "scan", "passive"], capture_output=True,
            text=True, timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return result("failed", [], str(exc))
    if completed.returncode != 0:
        error = (completed.stderr or completed.stdout or "Η παθητική σάρωση απέτυχε.").strip()
        return result("failed", [], error)
    readings = parse_iw_scan(completed.stdout, mesh_nodes, explicit_mappings)
    return result("success", readings)
