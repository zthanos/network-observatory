from __future__ import annotations

import statistics
from collections import defaultdict
from typing import Any


FAILURE_STATUSES = {"timeout", "error", "unreachable", "failed"}
LOCAL_TARGET_TYPES = {"local_satellite", "mesh_gateway", "router"}


def _number(value: Any) -> float | None:
    try:
        return float(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _is_probe_anomaly(row: dict[str, Any]) -> bool:
    status = str(row.get("status") or "unknown").lower()
    latency = _number(row.get("latency_ms"))
    warning = _number(row.get("warning_ms"))
    return status in FAILURE_STATUSES or (
        status == "success" and latency is not None and warning is not None and latency >= warning
    )


def _network_flags(row: dict[str, Any]) -> tuple[bool, bool]:
    gateway_ms = _number(row.get("gateway_ms"))
    internet_ms = _number(row.get("internet_ms"))
    local_bad = not bool(row.get("gateway_ok")) or (gateway_ms is not None and gateway_ms >= 30)
    internet_bad = not bool(row.get("internet_ok")) or (internet_ms is not None and internet_ms >= 100)
    return local_bad, internet_bad


def _build_episodes(network_samples: list[dict[str, Any]],
                    probe_samples: list[dict[str, Any]],
                    sample_interval: float) -> list[dict[str, Any]]:
    observations: list[dict[str, Any]] = []
    for row in network_samples:
        local_bad, internet_bad = _network_flags(row)
        if local_bad or internet_bad:
            observations.append({"ts": float(row["ts"]), "network": row,
                                 "local_bad": local_bad, "internet_bad": internet_bad})
    for row in probe_samples:
        if _is_probe_anomaly(row):
            observations.append({"ts": float(row["ts"]), "probe": row,
                                 "local_bad": row.get("type") in LOCAL_TARGET_TYPES,
                                 "internet_bad": row.get("type") == "internet"})
    observations.sort(key=lambda item: item["ts"])
    if not observations:
        return []

    join_gap = max(10.0, sample_interval * 4)
    episodes: list[dict[str, Any]] = []
    for observation in observations:
        if not episodes or observation["ts"] - episodes[-1]["end"] > join_gap:
            episodes.append({"start": observation["ts"], "end": observation["ts"],
                             "observations": [observation]})
        else:
            episodes[-1]["end"] = observation["ts"]
            episodes[-1]["observations"].append(observation)
    return episodes


def _channel_changes(rf_samples: list[dict[str, Any]]) -> list[dict[str, Any]]:
    previous: dict[str, int | None] = {}
    changes = []
    for row in sorted(rf_samples, key=lambda item: (str(item.get("bssid")), float(item["ts"]))):
        bssid = str(row.get("bssid") or "").lower()
        channel = row.get("channel")
        old = previous.get(bssid)
        if old is not None and channel is not None and old != channel:
            changes.append({"ts": float(row["ts"]), "bssid": bssid,
                            "node_name": row.get("node_name"), "band": row.get("band"),
                            "from_channel": old, "to_channel": channel})
        previous[bssid] = channel
    return changes


def _rf_context(start: float, rf_samples: list[dict[str, Any]], rf_scans: list[dict[str, Any]],
                mappings: list[dict[str, Any]], freshness: float) -> dict[str, Any]:
    by_bssid: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rf_samples:
        by_bssid[str(row.get("bssid") or "").lower()].append(row)
    for rows in by_bssid.values():
        rows.sort(key=lambda item: float(item["ts"]))

    latest = []
    stale = []
    for bssid, rows in by_bssid.items():
        prior = [row for row in rows if float(row["ts"]) <= start]
        if not prior:
            continue
        item = prior[-1]
        age = start - float(item["ts"])
        enriched = {**item, "age_seconds": age}
        (latest if age <= freshness else stale).append(enriched)

    weak = []
    degraded = []
    for item in latest:
        signal = _number(item.get("signal_dbm"))
        if signal is None:
            continue
        if signal < -75:
            weak.append(item)
        baseline = [float(row["signal_dbm"]) for row in by_bssid[str(item["bssid"]).lower()]
                    if row.get("signal_dbm") is not None
                    and start - 3600 <= float(row["ts"]) <= start - freshness]
        if len(baseline) >= 3:
            item["baseline_rssi"] = statistics.median(baseline)
            item["drop_db"] = signal - item["baseline_rssi"]
            if item["drop_db"] <= -8:
                degraded.append(item)

    # A missing BSSID is evidence only when the scan itself succeeded.  Failed
    # scans reduce coverage and never create a synthetic radio disappearance.
    successful = [scan for scan in rf_scans if scan.get("status") == "success"
                  and 0 <= start - float(scan.get("completed_at", 0)) <= freshness]
    missing = []
    if successful:
        scan = max(successful, key=lambda item: float(item["completed_at"]))
        scan_ts = float(scan["completed_at"])
        seen = {str(row.get("bssid") or "").lower() for row in rf_samples
                if abs(float(row["ts"]) - scan_ts) <= 5}
        previously_seen = {bssid for bssid, rows in by_bssid.items()
                           if any(float(row["ts"]) < scan_ts for row in rows)}
        for mapping in mappings:
            bssid = str(mapping.get("bssid") or "").lower()
            if bssid and bssid in previously_seen and bssid not in seen:
                missing.append({**mapping, "bssid": bssid, "scan_completed_at": scan_ts})

    failed_recent = sum(1 for scan in rf_scans if scan.get("status") != "success"
                        and 0 <= start - float(scan.get("completed_at", 0)) <= freshness)
    return {"fresh": latest, "stale": stale, "weak": weak, "degraded": degraded,
            "missing": missing, "recent_successful_scans": len(successful),
            "recent_failed_scans": failed_recent}


def _measurement_summary(episode: dict[str, Any], rf: dict[str, Any]) -> dict[str, Any]:
    network = [item["network"] for item in episode["observations"] if "network" in item]
    probes = [item["probe"] for item in episode["observations"] if "probe" in item]
    gateway = [_number(row.get("gateway_ms")) for row in network if row.get("gateway_ok")]
    internet = [_number(row.get("internet_ms")) for row in network if row.get("internet_ok")]
    gateway = [value for value in gateway if value is not None]
    internet = [value for value in internet if value is not None]
    traffic = [(_number(row.get("rx_mbps")) or 0) + (_number(row.get("tx_mbps")) or 0)
               for row in network]
    tx = [_number(row.get("tx_mbps")) or 0 for row in network]
    return {
        "network_samples": len(network), "probe_anomalies": len(probes),
        "gateway_peak_ms": max(gateway) if gateway else None,
        "internet_peak_ms": max(internet) if internet else None,
        "peak_traffic_mbps": max(traffic) if traffic else None,
        "peak_upload_mbps": max(tx) if tx else None,
        "affected_targets": sorted({str(row.get("name") or row.get("target_id")) for row in probes}),
        "rf_observations": [{"node_name": row.get("node_name"), "band": row.get("band"),
                             "bssid": row.get("bssid"), "rssi_dbm": row.get("signal_dbm"),
                             "age_seconds": round(float(row["age_seconds"]), 1),
                             "mapping_status": row.get("mapping_status"),
                             "network_role": row.get("network_role")}
                            for row in rf["fresh"]],
    }


def correlate_rf_network(network_samples: list[dict[str, Any]],
                         probe_samples: list[dict[str, Any]],
                         rf_samples: list[dict[str, Any]],
                         rf_scans: list[dict[str, Any]],
                         mappings: list[dict[str, Any]],
                         rf_interval: float = 120,
                         sample_interval: float = 2,
                         limit: int = 50) -> dict[str, Any]:
    """Explain temporal RF/network relationships without asserting causation."""
    freshness = max(180.0, rf_interval * 1.75)
    episodes = _build_episodes(network_samples, probe_samples, sample_interval)
    changes = _channel_changes(rf_samples)
    findings = []

    for episode in reversed(episodes[-limit:]):
        local_bad = any(item["local_bad"] for item in episode["observations"])
        internet_bad = any(item["internet_bad"] for item in episode["observations"])
        network = [item["network"] for item in episode["observations"] if "network" in item]
        explicit_gateway_healthy = any(bool(row.get("gateway_ok")) and
                                       (_number(row.get("gateway_ms")) or 0) < 30 for row in network)
        internet_timeout = any(not bool(row.get("internet_ok")) for row in network)
        context = _rf_context(episode["start"], rf_samples, rf_scans, mappings, freshness)
        nearby_changes = [item for item in changes
                          if abs(float(item["ts"]) - episode["start"]) <= freshness]
        measurements = _measurement_summary(episode, context)
        high_upload = (measurements["peak_upload_mbps"] or 0) >= 2
        high_traffic = (measurements["peak_traffic_mbps"] or 0) >= 5
        evidence: list[str] = []
        contradictions: list[str] = []
        limitations = ["Η χρονική συσχέτιση δεν αποδεικνύει αιτιότητα."]
        category = "insufficient_evidence"
        label = "Insufficient evidence"
        confidence = "low"

        confirmed_backhaul = [row for row in context["weak"] + context["degraded"]
                              if row.get("network_role") == "backhaul"
                              and row.get("mapping_status") == "configured"]
        if local_bad and nearby_changes:
            category, label, confidence = ("possible_channel_switching_interruption",
                                           "Possible channel-switching interruption", "medium")
            change = min(nearby_changes, key=lambda item: abs(float(item["ts"]) - episode["start"]))
            evidence.append(f"Channel {change['from_channel']}→{change['to_channel']} was observed near the local anomaly.")
        elif local_bad and context["missing"]:
            category, label, confidence = ("possible_mesh_connectivity_interruption",
                                           "Possible mesh connectivity interruption", "medium")
            evidence.append("A successful RF scan did not observe a previously seen configured BSSID during the local anomaly window.")
        elif local_bad and confirmed_backhaul:
            category, label, confidence = ("suspected_weak_wireless_backhaul",
                                           "Suspected weak wireless backhaul", "medium")
            evidence.append("A fresh, explicitly configured backhaul radio observation was weak or degraded during the local anomaly.")
        elif explicit_gateway_healthy and internet_bad and high_upload and not internet_timeout:
            category, label, confidence = ("suspected_load_induced_queueing",
                                           "Suspected load-induced queueing / bufferbloat", "medium")
            evidence.append("Internet latency rose while the gateway remained responsive and upload load was elevated.")
        elif explicit_gateway_healthy and internet_bad:
            category, label, confidence = ("possible_wan_isp_issue", "Possible WAN / ISP issue", "medium")
            evidence.append("The gateway remained responsive while the Internet path was degraded or unavailable.")
        elif local_bad and high_traffic and context["fresh"]:
            category, label, confidence = ("suspected_wireless_airtime_contention",
                                           "Suspected wireless airtime contention", "low")
            evidence.append("A local latency/failure anomaly coincided with elevated traffic and a recent RF observation.")
            limitations.append("Channel utilization, retries and noise floor are unavailable, so airtime contention is only a low-confidence hypothesis.")
        else:
            if local_bad:
                evidence.append("A local gateway or satellite probe anomaly was measured.")
            if internet_bad:
                evidence.append("An Internet-path anomaly was measured.")

        if context["weak"] and not confirmed_backhaul:
            evidence.append("Fresh client-facing RSSI was weak, but it is not backhaul telemetry.")
            limitations.append("Client-facing RSSI from the Office sensor cannot establish mesh backhaul health.")
        if not context["fresh"]:
            limitations.append(f"No RF observation was recent enough (maximum age {freshness:.0f}s); missing RF was not interpolated.")
        if context["recent_failed_scans"]:
            limitations.append("Recent failed RF scans reduce monitoring coverage and were not treated as missing BSSIDs.")
        if explicit_gateway_healthy and local_bad:
            contradictions.append("At least one aligned network sample showed a responsive gateway.")
        if context["fresh"] and not context["weak"] and not context["degraded"]:
            contradictions.append("Recent observed client-facing RSSI was stable/non-critical.")
        if high_traffic and category not in {"suspected_load_induced_queueing", "suspected_wireless_airtime_contention"}:
            contradictions.append("Elevated traffic is an alternative concurrent explanation.")

        ages = [float(item["age_seconds"]) for item in context["fresh"]]
        findings.append({
            "category": category, "label": label, "confidence": confidence,
            "started_at": episode["start"], "ended_at": episode["end"],
            "duration_seconds": max(0.0, episode["end"] - episode["start"]),
            "evidence": evidence, "contradictions": contradictions,
            "measurements": measurements,
            "data_freshness": {"rf_max_allowed_age_seconds": freshness,
                               "fresh_rf_count": len(context["fresh"]),
                               "stale_rf_count": len(context["stale"]),
                               "newest_rf_age_seconds": min(ages) if ages else None,
                               "successful_scans_in_window": context["recent_successful_scans"],
                               "failed_scans_in_window": context["recent_failed_scans"]},
            "known_limitations": list(dict.fromkeys(limitations)),
        })

    return {
        "findings": findings,
        "coverage": {"anomaly_episodes": len(episodes), "reported_episodes": len(findings),
                     "rf_samples": len(rf_samples), "rf_scans": len(rf_scans),
                     "rf_freshness_seconds": freshness},
        "method": "timestamp-aligned observations; no RF interpolation; correlation is not causation",
    }
