from __future__ import annotations

import time
from typing import Any


UNKNOWN_STATES = {"unconfigured", "disabled", "unknown", "stale"}
FAILURE_STATES = {"timeout", "unreachable", "error"}
REQUIRED_PATH_TARGETS = ("office", "living", "vodafone", "cloudflare", "google")


def assess_fault(results: list[dict[str, Any]], bandwidth_mbps: float,
                 now: float | None = None, max_age_seconds: float = 8.0) -> dict[str, Any]:
    now = time.time() if now is None else now
    by_id = {r["id"]: r for r in results}
    def fresh(result: dict[str, Any]) -> bool:
        observed_at = result.get("observed_at")
        return observed_at is not None and 0 <= now - float(observed_at) <= max_age_seconds

    def state(result: dict[str, Any]) -> str:
        status = str(result.get("status") or "unknown")
        return status if fresh(result) or status in ("unconfigured", "disabled") else "stale"

    states = {key: state(value) for key, value in by_id.items()}
    missing = [r.get("name", r["id"]) for r in results if states[r["id"]] in UNKNOWN_STATES]
    missing.extend(key for key in REQUIRED_PATH_TARGETS if key not in by_id)
    bad = [r for r in results if states[r["id"]] in FAILURE_STATES]
    slow = [r for r in results if states[r["id"]] == "success" and r.get("latency_ms") is not None
            and r["latency_ms"] >= r.get("warning_ms", 100)]
    affected = sorted({r["id"] for r in bad + slow})
    evidence: list[str] = []
    contradictions: list[str] = []
    classification, domain, confidence = "Measured targets healthy", "none", "high"

    def failed(key: str) -> bool:
        return states.get(key, "unknown") in FAILURE_STATES

    def succeeded(key: str) -> bool:
        return states.get(key) == "success"

    def is_slow(key: str) -> bool:
        value = by_id.get(key, {})
        return states.get(key) == "success" and value.get("latency_ms") is not None \
            and value["latency_ms"] >= value.get("warning_ms", 100)

    if failed("office"):
        classification, domain, confidence = "Office satellite / local link", "office", "high"
        evidence.append("The first hop from the monitoring PC failed.")
    elif not succeeded("office") and (bad or slow):
        classification, domain, confidence = "Suspected local network instability", "local_unknown", "low"
        evidence.append("Office satellite reachability is unavailable; downstream failures cannot isolate a hop.")
        contradictions.append("No explicit recent successful Office probe supports downstream fault isolation.")
    elif failed("living") and succeeded("office"):
        classification, domain, confidence = "Wireless mesh backhaul", "mesh_backhaul", "high"
        evidence.append("Office responds but Living room does not.")
    elif failed("vodafone") and succeeded("office") and succeeded("living"):
        classification, domain, confidence = "Mesh-to-router uplink", "router_uplink", "high"
        evidence.append("The mesh is reachable but the configured upstream router is not.")
    elif failed("cloudflare") and failed("google") and succeeded("office") and succeeded("living") and succeeded("vodafone"):
        classification, domain, confidence = "WAN / ISP outage", "wan_isp", "high"
        evidence.append("Both independent Internet targets failed while local hops responded.")
    elif (failed("cloudflare") or failed("google")) and succeeded("office") and succeeded("living") and succeeded("vodafone"):
        classification, domain, confidence = "Destination or routing issue", "external_route", "medium"
        evidence.append("Only one Internet target failed.")
    elif slow:
        if is_slow("office"):
            classification, domain, confidence = "Office link latency", "office", "high"
            evidence.append("Latency is already elevated at the first monitored hop.")
        elif is_slow("living") and succeeded("office"):
            classification, domain, confidence = "Wireless mesh backhaul latency", "mesh_backhaul", "high"
            evidence.append("Office is healthy but latency rises at Living room.")
        elif is_slow("vodafone") and succeeded("office") and succeeded("living"):
            classification, domain, confidence = "Mesh-to-router latency", "router_uplink", "medium"
            evidence.append("Local mesh responds normally and latency rises at the router boundary.")
        elif bandwidth_mbps >= 20:
            classification, domain, confidence = "Possible congestion / bufferbloat", "congestion", "medium"
            evidence.append("Latency rose while monitored-PC traffic was high.")
        else:
            classification, domain, confidence = "Latency degradation without local load", "undetermined", "low"
            evidence.append("Latency rose while monitored-PC traffic remained low.")
    if bad and classification == "Measured targets healthy":
        classification, domain, confidence = "Connectivity degradation with insufficient isolation evidence", "undetermined", "low"
    if not bad and not slow and missing:
        classification, confidence = "Measured targets healthy; monitoring coverage incomplete", "medium"
        evidence.append("No measured target is degraded, but one or more targets lack a current measurement.")
    critical = any(r.get("latency_ms") is not None and r["latency_ms"] >= r.get("critical_ms", 250) for r in slow)
    kind = "connectivity" if bad and not slow else "latency" if slow and not bad else "mixed" if bad else "healthy"
    known_count = sum(1 for value in states.values() if value not in UNKNOWN_STATES)
    total_targets = len(results) + sum(1 for key in REQUIRED_PATH_TARGETS if key not in by_id)
    fresh_latencies = [r.get("latency_ms") for r in results
                       if states[r["id"]] == "success" and r.get("latency_ms") is not None]
    return {
        "classifier_version": "v2-explicit-evidence",
        "kind": kind, "severity": "critical" if bad or critical else "warning" if slow else "ok",
        "measured_health": "degraded" if bad or slow else "healthy",
        "coverage": {"complete": not missing, "known_targets": known_count,
                     "total_targets": total_targets, "unknown_targets": missing,
                     "max_age_seconds": max_age_seconds},
        "affected_targets": affected, "classification": classification, "fault_domain": domain,
        "confidence": confidence, "evidence": evidence, "contradictions": contradictions,
        "missing_measurements": missing,
        "max_latency_ms": max(fresh_latencies, default=None),
    }


class IncidentTracker:
    def __init__(self, db, configuration_id: str):
        self.db = db
        self.configuration_id = configuration_id
        self.active_id: int | None = None
        self.started_at: float | None = None
        self.pending = 0

    def observe(self, ts: float, results: list[dict[str, Any]], bandwidth_mbps: float) -> dict[str, Any]:
        assessment = assess_fault(results, bandwidth_mbps, now=ts)
        unhealthy = assessment["severity"] != "ok"
        if unhealthy:
            self.pending += 1
            # A critical failure opens immediately; warnings require confirmation.
            if self.active_id is None and (assessment["severity"] == "critical" or self.pending >= 2):
                self.started_at = ts
                assessment.update(started_at=ts, bandwidth_mbps=bandwidth_mbps,
                                  configuration_id=self.configuration_id)
                self.active_id = self.db.create_incident(assessment)
            elif self.active_id is not None:
                assessment["bandwidth_mbps"] = bandwidth_mbps
                self.db.update_incident(self.active_id, assessment)
        else:
            self.pending = 0
            if self.active_id is not None and self.started_at is not None:
                self.db.close_incident(self.active_id, ts, self.started_at)
                self.active_id = None
                self.started_at = None
        assessment["incident_id"] = self.active_id
        assessment["status"] = "active" if self.active_id else "healthy"
        return assessment
