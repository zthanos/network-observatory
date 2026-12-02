from __future__ import annotations

import hashlib
import json
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any


PROMPT_VERSION = "network-observatory-v3"
OUTPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "summary": {"type": "object", "properties": {
            "text": {"type": "string"},
            "evidence_refs": {"type": "array", "items": {"type": "string"}},
        }, "required": ["text", "evidence_refs"]},
        "observations": {"type": "array", "items": {"type": "object", "properties": {
            "text": {"type": "string"}, "evidence_refs": {"type": "array", "items": {"type": "string"}},
        }, "required": ["text", "evidence_refs"]}},
        "hypotheses": {"type": "array", "items": {"type": "object", "properties": {
            "text": {"type": "string"}, "confidence": {"type": "string", "enum": ["low", "medium", "high"]},
            "evidence_refs": {"type": "array", "items": {"type": "string"}},
            "limitations": {"type": "array", "items": {"type": "string"}},
        }, "required": ["text", "confidence", "evidence_refs", "limitations"]}},
        "recommended_checks": {"type": "array", "items": {"type": "string"}},
        "limitations": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["summary", "observations", "hypotheses", "recommended_checks", "limitations"],
}


class OllamaError(RuntimeError):
    pass


@dataclass
class OllamaAnalyst:
    base_url: str
    model: str
    timeout_seconds: float = 90.0

    def _request(self, path: str, payload: dict[str, Any] | None = None,
                 timeout: float | None = None) -> dict[str, Any]:
        url = f"{self.base_url.rstrip('/')}{path}"
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            url, data=data, method="GET" if data is None else "POST",
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout or self.timeout_seconds) as response:
                return json.loads(response.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as error:
            raise OllamaError(f"Ollama unavailable: {error}") from error

    def status(self) -> dict[str, Any]:
        try:
            payload = self._request("/api/tags", timeout=min(3.0, self.timeout_seconds))
            models = [str(item.get("name") or item.get("model")) for item in payload.get("models", [])]
            return {"reachable": True, "model": self.model, "model_available": self.model in models,
                    "installed_models": models}
        except OllamaError as error:
            return {"reachable": False, "model": self.model, "model_available": False,
                    "installed_models": [], "error": str(error)}

    def analyze(self, evidence: dict[str, Any]) -> dict[str, Any]:
        prompt = (
            "Είσαι προσεκτικός αναλυτής δικτύου. Ανάλυσε αποκλειστικά το JSON evidence. "
            "Μην εφεύρεις μετρήσεις ή αιτίες. UNKNOWN, UNCONFIGURED, STALE και ελλιπής κάλυψη "
            "δεν είναι επιτυχείς μετρήσεις. Correlation δεν είναι causation. Κάθε observation και "
            "hypothesis και η summary πρέπει να έχουν έγκυρα evidence_refs από το evidence_catalog. "
            "Κάθε κόμβος που κατονομάζεται πρέπει να υποστηρίζεται από το δικό του probe ή από "
            "incident που τον περιλαμβάνει ρητά στα affected_targets. Ισχυρισμός για mesh backhaul, "
            "congestion/bufferbloat ή WAN/ISP πρέπει να παραπέμπει σε evidence με το αντίστοιχο "
            "fault_domain ή classification. Παρουσίασε fault-domain classifications ως πιθανές "
            "εξηγήσεις του rule engine και όχι ως αποδεδειγμένη φυσική αιτία. Μην χρησιμοποιείς "
            "αιτιώδη ρήματα όπως «προκαλεί» χωρίς άμεση μέτρηση της φυσικής διαδρομής. "
            "Το high confidence επιτρέπεται μόνο όταν υπάρχουν ρητές, πρόσφατες και μη αντιφατικές "
            "μετρήσεις. Απάντησε στα ελληνικά με έγκυρο JSON μόνο, χωρίς markdown ή άλλο κείμενο. "
            "Ακολούθησε ακριβώς αυτό το JSON schema:\n"
            + json.dumps(OUTPUT_SCHEMA, ensure_ascii=False, separators=(",", ":"))
            + "\n\nEVIDENCE:\n"
            + json.dumps(evidence, ensure_ascii=False, separators=(",", ":"))
        )
        response = self._request("/api/chat", {
            "model": self.model,
            "messages": [
                {"role": "system", "content": "Return valid JSON only. Never wrap it in markdown."},
                {"role": "user", "content": prompt},
            ],
            "stream": False,
            "think": False,
            # qwen3.5:4b currently ignores a schema object on some Ollama builds,
            # while JSON mode is honored. The strict local validator below still
            # enforces the schema semantics and all evidence references.
            "format": "json",
            "options": {"temperature": 0},
        })
        try:
            result = json.loads(response["message"]["content"])
        except (KeyError, TypeError, json.JSONDecodeError) as error:
            raise OllamaError("Το Ollama επέστρεψε μη έγκυρο structured output") from error
        return validate_analysis(result, evidence)


def evidence_ids(evidence: dict[str, Any]) -> set[str]:
    return {str(item["id"]) for item in evidence.get("evidence_catalog", []) if item.get("id")}


def _evidence_catalog(evidence: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        str(item["id"]): item
        for item in evidence.get("evidence_catalog", [])
        if isinstance(item, dict) and item.get("id")
    }


def _ref_supports_target(item: dict[str, Any], target_id: str, target_name: str) -> bool:
    data = item.get("data") if isinstance(item.get("data"), dict) else {}
    if item.get("kind") == "probe_statistics":
        return str(data.get("id") or "").lower() == target_id
    affected = data.get("affected_targets") if isinstance(data.get("affected_targets"), list) else []
    normalized = {str(value).lower() for value in affected}
    return target_id in normalized or target_name in normalized


def _ref_supports_domain(item: dict[str, Any], expected: set[str]) -> bool:
    data = item.get("data") if isinstance(item.get("data"), dict) else {}
    searchable = " ".join(str(data.get(key) or "").lower()
                          for key in ("fault_domain", "classification", "category", "label"))
    return any(token in searchable for token in expected)


def _domain_requirements(text: str) -> list[set[str]]:
    lowered = text.lower()
    domain_terms = (
        (("backhaul", "wireless mesh", "mesh backhaul"), {"mesh_backhaul", "backhaul"}),
        (("bufferbloat", "congestion", "υπερφόρτ"), {"congestion", "bufferbloat"}),
        (("wan/isp", "wan isp", "πάροχο", "isp"), {"wan", "isp"}),
    )
    return [expected for words, expected in domain_terms
            if any(word in lowered for word in words)]


def _neutralize_causal_language(text: str) -> str:
    replacements = (
        (r"\bπροκαλεί\b", "ενδέχεται να συνδέεται με"),
        (r"\bπροκαλούν\b", "ενδέχεται να συνδέονται με"),
        (r"\bοφείλεται\s+σε\b", "ενδέχεται να σχετίζεται με"),
        (r"\bcauses?\b", "may be associated with"),
        (r"\bis caused by\b", "may be associated with"),
    )
    cleaned = text
    for pattern, replacement in replacements:
        cleaned = re.sub(pattern, replacement, cleaned, flags=re.IGNORECASE)
    return cleaned


def _semantic_refs_valid(text: str, refs: list[str],
                         catalog: dict[str, dict[str, Any]]) -> bool:
    lowered = text.lower()
    referenced = [catalog[ref] for ref in refs if ref in catalog]

    targets: list[tuple[str, str]] = []
    for item in catalog.values():
        if item.get("kind") != "probe_statistics":
            continue
        data = item.get("data") if isinstance(item.get("data"), dict) else {}
        target_id = str(data.get("id") or "").lower()
        target_name = str(data.get("name") or "").lower()
        if target_id and (target_id in lowered or (target_name and target_name in lowered)):
            targets.append((target_id, target_name))
    for target_id, target_name in targets:
        if not any(_ref_supports_target(item, target_id, target_name) for item in referenced):
            return False

    for expected in _domain_requirements(text):
        if not any(_ref_supports_domain(item, expected) for item in referenced):
            return False
    return True


def validate_analysis(value: Any, evidence: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise OllamaError("Η AI ανάλυση δεν είναι JSON object")
    catalog = _evidence_catalog(evidence)
    allowed_refs = set(catalog)
    raw_summary = value.get("summary") if isinstance(value.get("summary"), dict) else {}
    summary_refs = [str(ref) for ref in raw_summary.get("evidence_refs", [])
                    if str(ref) in allowed_refs]
    def string_list(candidate: Any, limit: int, length: int) -> list[str]:
        if not isinstance(candidate, list):
            return []
        return [str(item)[:length] for item in candidate if isinstance(item, str)][:limit]

    summary_text = str(raw_summary.get("text") or "")[:2000]
    output = {
        "summary": {"text": summary_text,
                    "evidence_refs": summary_refs[:20]},
        "observations": [], "hypotheses": [],
        "recommended_checks": string_list(value.get("recommended_checks"), 12, 500),
        "limitations": string_list(value.get("limitations"), 12, 500),
    }
    for key in ("observations", "hypotheses"):
        candidates = value.get(key) if isinstance(value.get(key), list) else []
        for item in candidates[:20]:
            if not isinstance(item, dict):
                continue
            raw_refs = item.get("evidence_refs") if isinstance(item.get("evidence_refs"), list) else []
            refs = [str(ref) for ref in raw_refs if isinstance(ref, str) and ref in allowed_refs]
            if not refs:
                continue
            cleaned = {"text": str(item.get("text") or "")[:1000], "evidence_refs": refs[:20]}
            if key == "hypotheses":
                confidence = str(item.get("confidence") or "low")
                cleaned["text"] = _neutralize_causal_language(cleaned["text"])
                if confidence == "high" and _domain_requirements(cleaned["text"]):
                    # The current packet contains probes and inferred classifications,
                    # not a direct measurement of the physical backhaul/WAN path.
                    confidence = "medium"
                cleaned["confidence"] = confidence if confidence in {"low", "medium", "high"} else "low"
                cleaned["limitations"] = string_list(item.get("limitations"), 10, 500)
            elif (_domain_requirements(cleaned["text"]) and
                  not any(marker in cleaned["text"].lower()
                          for marker in ("rule engine", "ταξινόμησε", "classification"))):
                # Physical fault-domain conclusions belong in hypotheses unless the
                # observation is explicitly reporting a classifier result.
                continue
            if cleaned["text"] and _semantic_refs_valid(cleaned["text"], refs, catalog):
                output[key].append(cleaned)
    if not output["summary"]["text"]:
        raise OllamaError("Η AI ανάλυση δεν περιέχει τεκμηριωμένο summary")
    if (not output["summary"]["evidence_refs"] or
            not _semantic_refs_valid(output["summary"]["text"], summary_refs, catalog)):
        fallback_refs = ["period:summary"] if "period:summary" in catalog else []
        if not fallback_refs:
            fallback_refs = list(dict.fromkeys(
                ref for key in ("observations", "hypotheses")
                for item in output[key] for ref in item["evidence_refs"]
            ))[:20]
        if not fallback_refs:
            raise OllamaError("Η AI ανάλυση δεν περιέχει τεκμηριωμένο summary")
        output["summary"] = {
            "text": (
                f"Η τοπική ανάλυση εντόπισε {len(output['observations'])} τεκμηριωμένες "
                f"παρατηρήσεις και {len(output['hypotheses'])} πιθανές εξηγήσεις. "
                "Οι πιθανές αιτίες παραμένουν υποθέσεις μέχρι να επιβεβαιωθούν με πρόσθετες μετρήσεις."
            ),
            "evidence_refs": fallback_refs,
        }
        output["limitations"].append(
            "Η αρχική σύνοψη αντικαταστάθηκε επειδή δεν τεκμηρίωνε πλήρως όλους τους ισχυρισμούς της."
        )
    return output


def build_evidence_packet(db, since: float, until: float, sample_interval: float,
                          rf_interval: float, mappings: list[dict[str, Any]]) -> dict[str, Any]:
    historical = db.analysis(since, sample_interval)
    probes = db.probe_statistics(since)
    incidents = db.incidents(since, 12)
    correlations = db.rf_network_correlations(since, rf_interval, sample_interval, mappings)
    events = db.configuration_events(since, 10)

    def pick(source: dict[str, Any], keys: tuple[str, ...]) -> dict[str, Any]:
        return {key: source.get(key) for key in keys if source.get(key) is not None}

    summary = pick(historical.get("summary", {}), (
        "samples", "first_ts", "last_ts", "coverage_hours", "total_gb", "peak_mbps",
        "gateway_ms", "internet_ms", "gateway_loss_pct", "internet_loss_pct", "spikes",
    ))
    catalog: list[dict[str, Any]] = []
    catalog.append({"id": "period:summary", "kind": "measured_summary", "data": summary})
    for target in probes:
        catalog.append({"id": f"probe:{target['id']}", "kind": "probe_statistics", "data": pick(target, (
            "id", "name", "type", "enabled", "samples", "successes", "failures", "loss_pct",
            "availability_pct", "monitoring_coverage_pct", "p50_ms", "p95_ms", "p99_ms",
            "jitter_ms", "consecutive_failures", "longest_failure_run", "first_measured_ts",
            "last_measured_ts", "last_status",
        ))})
    for incident in incidents:
        catalog.append({"id": f"incident:{incident['id']}", "kind": "classified_incident", "data": pick(incident, (
            "kind", "severity", "started_at", "ended_at", "duration_seconds", "status",
            "affected_targets", "classification", "fault_domain", "confidence", "evidence",
            "contradictions", "missing_measurements", "classifier_version",
        ))})
    correlation_findings = correlations.get("findings", [])[:10]
    for index, finding in enumerate(correlation_findings):
        data = pick(finding, (
            "category", "label", "confidence", "started_at", "ended_at", "duration_seconds",
            "evidence", "contradictions", "known_limitations", "data_freshness",
        ))
        measurements = finding.get("measurements") or {}
        data["measurements"] = pick(measurements, (
            "gateway_peak_ms", "internet_peak_ms", "peak_traffic_mbps", "peak_upload_mbps",
            "gateway_loss_pct", "internet_loss_pct",
        ))
        catalog.append({"id": f"correlation:{index}", "kind": "temporal_correlation", "data": data})
    for event in events:
        catalog.append({"id": f"configuration_event:{event['id']}", "kind": "manual_configuration_event", "data": pick(event, (
            "ts", "node_name", "event_type", "previous_value", "new_value", "notes",
        ))})
    return {
        "window": {"start": since, "end": until, "generated_at": time.time()},
        "source_counts": {
            "network_samples": summary.get("samples", 0),
            "probe_samples": sum(int(item.get("samples") or 0) for item in probes),
            "incidents": len(incidents), "rf_correlations": len(correlations.get("findings", [])),
            "configuration_events": len(events),
        },
        "daily": [pick(day, ("day", "samples", "total_gb", "peak_mbps", "gateway_ms",
                              "internet_ms", "gateway_loss_pct", "internet_loss_pct", "spikes"))
                  for day in historical.get("daily", [])[-14:]],
        "top_applications": [pick(app, ("name", "avg_kbps", "peak_kbps", "estimated_gb"))
                             for app in historical.get("applications", [])[:8]],
        "evidence_catalog": catalog,
        "global_limitations": [
            "Οι μετρήσεις προέρχονται από τον Ubuntu monitor και όχι από packet capture στο router.",
            "Η χρονική συσχέτιση δεν αποδεικνύει αιτιότητα.",
            "Το client-facing RSSI δεν αποτελεί μέτρηση του mesh backhaul.",
        ],
    }


def packet_hash(packet: dict[str, Any]) -> str:
    # End/generation timestamps can move while the measured evidence is identical.
    # The start boundary and all source populations remain part of the digest.
    stable = {**packet, "window": {"start": packet["window"].get("start")}}
    return hashlib.sha256(json.dumps(stable, ensure_ascii=False, sort_keys=True,
                                     separators=(",", ":")).encode("utf-8")).hexdigest()
