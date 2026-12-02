from __future__ import annotations

from typing import Any


def classify_incident(event: dict[str, Any]) -> dict[str, Any]:
    gateway_ms = event.get("gateway_ms")
    internet_ms = event.get("internet_ms")
    rx = float(event.get("rx_mbps") or 0)
    tx = float(event.get("tx_mbps") or 0)
    processes = event.get("top_processes") or []
    source = processes[0].get("name") if processes else None

    if gateway_ms is None and internet_ms is None:
        return {"category": "outage", "label": "Γενική διακοπή", "confidence": "high",
                "evidence": "Δεν απάντησαν ούτε το gateway ούτε το Internet."}
    if gateway_ms is not None and gateway_ms >= 25:
        return {"category": "mesh_lan", "label": "Πιθανό Mesh / τοπικό δίκτυο", "confidence": "medium",
                "evidence": f"Το latency προς το gateway έφτασε {gateway_ms:.1f} ms."}
    if gateway_ms is not None and gateway_ms < 15 and (internet_ms is None or internet_ms >= 100):
        detail = "δεν απάντησε" if internet_ms is None else f"έφτασε {internet_ms:.1f} ms"
        return {"category": "isp", "label": "Πιθανό ISP / εξωτερική διαδρομή", "confidence": "medium",
                "evidence": f"Το gateway ήταν σταθερό, αλλά το Internet {detail}."}
    if tx >= 2 and tx >= rx * 0.25 and internet_ms is not None and internet_ms >= 55:
        return {"category": "bufferbloat", "label": "Πιθανό bufferbloat", "confidence": "medium",
                "evidence": f"Upload {tx:.1f} Mbps μαζί με Internet latency {internet_ms:.1f} ms."}
    if source:
        return {"category": "application", "label": f"Δραστηριότητα εφαρμογής στο spike: {source}", "confidence": "low",
                "evidence": f"Η εφαρμογή {source} είχε τη μεγαλύτερη ταυτόχρονη κίνηση· αυτό είναι correlation, όχι απόδειξη αιτίας."}
    return {"category": "traffic", "label": "Απότομο bandwidth spike", "confidence": "low",
            "evidence": "Υψηλή κίνηση χωρίς αρκετά στοιχεία για ακριβέστερη αιτία."}


def classify_period(daily: list[dict[str, Any]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if not daily:
        return findings
    internet_loss = sum(float(day.get("internet_loss_pct") or 0) for day in daily) / len(daily)
    gateway_loss = sum(float(day.get("gateway_loss_pct") or 0) for day in daily) / len(daily)
    if gateway_loss >= 1:
        findings.append({"category": "mesh_lan", "label": "Αστάθεια στο τοπικό Mesh",
                         "confidence": "medium", "evidence": f"Μέση απώλεια gateway {gateway_loss:.2f}%."})
    if internet_loss >= 1 and gateway_loss < 0.5:
        findings.append({"category": "isp", "label": "Αστάθεια μετά το gateway",
                         "confidence": "medium", "evidence": f"Internet loss {internet_loss:.2f}% με σταθερό gateway."})
    spiky_days = [day for day in daily if (day.get("peak_mbps") or 0) >= 5 * max(0.2, (day.get("avg_rx_mbps") or 0) + (day.get("avg_tx_mbps") or 0))]
    if len(spiky_days) >= max(2, len(daily) // 3):
        findings.append({"category": "bursty", "label": "Επαναλαμβανόμενη bursty κίνηση",
                         "confidence": "medium", "evidence": f"Μεγάλα peaks σε {len(spiky_days)} από {len(daily)} ημέρες."})
    return findings
