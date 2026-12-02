from __future__ import annotations

import json
import math
import sqlite3
import statistics
import threading
import time
from pathlib import Path
from typing import Any

from .analysis import classify_incident, classify_period
from .correlation import correlate_rf_network
from .privacy import sanitize_application_name


SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS samples (
    ts REAL PRIMARY KEY,
    rx_mbps REAL NOT NULL,
    tx_mbps REAL NOT NULL,
    gateway_ms REAL,
    gateway_ok INTEGER NOT NULL,
    internet_ms REAL,
    internet_ok INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS process_samples (
    ts REAL NOT NULL,
    name TEXT NOT NULL,
    pid INTEGER,
    rx_kbps REAL NOT NULL,
    tx_kbps REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS process_samples_ts ON process_samples(ts);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    kind TEXT NOT NULL,
    total_mbps REAL NOT NULL,
    threshold_mbps REAL NOT NULL,
    rx_mbps REAL NOT NULL,
    tx_mbps REAL NOT NULL,
    top_processes TEXT NOT NULL,
    gateway_ms REAL,
    internet_ms REAL
);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts DESC);
CREATE TABLE IF NOT EXISTS monitor_targets (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, type TEXT NOT NULL, address TEXT,
    enabled INTEGER NOT NULL, warning_ms REAL NOT NULL, critical_ms REAL NOT NULL,
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS network_configurations (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT, connection_type TEXT,
    notes TEXT, activated_at REAL NOT NULL, ended_at REAL
);
CREATE TABLE IF NOT EXISTS probe_samples (
    ts REAL NOT NULL, target_id TEXT NOT NULL, status TEXT NOT NULL,
    latency_ms REAL, address TEXT, configuration_id TEXT,
    started_at REAL, finished_at REAL, duration_ms REAL,
    PRIMARY KEY (ts, target_id)
);
CREATE INDEX IF NOT EXISTS probe_samples_target_ts ON probe_samples(target_id, ts DESC);
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, severity TEXT NOT NULL,
    started_at REAL NOT NULL, ended_at REAL, duration_seconds REAL,
    status TEXT NOT NULL, affected_targets TEXT NOT NULL,
    max_latency_ms REAL, loss_pct REAL, bandwidth_mbps REAL,
    classification TEXT, fault_domain TEXT, confidence TEXT,
    evidence TEXT NOT NULL, contradictions TEXT NOT NULL, missing_measurements TEXT NOT NULL,
    configuration_id TEXT, recovered_at REAL, classifier_version TEXT
);
CREATE INDEX IF NOT EXISTS incidents_started_at ON incidents(started_at DESC);
CREATE TABLE IF NOT EXISTS rf_samples (
    ts REAL NOT NULL, interface TEXT NOT NULL, bssid TEXT NOT NULL,
    ssid TEXT, node_name TEXT, band TEXT, frequency_mhz REAL,
    channel INTEGER, channel_width_mhz INTEGER, signal_dbm REAL,
    quality TEXT, scan_mode TEXT, PRIMARY KEY (ts, bssid)
);
CREATE INDEX IF NOT EXISTS rf_samples_ts ON rf_samples(ts DESC);
CREATE TABLE IF NOT EXISTS rf_scans (
    started_at REAL PRIMARY KEY, completed_at REAL NOT NULL, interface TEXT NOT NULL,
    status TEXT NOT NULL, scan_mode TEXT NOT NULL, duration_ms REAL,
    result_count INTEGER NOT NULL, error TEXT, network_state_preserved INTEGER,
    network_state_before TEXT, network_state_after TEXT
);
CREATE INDEX IF NOT EXISTS rf_scans_completed_at ON rf_scans(completed_at DESC);
CREATE TABLE IF NOT EXISTS configuration_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, node_name TEXT NOT NULL,
    event_type TEXT NOT NULL, previous_value TEXT, new_value TEXT, notes TEXT,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS configuration_events_ts ON configuration_events(ts DESC);
CREATE TABLE IF NOT EXISTS ai_analyses (
    id INTEGER PRIMARY KEY AUTOINCREMENT, created_at REAL NOT NULL,
    window_start REAL NOT NULL, window_end REAL NOT NULL,
    model TEXT NOT NULL, prompt_version TEXT NOT NULL, input_hash TEXT NOT NULL,
    status TEXT NOT NULL, input_json TEXT NOT NULL, output_json TEXT, error TEXT
);
CREATE INDEX IF NOT EXISTS ai_analyses_lookup
    ON ai_analyses(input_hash,model,prompt_version,status,created_at DESC);
"""


class Database:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self._local = threading.local()
        with self.connection() as conn:
            conn.executescript(SCHEMA)
            self._ensure_column(conn, "probe_samples", "started_at", "REAL")
            self._ensure_column(conn, "probe_samples", "finished_at", "REAL")
            self._ensure_column(conn, "probe_samples", "duration_ms", "REAL")
            self._ensure_column(conn, "incidents", "classifier_version", "TEXT")
            self._ensure_column(conn, "rf_samples", "hidden", "INTEGER")
            self._ensure_column(conn, "rf_samples", "mapping_status", "TEXT")
            self._ensure_column(conn, "rf_samples", "network_role", "TEXT")
            self._ensure_column(conn, "rf_samples", "scan_started_at", "REAL")
            self._ensure_column(conn, "rf_samples", "scan_completed_at", "REAL")
            self._ensure_column(conn, "rf_samples", "scan_duration_ms", "REAL")
            conn.execute("""UPDATE incidents SET status='legacy_unverified'
                            WHERE classifier_version IS NULL AND status='active'""")
            self._sanitize_legacy_process_metadata(conn)

    @staticmethod
    def _ensure_column(conn: sqlite3.Connection, table: str, column: str, declaration: str) -> None:
        columns = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
        if column not in columns:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {declaration}")

    @staticmethod
    def _sanitize_legacy_process_metadata(conn: sqlite3.Connection) -> None:
        for row in conn.execute("SELECT DISTINCT name FROM process_samples"):
            original = row[0]
            safe = sanitize_application_name(original)
            if safe != original:
                conn.execute("UPDATE process_samples SET name=? WHERE name=?", (safe, original))
        for event_id, payload in conn.execute("SELECT id,top_processes FROM events"):
            try:
                processes = json.loads(payload)
            except (TypeError, json.JSONDecodeError):
                continue
            changed = False
            for process in processes:
                safe = sanitize_application_name(process.get("name"))
                if safe != process.get("name"):
                    process["name"] = safe
                    changed = True
            if changed:
                conn.execute("UPDATE events SET top_processes=? WHERE id=?",
                             (json.dumps(processes, ensure_ascii=False), event_id))

    def connection(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self.path, timeout=10)
            conn.row_factory = sqlite3.Row
            self._local.conn = conn
        return conn

    def close(self) -> None:
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            conn.close()
            self._local.conn = None

    def cached_ai_analysis(self, input_hash: str, model: str,
                           prompt_version: str) -> dict[str, Any] | None:
        row = self.connection().execute(
            """SELECT * FROM ai_analyses
               WHERE input_hash=? AND model=? AND prompt_version=? AND status='success'
               ORDER BY created_at DESC LIMIT 1""",
            (input_hash, model, prompt_version),
        ).fetchone()
        if row is None:
            return None
        item = dict(row)
        item["analysis"] = json.loads(item.pop("output_json") or "{}")
        item.pop("input_json", None)
        return item

    def add_ai_analysis(self, *, window_start: float, window_end: float, model: str,
                        prompt_version: str, input_hash: str, status: str,
                        input_payload: dict[str, Any], output: dict[str, Any] | None = None,
                        error: str | None = None) -> int:
        cursor = self.connection().execute(
            """INSERT INTO ai_analyses
               (created_at,window_start,window_end,model,prompt_version,input_hash,
                status,input_json,output_json,error)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (time.time(), window_start, window_end, model, prompt_version, input_hash,
             status, json.dumps(input_payload, ensure_ascii=False, separators=(",", ":")),
             json.dumps(output, ensure_ascii=False, separators=(",", ":")) if output else None,
             error[:1000] if error else None),
        )
        self.connection().commit()
        return int(cursor.lastrowid)

    @staticmethod
    def _ai_row(row: sqlite3.Row, include_input: bool = False) -> dict[str, Any]:
        item = dict(row)
        output = json.loads(item.pop("output_json") or "{}")
        input_payload = json.loads(item.pop("input_json") or "{}")
        item["analysis"] = output
        item["summary"] = (output.get("summary") or {}).get("text")
        item["observation_count"] = len(output.get("observations") or [])
        item["hypothesis_count"] = len(output.get("hypotheses") or [])
        item["source_counts"] = input_payload.get("source_counts") or {}
        if include_input:
            item["input_payload"] = input_payload
        return item

    def ai_analysis_history(self, limit: int = 30) -> list[dict[str, Any]]:
        rows = self.connection().execute(
            "SELECT * FROM ai_analyses ORDER BY created_at DESC LIMIT ?",
            (min(100, max(1, limit)),),
        ).fetchall()
        return [self._ai_row(row) for row in rows]

    def ai_analysis_comparison(self, baseline_id: int,
                               comparison_id: int) -> dict[str, Any] | None:
        rows = self.connection().execute(
            "SELECT * FROM ai_analyses WHERE id IN (?, ?)",
            (baseline_id, comparison_id),
        ).fetchall()
        by_id = {int(row["id"]): self._ai_row(row, include_input=True) for row in rows}
        if baseline_id not in by_id or comparison_id not in by_id:
            return None
        baseline, comparison = by_id[baseline_id], by_id[comparison_id]

        def period_summary(item: dict[str, Any]) -> dict[str, Any]:
            catalog = item["input_payload"].get("evidence_catalog") or []
            entry = next((value for value in catalog
                          if value.get("id") == "period:summary"), {})
            return entry.get("data") if isinstance(entry.get("data"), dict) else {}

        def classifications(item: dict[str, Any]) -> list[str]:
            values = set()
            for entry in item["input_payload"].get("evidence_catalog") or []:
                if entry.get("kind") != "classified_incident":
                    continue
                data = entry.get("data") if isinstance(entry.get("data"), dict) else {}
                label = str(data.get("classification") or data.get("fault_domain") or "").strip()
                if label:
                    values.add(label)
            return sorted(values)

        first_summary, second_summary = period_summary(baseline), period_summary(comparison)
        metric_specs = (
            ("samples", "Network samples", ""),
            ("coverage_hours", "Πραγματική κάλυψη", " h"),
            ("total_gb", "Όγκος κίνησης", " GB"),
            ("peak_mbps", "Peak bandwidth", " Mbps"),
            ("gateway_ms", "Gateway latency", " ms"),
            ("internet_ms", "Internet latency", " ms"),
            ("gateway_loss_pct", "Απώλειες gateway", "%"),
            ("internet_loss_pct", "Απώλειες Internet", "%"),
            ("spikes", "Spikes", ""),
        )
        metrics = []
        for key, label, unit in metric_specs:
            left, right = first_summary.get(key), second_summary.get(key)
            delta = (float(right) - float(left)
                     if isinstance(left, (int, float)) and isinstance(right, (int, float)) else None)
            metrics.append({"key": key, "label": label, "unit": unit,
                            "baseline": left, "comparison": right, "delta": delta})

        first_classes, second_classes = classifications(baseline), classifications(comparison)
        overlap = max(0.0, min(float(baseline["window_end"]), float(comparison["window_end"])) -
                      max(float(baseline["window_start"]), float(comparison["window_start"])))
        shorter = max(1.0, min(float(baseline["window_end"]) - float(baseline["window_start"]),
                               float(comparison["window_end"]) - float(comparison["window_start"])))
        limitations = [
            "Η σύγκριση είναι περιγραφική και δεν αποδεικνύει ότι μια αλλαγή προκάλεσε τη διαφορά.",
            "Οι μεταβολές υπολογίζονται από τα αποθηκευμένα measurements, όχι από τη διατύπωση του LLM.",
        ]
        overlap_pct = 100 * overlap / shorter
        if overlap_pct > 0:
            limitations.append(
                f"Τα δύο χρονικά παράθυρα επικαλύπτονται κατά {overlap_pct:.1f}%, άρα δεν είναι ανεξάρτητα."
            )
        if baseline["model"] != comparison["model"] or baseline["prompt_version"] != comparison["prompt_version"]:
            limitations.append("Διαφέρει το μοντέλο ή η prompt version· οι λεκτικές αναλύσεις δεν είναι άμεσα συγκρίσιμες.")
        for item in (baseline, comparison):
            item.pop("input_payload", None)
        return {
            "baseline": baseline, "comparison": comparison, "metrics": metrics,
            "classifications": {
                "baseline": first_classes, "comparison": second_classes,
                "added": sorted(set(second_classes) - set(first_classes)),
                "removed": sorted(set(first_classes) - set(second_classes)),
            },
            "window_overlap_pct": overlap_pct,
            "limitations": limitations,
        }

    def add_sample(self, sample: dict[str, Any], processes: list[dict[str, Any]]) -> None:
        conn = self.connection()
        conn.execute(
            "INSERT OR REPLACE INTO samples VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                sample["ts"], sample["rx_mbps"], sample["tx_mbps"],
                sample["gateway_ms"], int(sample["gateway_ok"]),
                sample["internet_ms"], int(sample["internet_ok"]),
            ),
        )
        conn.executemany(
            "INSERT INTO process_samples VALUES (?, ?, ?, ?, ?)",
            [(sample["ts"], p["name"], p.get("pid"), p["rx_kbps"], p["tx_kbps"]) for p in processes],
        )
        conn.commit()

    def add_event(self, event: dict[str, Any]) -> None:
        conn = self.connection()
        conn.execute(
            """INSERT INTO events
               (ts, kind, total_mbps, threshold_mbps, rx_mbps, tx_mbps,
                top_processes, gateway_ms, internet_ms)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                event["ts"], event["kind"], event["total_mbps"], event["threshold_mbps"],
                event["rx_mbps"], event["tx_mbps"], json.dumps(event["top_processes"]),
                event["gateway_ms"], event["internet_ms"],
            ),
        )
        conn.commit()

    def sync_targets(self, targets: list[dict[str, Any]]) -> None:
        now = time.time()
        conn = self.connection()
        conn.executemany(
            """INSERT INTO monitor_targets VALUES (?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(id) DO UPDATE SET name=excluded.name, type=excluded.type,
               address=excluded.address, enabled=excluded.enabled,
               warning_ms=excluded.warning_ms, critical_ms=excluded.critical_ms,
               updated_at=excluded.updated_at""",
            [(t["id"], t["name"], t["type"], t.get("resolved_address") or t.get("address"),
              int(t.get("enabled", True)), t.get("warning_ms", 100),
              t.get("critical_ms", 250), now) for t in targets],
        )
        conn.commit()

    def ensure_configuration(self, config: dict[str, Any]) -> str:
        config_id = str(config.get("id") or "config-a")
        self.connection().execute(
            """INSERT OR IGNORE INTO network_configurations
               (id, name, description, connection_type, notes, activated_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (config_id, config.get("name", config_id), config.get("description"),
             config.get("connection_type"), config.get("notes"), time.time()),
        )
        self.connection().commit()
        return config_id

    def add_configuration_event(self, event: dict[str, Any]) -> dict[str, Any]:
        created_at = time.time()
        cursor = self.connection().execute(
            """INSERT INTO configuration_events
               (ts,node_name,event_type,previous_value,new_value,notes,created_at)
               VALUES (?,?,?,?,?,?,?)""",
            (event["ts"], event["node_name"], event["event_type"],
             event.get("previous_value"), event.get("new_value"),
             event.get("notes"), created_at),
        )
        self.connection().commit()
        return {"id": int(cursor.lastrowid), **event, "created_at": created_at}

    def configuration_events(self, since: float = 0, limit: int = 500) -> list[dict[str, Any]]:
        rows = self.connection().execute(
            "SELECT * FROM configuration_events WHERE ts>=? ORDER BY ts DESC,id DESC LIMIT ?",
            (since, limit),
        ).fetchall()
        return [dict(row) for row in rows]

    def add_probe_samples(self, ts: float, results: list[dict[str, Any]], configuration_id: str) -> None:
        self.connection().executemany(
            """INSERT OR REPLACE INTO probe_samples
               (ts, target_id, status, latency_ms, address, configuration_id,
                started_at, finished_at, duration_ms)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            [(ts, r["id"], r["status"], r.get("latency_ms"), r.get("resolved_address"),
              configuration_id, r.get("started_at"), r.get("finished_at"),
              r.get("duration_ms")) for r in results],
        )
        self.connection().commit()

    def create_incident(self, incident: dict[str, Any]) -> int:
        cur = self.connection().execute(
            """INSERT INTO incidents
               (kind,severity,started_at,status,affected_targets,max_latency_ms,loss_pct,
                bandwidth_mbps,classification,fault_domain,confidence,evidence,
                contradictions,missing_measurements,configuration_id,classifier_version)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (incident["kind"], incident["severity"], incident["started_at"], "active",
             json.dumps(incident["affected_targets"]), incident.get("max_latency_ms"),
             incident.get("loss_pct"), incident.get("bandwidth_mbps"),
             incident.get("classification"), incident.get("fault_domain"),
             incident.get("confidence"), json.dumps(incident.get("evidence", []), ensure_ascii=False),
             json.dumps(incident.get("contradictions", []), ensure_ascii=False),
             json.dumps(incident.get("missing_measurements", []), ensure_ascii=False),
             incident.get("configuration_id"), incident.get("classifier_version")),
        )
        self.connection().commit()
        return int(cur.lastrowid)

    def update_incident(self, incident_id: int, incident: dict[str, Any]) -> None:
        self.connection().execute(
            """UPDATE incidents SET severity=?, affected_targets=?, max_latency_ms=?,
               bandwidth_mbps=?, classification=?, fault_domain=?, confidence=?, evidence=?,
               contradictions=?, missing_measurements=? WHERE id=?""",
            (incident["severity"], json.dumps(incident["affected_targets"]),
             incident.get("max_latency_ms"), incident.get("bandwidth_mbps"),
             incident.get("classification"), incident.get("fault_domain"), incident.get("confidence"),
             json.dumps(incident.get("evidence", []), ensure_ascii=False),
             json.dumps(incident.get("contradictions", []), ensure_ascii=False),
             json.dumps(incident.get("missing_measurements", []), ensure_ascii=False), incident_id),
        )
        self.connection().commit()

    def close_incident(self, incident_id: int, ended_at: float, started_at: float) -> None:
        self.connection().execute(
            """UPDATE incidents SET status='recovered', ended_at=?, recovered_at=?,
               duration_seconds=? WHERE id=?""",
            (ended_at, ended_at, max(0, ended_at - started_at), incident_id),
        )
        self.connection().commit()

    def incidents(self, since: float, limit: int = 200) -> list[dict[str, Any]]:
        rows = self.connection().execute(
            "SELECT * FROM incidents WHERE started_at >= ? ORDER BY started_at DESC LIMIT ?",
            (since, limit),
        ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            for key in ("affected_targets", "evidence", "contradictions", "missing_measurements"):
                item[key] = json.loads(item[key] or "[]")
            result.append(item)
        return result

    @staticmethod
    def _percentile(values: list[float], percentile: float) -> float | None:
        if not values:
            return None
        values = sorted(values)
        position = (len(values) - 1) * percentile
        low, high = int(position), min(len(values) - 1, int(position) + 1)
        return values[low] + (values[high] - values[low]) * (position - low)

    def probe_statistics(self, since: float) -> list[dict[str, Any]]:
        targets = [dict(r) for r in self.connection().execute("SELECT * FROM monitor_targets ORDER BY rowid")]
        stats = []
        for target in targets:
            rows = [dict(r) for r in self.connection().execute(
                "SELECT ts,status,latency_ms FROM probe_samples WHERE target_id=? AND ts>=? ORDER BY ts",
                (target["id"], since),
            )]
            measured = [r for r in rows if r["status"] not in ("disabled", "unconfigured", "unknown", "stale")]
            values = [float(r["latency_ms"]) for r in measured if r["status"] == "success" and r["latency_ms"] is not None]
            failures = len(measured) - len(values)
            consecutive = longest = run = 0
            for row in measured:
                run = 0 if row["status"] == "success" else run + 1
                longest = max(longest, run)
            consecutive = run
            jitter = statistics.fmean(abs(b - a) for a, b in zip(values, values[1:])) if len(values) > 1 else None
            target.update({
                "records": len(rows), "samples": len(measured), "successes": len(values), "failures": failures,
                "status_counts": {status: sum(1 for r in rows if r["status"] == status)
                                  for status in sorted({r["status"] for r in rows})},
                "loss_pct": 100 * failures / len(measured) if measured else None,
                "availability_pct": 100 * len(values) / len(measured) if measured else None,
                "monitoring_coverage_pct": 100 * len(measured) / len(rows) if rows else 0,
                "min_ms": min(values) if values else None, "max_ms": max(values) if values else None,
                "mean_ms": statistics.fmean(values) if values else None,
                "p50_ms": self._percentile(values, .50), "p95_ms": self._percentile(values, .95),
                "p99_ms": self._percentile(values, .99), "jitter_ms": jitter,
                "consecutive_failures": consecutive, "longest_failure_run": longest,
                "first_record_ts": rows[0]["ts"] if rows else None,
                "last_record_ts": rows[-1]["ts"] if rows else None,
                "last_status": rows[-1]["status"] if rows else "unknown",
                "first_measured_ts": measured[0]["ts"] if measured else None,
                "last_measured_ts": measured[-1]["ts"] if measured else None,
                "monitoring_seconds": (measured[-1]["ts"] - measured[0]["ts"]) if len(measured) > 1 else 0,
            })
            stats.append(target)
        return stats

    def probe_series(self, since: float, limit: int = 4000) -> list[dict[str, Any]]:
        rows = self.connection().execute(
            "SELECT * FROM probe_samples WHERE ts>=? ORDER BY ts DESC LIMIT ?", (since, limit)
        ).fetchall()
        return [dict(row) for row in reversed(rows)]

    def raw_probe_results(self, since: float, limit: int = 500) -> list[dict[str, Any]]:
        rows = self.connection().execute(
            """SELECT ts,target_id,status,latency_ms,address,configuration_id,
                      started_at,finished_at,duration_ms
               FROM probe_samples WHERE ts>=? ORDER BY ts DESC,target_id LIMIT ?""",
            (since, limit),
        ).fetchall()
        return [dict(row) for row in rows]

    def add_rf_scan(self, scan: dict[str, Any]) -> None:
        self.connection().execute(
            """INSERT OR REPLACE INTO rf_scans
               (started_at,completed_at,interface,status,scan_mode,duration_ms,result_count,
                error,network_state_preserved,network_state_before,network_state_after)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (scan["started_at"], scan["completed_at"], scan.get("interface", "unknown"),
             scan.get("status", "failed"), scan.get("scan_mode", "passive"),
             scan.get("duration_ms"), len(scan.get("readings", [])), scan.get("error"),
             int(scan.get("network_state_preserved", False)),
             json.dumps(scan.get("network_state_before", {})),
             json.dumps(scan.get("network_state_after", {}))),
        )
        self.connection().commit()

    def add_rf_samples(self, ts: float, interface: str, readings: list[dict[str, Any]],
                       scan_mode: str = "passive", scan: dict[str, Any] | None = None) -> None:
        if not readings:
            return
        self.connection().executemany(
            """INSERT OR REPLACE INTO rf_samples
               (ts,interface,bssid,ssid,node_name,band,frequency_mhz,channel,
                channel_width_mhz,signal_dbm,quality,scan_mode,hidden,mapping_status,
                network_role,scan_started_at,scan_completed_at,scan_duration_ms)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            [(ts, interface, item["bssid"], item.get("ssid"), item.get("node_name"),
              item.get("band"), item.get("frequency_mhz"), item.get("channel"),
              item.get("channel_width_mhz"), item.get("signal_dbm"), item.get("quality"),
              scan_mode, int(item.get("hidden", False)), item.get("mapping_status"),
              item.get("network_role"), (scan or {}).get("started_at"),
              (scan or {}).get("completed_at"), (scan or {}).get("duration_ms"))
             for item in readings],
        )
        self.connection().commit()

    def rf_history(self, since: float, limit: int | None = 5000) -> list[dict[str, Any]]:
        sql = "SELECT * FROM rf_samples WHERE ts>=? ORDER BY ts DESC,bssid"
        params: tuple[Any, ...] = (since,)
        if limit is not None:
            sql += " LIMIT ?"
            params += (limit,)
        rows = self.connection().execute(sql, params).fetchall()
        return [dict(row) for row in reversed(rows)]

    def rf_scans(self, since: float, limit: int = 1000) -> list[dict[str, Any]]:
        rows = self.connection().execute(
            "SELECT * FROM rf_scans WHERE completed_at>=? ORDER BY completed_at DESC LIMIT ?",
            (since, limit),
        ).fetchall()
        result = []
        for row in reversed(rows):
            item = dict(row)
            item["network_state_before"] = json.loads(item["network_state_before"] or "{}")
            item["network_state_after"] = json.loads(item["network_state_after"] or "{}")
            result.append(item)
        return result

    def rf_statistics(self, since: float) -> list[dict[str, Any]]:
        # Statistics must use the complete requested population.  The 5,000-row
        # history cap is only a transport/UI safeguard and must not affect N,
        # coverage or distribution values.
        samples = self.rf_history(since, limit=None)
        successful_scans = self.connection().execute(
            "SELECT COUNT(*) FROM rf_scans WHERE completed_at>=? AND status='success'", (since,)
        ).fetchone()[0]
        legacy_observation_cycles = self.connection().execute(
            "SELECT COUNT(DISTINCT ts) FROM rf_samples WHERE ts>=?", (since,)
        ).fetchone()[0]
        observation_opportunities = max(successful_scans, legacy_observation_cycles)
        groups: dict[tuple[Any, ...], list[dict[str, Any]]] = {}
        for row in samples:
            if row.get("signal_dbm") is None:
                continue
            key = (row.get("node_name"), row.get("band"), row.get("bssid"))
            groups.setdefault(key, []).append(row)
        output = []
        for (node_name, band, bssid), rows in groups.items():
            values = [float(row["signal_dbm"]) for row in rows]
            output.append({
                "node_name": node_name, "band": band, "bssid": bssid,
                "mapping_status": rows[-1].get("mapping_status") or "legacy_unverified",
                "network_role": rows[-1].get("network_role") or "unknown",
                "latest_rssi": values[-1], "minimum_rssi": min(values),
                "maximum_rssi": max(values), "mean_rssi": statistics.fmean(values),
                "median_rssi": statistics.median(values),
                "stddev_rssi": statistics.pstdev(values) if len(values) > 1 else 0.0,
                "samples": len(values), "last_seen": rows[-1]["ts"],
                "observation_coverage_pct": min(100.0, 100 * len(values) / observation_opportunities)
                if observation_opportunities else None,
            })
        return sorted(output, key=lambda item: (item.get("node_name") or "~", item.get("band") or "", item["bssid"]))

    def rf_scan_summary(self, since: float) -> dict[str, Any]:
        row = self.connection().execute(
            """SELECT COUNT(*) AS scans,
                      SUM(CASE WHEN status='success' THEN 1 ELSE 0 END) AS successful,
                      SUM(CASE WHEN status!='success' THEN 1 ELSE 0 END) AS failed,
                      MIN(completed_at) AS first_scan,
                      MAX(completed_at) AS last_scan
               FROM rf_scans WHERE completed_at>=?""",
            (since,),
        ).fetchone()
        return {key: row[key] for key in row.keys()}

    def rf_timeline(self, since: float) -> dict[str, Any]:
        """Return compact, independent RF series without fabricating samples.

        Only mapped mesh radios are graphed by default.  Every stored observation
        remains a distinct point, so a missing radio observation produces a real
        time gap instead of an interpolated value.
        """
        rows = self.connection().execute(
            """SELECT ts,bssid,node_name,band,signal_dbm,channel,channel_width_mhz,
                      mapping_status,network_role
               FROM rf_samples
               WHERE ts>=? AND node_name IS NOT NULL AND signal_dbm IS NOT NULL
               ORDER BY bssid,ts""",
            (since,),
        ).fetchall()
        grouped: dict[str, dict[str, Any]] = {}
        channel_changes: list[dict[str, Any]] = []
        previous_channel: dict[str, int | None] = {}
        timestamps: list[float] = []
        for row in rows:
            item = dict(row)
            bssid = item["bssid"]
            series = grouped.setdefault(bssid, {
                "bssid": bssid, "node_name": item["node_name"], "band": item["band"],
                "mapping_status": item["mapping_status"] or "legacy_unverified",
                "network_role": item["network_role"] or "unknown", "points": [],
            })
            series["points"].append({
                "ts": item["ts"], "rssi": item["signal_dbm"],
                "channel": item["channel"], "width_mhz": item["channel_width_mhz"],
            })
            timestamps.append(float(item["ts"]))
            old_channel = previous_channel.get(bssid)
            new_channel = item["channel"]
            if old_channel is not None and new_channel is not None and new_channel != old_channel:
                channel_changes.append({
                    "ts": item["ts"], "bssid": bssid, "node_name": item["node_name"],
                    "band": item["band"], "from_channel": old_channel,
                    "to_channel": new_channel,
                })
            previous_channel[bssid] = new_channel

        scan_times = [float(row[0]) for row in self.connection().execute(
            "SELECT completed_at FROM rf_scans WHERE completed_at>=? AND status='success' ORDER BY completed_at",
            (since,),
        )]
        intervals = [b - a for a, b in zip(scan_times, scan_times[1:]) if 0 < b - a < 3600]
        cadence = statistics.median(intervals) if intervals else None
        return {
            "series": sorted(grouped.values(), key=lambda item: (
                item.get("node_name") or "~", item.get("band") or "", item["bssid"])),
            "channel_changes": channel_changes,
            "observations": len(rows),
            "first_observation": min(timestamps) if timestamps else None,
            "last_observation": max(timestamps) if timestamps else None,
            "scan_cadence_seconds": cadence,
            "gap_threshold_seconds": max(180.0, cadence * 1.6) if cadence else 300.0,
        }

    def network_timeline(self, since: float, max_points: int = 1000) -> dict[str, Any]:
        now = time.time()
        bucket_seconds = max(10, math.ceil(max(1, now - since) / max_points))
        rows = self.connection().execute(
            """SELECT CAST((ts-?)/? AS INTEGER) AS bucket,
                      AVG(ts) AS ts, COUNT(*) AS samples,
                      AVG(rx_mbps) AS rx_mbps, AVG(tx_mbps) AS tx_mbps,
                      AVG(CASE WHEN gateway_ok=1 THEN gateway_ms END) AS gateway_ms,
                      AVG(CASE WHEN internet_ok=1 THEN internet_ms END) AS internet_ms,
                      100.0*(1.0-AVG(gateway_ok)) AS gateway_loss_pct,
                      100.0*(1.0-AVG(internet_ok)) AS internet_loss_pct
               FROM samples WHERE ts>=? GROUP BY bucket ORDER BY bucket""",
            (since, bucket_seconds, since),
        ).fetchall()
        return {
            "bucket_seconds": bucket_seconds,
            "points": [dict(row) for row in rows],
            "samples": sum(int(row["samples"]) for row in rows),
        }

    def rf_network_correlations(self, since: float, rf_interval: float,
                                sample_interval: float,
                                mappings: list[dict[str, Any]]) -> dict[str, Any]:
        """Correlate only measured anomalies with complete RF scan provenance."""
        network_rows = [dict(row) for row in self.connection().execute(
            """SELECT * FROM samples WHERE ts>=? AND
                      (gateway_ok=0 OR internet_ok=0 OR gateway_ms>=30 OR internet_ms>=100)
               ORDER BY ts""", (since,),
        )]
        probe_rows = [dict(row) for row in self.connection().execute(
            """SELECT p.*,t.name,t.type,t.warning_ms,t.critical_ms
               FROM probe_samples p LEFT JOIN monitor_targets t ON t.id=p.target_id
               WHERE p.ts>=? AND
                     (p.status IN ('timeout','error','unreachable','failed') OR
                      (p.status='success' AND p.latency_ms>=t.warning_ms))
               ORDER BY p.ts,p.target_id""", (since,),
        )]
        rf_rows = self.rf_history(since, limit=None)
        scans = self.rf_scans(since, limit=20000)
        return correlate_rf_network(network_rows, probe_rows, rf_rows, scans, mappings,
                                    rf_interval=rf_interval,
                                    sample_interval=sample_interval)

    def _comparison_window(self, start: float, end: float, sample_interval: float,
                           rf_interval: float) -> dict[str, Any]:
        conn = self.connection()
        rows = [dict(row) for row in conn.execute(
            "SELECT * FROM samples WHERE ts>=? AND ts<? ORDER BY ts", (start, end)
        )]
        expected_samples = max(1, int((end - start) / max(.1, sample_interval)))
        gateway_values = [float(row["gateway_ms"]) for row in rows
                          if row["gateway_ok"] and row["gateway_ms"] is not None]
        internet_values = [float(row["internet_ms"]) for row in rows
                           if row["internet_ok"] and row["internet_ms"] is not None]
        traffic = [float(row["rx_mbps"]) + float(row["tx_mbps"]) for row in rows]

        def latency(values: list[float], ok_count: int) -> dict[str, Any]:
            return {
                "p50_ms": self._percentile(values, .50),
                "p95_ms": self._percentile(values, .95),
                "p99_ms": self._percentile(values, .99),
                "successes": len(values),
                "loss_pct": 100 * (len(rows) - ok_count) / len(rows) if rows else None,
                "availability_pct": 100 * ok_count / len(rows) if rows else None,
            }

        successful_scans = conn.execute(
            "SELECT COUNT(*) FROM rf_scans WHERE status='success' AND completed_at>=? AND completed_at<?",
            (start, end),
        ).fetchone()[0]
        expected_rf_scans = max(1, int((end - start) / max(1, rf_interval)))
        rf_rows = [dict(row) for row in conn.execute(
            """SELECT ts,node_name,band,bssid,signal_dbm FROM rf_samples
               WHERE ts>=? AND ts<? AND node_name IS NOT NULL AND signal_dbm IS NOT NULL
               ORDER BY ts""",
            (start, end),
        )]
        rf_groups: dict[tuple[str, str, str], list[float]] = {}
        for row in rf_rows:
            rf_groups.setdefault((row["node_name"], row["band"], row["bssid"]), []).append(float(row["signal_dbm"]))
        rf = [{
            "node_name": key[0], "band": key[1], "bssid": key[2], "samples": len(values),
            "mean_rssi": statistics.fmean(values), "median_rssi": statistics.median(values),
            "minimum_rssi": min(values), "maximum_rssi": max(values),
            "stddev_rssi": statistics.pstdev(values) if len(values) > 1 else 0.0,
            "coverage_pct": min(100.0, 100 * len(values) / successful_scans) if successful_scans else 0.0,
        } for key, values in sorted(rf_groups.items())]

        incident_rows = conn.execute(
            """SELECT started_at,ended_at,status FROM incidents
               WHERE status!='legacy_unverified' AND started_at<? AND COALESCE(ended_at,?)>=?""",
            (end, min(end, time.time()), start),
        ).fetchall()
        incident_duration = sum(max(0.0, min(float(row["ended_at"] or time.time()), end) -
                                            max(float(row["started_at"]), start))
                                for row in incident_rows)
        network_coverage = min(100.0, 100 * len(rows) / expected_samples)
        rf_scan_coverage = min(100.0, 100 * successful_scans / expected_rf_scans)
        return {
            "start": start, "end": end, "duration_seconds": end - start,
            "network_samples": len(rows), "expected_network_samples": expected_samples,
            "network_coverage_pct": network_coverage,
            "gateway": latency(gateway_values, sum(1 for row in rows if row["gateway_ok"])),
            "internet": latency(internet_values, sum(1 for row in rows if row["internet_ok"])),
            "traffic": {
                "avg_mbps": statistics.fmean(traffic) if traffic else None,
                "peak_mbps": max(traffic) if traffic else None,
                "avg_rx_mbps": statistics.fmean(float(row["rx_mbps"]) for row in rows) if rows else None,
                "avg_tx_mbps": statistics.fmean(float(row["tx_mbps"]) for row in rows) if rows else None,
            },
            "incidents": {"count": len(incident_rows), "duration_seconds": incident_duration},
            "rf": rf, "successful_rf_scans": successful_scans,
            "expected_rf_scans": expected_rf_scans, "rf_scan_coverage_pct": rf_scan_coverage,
            "sufficient": network_coverage >= 80 and rf_scan_coverage >= 50 and bool(rf),
        }

    def configuration_comparison(self, event_id: int, window_seconds: float,
                                 sample_interval: float, rf_interval: float,
                                 now: float | None = None) -> dict[str, Any] | None:
        event_row = self.connection().execute(
            "SELECT * FROM configuration_events WHERE id=?", (event_id,)
        ).fetchone()
        if event_row is None:
            return None
        event = dict(event_row)
        event_ts = float(event["ts"])
        current = time.time() if now is None else now
        before = self._comparison_window(event_ts - window_seconds, event_ts,
                                         sample_interval, rf_interval)
        after = self._comparison_window(event_ts, event_ts + window_seconds,
                                        sample_interval, rf_interval)
        after_complete_by_time = current >= event_ts + window_seconds
        reasons = []
        if not after_complete_by_time:
            reasons.append("Το after window δεν έχει ολοκληρωθεί ακόμη.")
        if before["network_coverage_pct"] < 80 or after["network_coverage_pct"] < 80:
            reasons.append("Η κάλυψη network samples είναι χαμηλότερη από 80%.")
        if before["rf_scan_coverage_pct"] < 50 or after["rf_scan_coverage_pct"] < 50:
            reasons.append("Η κάλυψη επιτυχών RF scans είναι χαμηλότερη από 50%.")
        if not before["rf"] or not after["rf"]:
            reasons.append("Λείπουν RF observations σε ένα από τα δύο παράθυρα.")
        sufficient = after_complete_by_time and before["sufficient"] and after["sufficient"]
        return {
            "event": event, "window_seconds": window_seconds,
            "before": before, "after": after, "sufficient": sufficient,
            "limitations": reasons,
        }

    def history(self, since: float, limit: int = 1800) -> list[dict[str, Any]]:
        rows = self.connection().execute(
            "SELECT * FROM samples WHERE ts >= ? ORDER BY ts DESC LIMIT ?", (since, limit)
        ).fetchall()
        return [dict(row) for row in reversed(rows)]

    def recent_processes(self, since: float) -> list[dict[str, Any]]:
        rows = self.connection().execute(
            """SELECT name, MAX(pid) AS pid, AVG(rx_kbps) AS rx_kbps,
                      AVG(tx_kbps) AS tx_kbps
               FROM process_samples WHERE ts >= ? GROUP BY name
               ORDER BY (AVG(rx_kbps) + AVG(tx_kbps)) DESC LIMIT 15""",
            (since,),
        ).fetchall()
        return [dict(row) for row in rows]

    def events(self, since: float, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.connection().execute(
            "SELECT * FROM events WHERE ts >= ? ORDER BY ts DESC LIMIT ?", (since, limit)
        ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["top_processes"] = json.loads(item["top_processes"])
            result.append(item)
        return result

    def analysis(self, since: float, sample_interval: float) -> dict[str, Any]:
        conn = self.connection()
        max_gap = max(10.0, sample_interval * 3)
        daily_rows = conn.execute(
            """WITH ordered AS (
                   SELECT ts, rx_mbps, tx_mbps, gateway_ms, gateway_ok,
                          internet_ms, internet_ok,
                          LEAD(ts) OVER (ORDER BY ts) AS next_ts
                   FROM samples WHERE ts >= ?
               )
               SELECT date(ts, 'unixepoch', 'localtime') AS day,
                      COUNT(*) AS samples,
                      AVG(rx_mbps) AS avg_rx_mbps,
                      AVG(tx_mbps) AS avg_tx_mbps,
                      MAX(rx_mbps + tx_mbps) AS peak_mbps,
                      AVG(gateway_ms) AS gateway_ms,
                      AVG(internet_ms) AS internet_ms,
                      100.0 * AVG(CASE WHEN gateway_ok = 0 THEN 1.0 ELSE 0.0 END) AS gateway_loss_pct,
                      100.0 * AVG(CASE WHEN internet_ok = 0 THEN 1.0 ELSE 0.0 END) AS internet_loss_pct,
                      SUM((rx_mbps + tx_mbps) *
                          CASE WHEN next_ts IS NULL OR next_ts <= ts OR next_ts - ts > ?
                               THEN ? ELSE next_ts - ts END) / 8000.0 AS total_gb
                      ,SUM(CASE WHEN next_ts IS NULL OR next_ts <= ts OR next_ts - ts > ?
                                THEN ? ELSE next_ts - ts END) AS active_seconds
               FROM ordered GROUP BY day ORDER BY day""",
            (since, max_gap, sample_interval, max_gap, sample_interval),
        ).fetchall()
        daily = [dict(row) for row in daily_rows]

        event_rows = conn.execute(
            """SELECT date(ts, 'unixepoch', 'localtime') AS day, COUNT(*) AS spikes
               FROM events WHERE ts >= ? GROUP BY day""",
            (since,),
        ).fetchall()
        event_counts = {row["day"]: row["spikes"] for row in event_rows}
        for row in daily:
            row["spikes"] = event_counts.get(row["day"], 0)

        hourly = [dict(row) for row in conn.execute(
            """SELECT CAST(strftime('%H', ts, 'unixepoch', 'localtime') AS INTEGER) AS hour,
                      COUNT(*) AS samples,
                      AVG(rx_mbps + tx_mbps) AS avg_mbps,
                      MAX(rx_mbps + tx_mbps) AS peak_mbps,
                      AVG(gateway_ms) AS gateway_ms,
                      AVG(internet_ms) AS internet_ms,
                      100.0 * AVG(CASE WHEN internet_ok = 0 THEN 1.0 ELSE 0.0 END) AS loss_pct
               FROM samples WHERE ts >= ? GROUP BY hour ORDER BY hour""",
            (since,),
        ).fetchall()]

        applications = [dict(row) for row in conn.execute(
            """SELECT name, MAX(pid) AS pid,
                      AVG(rx_kbps + tx_kbps) AS avg_kbps,
                      MAX(rx_kbps + tx_kbps) AS peak_kbps,
                      SUM((rx_kbps + tx_kbps) * ?) / 1000000.0 AS estimated_gb
               FROM process_samples WHERE ts >= ? GROUP BY name
               ORDER BY estimated_gb DESC LIMIT 12""",
            (sample_interval, since),
        ).fetchall()]

        summary_row = conn.execute(
            """SELECT COUNT(*) AS samples, MIN(ts) AS first_ts, MAX(ts) AS last_ts,
                      AVG(gateway_ms) AS gateway_ms, AVG(internet_ms) AS internet_ms,
                      MAX(rx_mbps + tx_mbps) AS peak_mbps,
                      100.0 * AVG(CASE WHEN gateway_ok = 0 THEN 1.0 ELSE 0.0 END) AS gateway_loss_pct,
                      100.0 * AVG(CASE WHEN internet_ok = 0 THEN 1.0 ELSE 0.0 END) AS internet_loss_pct
               FROM samples WHERE ts >= ?""",
            (since,),
        ).fetchone()
        summary = dict(summary_row)
        summary["total_gb"] = sum(row.get("total_gb") or 0 for row in daily)
        summary["spikes"] = sum(row.get("spikes") or 0 for row in daily)
        summary["coverage_hours"] = sum(row.get("active_seconds") or 0 for row in daily) / 3600
        # NetHogs and interface counters are sampled independently. Calibrate
        # application estimates so their sum can never exceed observed traffic.
        app_total = sum(row.get("estimated_gb") or 0 for row in applications)
        if app_total > 0 and summary["total_gb"] > 0 and app_total > summary["total_gb"]:
            scale = summary["total_gb"] / app_total
            for row in applications:
                row["estimated_gb"] *= scale
        incident_rows = conn.execute(
            "SELECT * FROM events WHERE ts >= ? ORDER BY ts DESC LIMIT 50", (since,)
        ).fetchall()
        grouped_diagnoses: dict[str, dict[str, Any]] = {}
        for row in incident_rows:
            event = dict(row)
            event["top_processes"] = json.loads(event["top_processes"])
            classified = classify_incident(event)
            key = classified["label"]
            if key not in grouped_diagnoses:
                grouped_diagnoses[key] = {"ts": event["ts"], "count": 1, **classified}
            else:
                grouped_diagnoses[key]["count"] += 1
        diagnoses = list(grouped_diagnoses.values())
        period_findings = classify_period(daily)
        return {
            "summary": summary, "daily": daily, "hourly": hourly,
            "applications": applications, "diagnoses": diagnoses,
            "period_findings": period_findings,
        }

    def prune(self, retention_days: int) -> None:
        cutoff = time.time() - retention_days * 86400
        conn = self.connection()
        conn.execute("DELETE FROM samples WHERE ts < ?", (cutoff,))
        conn.execute("DELETE FROM process_samples WHERE ts < ?", (cutoff,))
        conn.execute("DELETE FROM events WHERE ts < ?", (cutoff,))
        conn.execute("DELETE FROM probe_samples WHERE ts < ?", (cutoff,))
        conn.execute("DELETE FROM rf_samples WHERE ts < ?", (cutoff,))
        conn.execute("DELETE FROM rf_scans WHERE completed_at < ?", (cutoff,))
        conn.commit()
