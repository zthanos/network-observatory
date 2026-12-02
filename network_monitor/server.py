from __future__ import annotations

import argparse
import json
import mimetypes
import signal
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .config import load_config
from .collector import Collector
from .db import Database
from .ollama_analysis import (PROMPT_VERSION, OllamaAnalyst, OllamaError,
                              build_evidence_packet, packet_hash)


ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / "static"
CONFIGURATION_EVENT_TYPES = {
    "mesh_node_relocation", "parent_node_change", "channel_change",
    "channel_width_change", "transmit_power_change", "router_restart",
    "satellite_restart", "firmware_update", "hardware_replacement", "custom",
}


class AppServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, collector: Collector, db: Database):
        super().__init__(address, Handler)
        self.collector = collector
        self.db = db


class Handler(BaseHTTPRequestHandler):
    server: AppServer

    def log_message(self, fmt: str, *args) -> None:
        if self.path.startswith("/api/") and self.command == "GET":
            return
        super().log_message(fmt, *args)

    def send_json(self, payload, status: int = 200) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/api/live":
            self.send_json(self.server.collector.status())
            return
        if parsed.path == "/api/history":
            query = parse_qs(parsed.query)
            minutes = min(24 * 60, max(1, int(query.get("minutes", ["60"])[0])))
            since = time.time() - minutes * 60
            self.send_json({
                "samples": self.server.db.history(since),
                "processes": self.server.db.recent_processes(max(since, time.time() - 300)),
                "events": self.server.db.events(since),
            })
            return
        if parsed.path == "/api/events":
            self.send_json({"events": self.server.db.events(time.time() - 14 * 86400, 200)})
            return
        if parsed.path == "/api/probes":
            query = parse_qs(parsed.query)
            minutes = min(14 * 24 * 60, max(1, int(query.get("minutes", ["60"])[0])))
            since = time.time() - minutes * 60
            self.send_json({
                "window": {"requested_since": since, "generated_at": time.time(),
                           "requested_minutes": minutes},
                "statistics": self.server.db.probe_statistics(since),
                "series": self.server.db.probe_series(since),
                "incidents": self.server.db.incidents(since),
            })
            return
        if parsed.path == "/api/probes/raw":
            query = parse_qs(parsed.query)
            minutes = min(24 * 60, max(1, int(query.get("minutes", ["15"])[0])))
            limit = min(2000, max(1, int(query.get("limit", ["500"])[0])))
            since = time.time() - minutes * 60
            self.send_json({"window": {"requested_since": since, "generated_at": time.time(),
                                       "requested_minutes": minutes},
                            "results": self.server.db.raw_probe_results(since, limit)})
            return
        if parsed.path == "/api/rf":
            query = parse_qs(parsed.query)
            minutes = min(14 * 24 * 60, max(1, int(query.get("minutes", ["1440"])[0])))
            since = time.time() - minutes * 60
            generated_at = time.time()
            self.send_json({"window": {"requested_since": since, "generated_at": generated_at,
                                        "requested_minutes": minutes},
                            "samples": self.server.db.rf_history(since),
                            "scans": self.server.db.rf_scans(since),
                            "scan_summary": self.server.db.rf_scan_summary(since),
                            "statistics": self.server.db.rf_statistics(since),
                            "timeline": self.server.db.rf_timeline(since),
                            "network_context": self.server.db.network_timeline(since),
                            "configuration_events": self.server.db.configuration_events(since)})
            return
        if parsed.path == "/api/configuration-events":
            query = parse_qs(parsed.query)
            days = min(3650, max(1, int(query.get("days", ["30"])[0])))
            self.send_json({"events": self.server.db.configuration_events(time.time() - days * 86400)})
            return
        if parsed.path == "/api/configuration-comparison":
            query = parse_qs(parsed.query)
            try:
                event_id = int(query.get("event_id", [""])[0])
                minutes = min(24 * 60, max(15, int(query.get("minutes", ["60"])[0])))
            except ValueError:
                self.send_json({"error": "invalid_parameters"}, 400)
                return
            comparison = self.server.db.configuration_comparison(
                event_id, minutes * 60,
                self.server.collector.config.sample_interval_seconds,
                self.server.collector.config.rf_scan_interval_seconds,
            )
            if comparison is None:
                self.send_json({"error": "event_not_found"}, 404)
            else:
                self.send_json(comparison)
            return
        if parsed.path == "/api/incidents":
            query = parse_qs(parsed.query)
            days = min(14, max(1, int(query.get("days", ["10"])[0])))
            self.send_json({"incidents": self.server.db.incidents(time.time() - days * 86400)})
            return
        if parsed.path == "/api/analysis":
            query = parse_qs(parsed.query)
            days = min(14, max(1, int(query.get("days", ["10"])[0])))
            payload = self.server.db.analysis(
                time.time() - days * 86400,
                self.server.collector.config.sample_interval_seconds,
            )
            since = time.time() - days * 86400
            self.send_json({"days": days, **payload,
                            "probe_statistics": self.server.db.probe_statistics(since),
                            "network_incidents": self.server.db.incidents(since),
                            "rf_correlations": self.server.db.rf_network_correlations(
                                since,
                                self.server.collector.config.rf_scan_interval_seconds,
                                self.server.collector.config.sample_interval_seconds,
                                self.server.collector.config.rf_bssid_mappings,
                            )})
            return
        if parsed.path == "/api/ai/status":
            config = self.server.collector.config
            if not config.llm_enabled:
                self.send_json({"enabled": False, "model": config.llm_model,
                                "message": "Η τοπική AI ανάλυση είναι απενεργοποιημένη στο config."})
                return
            analyst = OllamaAnalyst(config.llm_base_url, config.llm_model,
                                    config.llm_timeout_seconds)
            self.send_json({"enabled": True, **analyst.status()})
            return
        if parsed.path == "/api/ai/history":
            query = parse_qs(parsed.query)
            limit = min(100, max(1, int(query.get("limit", ["30"])[0])))
            self.send_json({"analyses": self.server.db.ai_analysis_history(limit)})
            return
        if parsed.path == "/api/ai/compare":
            try:
                query = parse_qs(parsed.query)
                baseline_id = int(query.get("baseline_id", [""])[0])
                comparison_id = int(query.get("comparison_id", [""])[0])
                if baseline_id == comparison_id:
                    raise ValueError("different_analysis_ids_required")
            except (TypeError, ValueError):
                self.send_json({"error": "invalid_analysis_ids"}, 400)
                return
            comparison = self.server.db.ai_analysis_comparison(baseline_id, comparison_id)
            if comparison is None:
                self.send_json({"error": "analysis_not_found"}, 404)
            else:
                self.send_json(comparison)
            return
        self.serve_static(parsed.path)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/api/discovery/arp":
            self.send_json(self.server.collector.discover_satellites(active=True))
            return
        if parsed.path == "/api/configuration-events":
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 16384:
                    raise ValueError("invalid_body_size")
                payload = json.loads(self.rfile.read(length))
                event_type = str(payload.get("event_type") or "")
                node_name = str(payload.get("node_name") or "").strip()
                timestamp = float(payload.get("ts"))
                if event_type not in CONFIGURATION_EVENT_TYPES:
                    raise ValueError("invalid_event_type")
                if not node_name or len(node_name) > 80:
                    raise ValueError("invalid_node")
                if timestamp < 0 or timestamp > time.time() + 300:
                    raise ValueError("invalid_timestamp")
                event = {
                    "ts": timestamp, "node_name": node_name, "event_type": event_type,
                    "previous_value": str(payload.get("previous_value") or "").strip()[:200] or None,
                    "new_value": str(payload.get("new_value") or "").strip()[:200] or None,
                    "notes": str(payload.get("notes") or "").strip()[:1000] or None,
                }
                self.send_json({"event": self.server.db.add_configuration_event(event)}, 201)
            except (ValueError, TypeError, json.JSONDecodeError) as error:
                self.send_json({"error": str(error)}, 400)
            return
        if parsed.path == "/api/ai/analyze":
            config = self.server.collector.config
            if not config.llm_enabled:
                self.send_json({"error": "llm_disabled",
                                "message": "Ενεργοποίησε το llm_enabled στο data/config.json."}, 409)
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length < 0 or length > 4096:
                    raise ValueError("invalid_body_size")
                payload = json.loads(self.rfile.read(length) or b"{}")
                days = min(14, max(1, int(payload.get("days", 10))))
                force = bool(payload.get("force", False))
                # Stable five-minute start boundaries keep equivalent evidence cacheable;
                # the end remains the real request time so no newer sample is mislabeled.
                until = time.time()
                since = float(int(until // 300) * 300) - days * 86400
                evidence = build_evidence_packet(
                    self.server.db, since, until, config.sample_interval_seconds,
                    config.rf_scan_interval_seconds, config.rf_bssid_mappings,
                )
                digest = packet_hash(evidence)
                if not force:
                    cached = self.server.db.cached_ai_analysis(
                        digest, config.llm_model, PROMPT_VERSION,
                    )
                    if cached:
                        self.send_json({"cached": True, **cached})
                        return
                analyst = OllamaAnalyst(config.llm_base_url, config.llm_model,
                                        config.llm_timeout_seconds)
                output = analyst.analyze(evidence)
                analysis_id = self.server.db.add_ai_analysis(
                    window_start=since, window_end=until, model=config.llm_model,
                    prompt_version=PROMPT_VERSION, input_hash=digest, status="success",
                    input_payload=evidence, output=output,
                )
                self.send_json({"id": analysis_id, "created_at": time.time(),
                                "window_start": since, "window_end": until,
                                "model": config.llm_model, "prompt_version": PROMPT_VERSION,
                                "cached": False, "analysis": output})
            except (ValueError, TypeError, json.JSONDecodeError) as error:
                self.send_json({"error": "invalid_request", "message": str(error)}, 400)
            except OllamaError as error:
                self.server.db.add_ai_analysis(
                    window_start=locals().get("since", time.time()),
                    window_end=locals().get("until", time.time()), model=config.llm_model,
                    prompt_version=PROMPT_VERSION, input_hash=locals().get("digest", "unavailable"),
                    status="failed", input_payload=locals().get("evidence", {}), error=str(error),
                )
                self.send_json({"error": "ollama_error", "message": str(error)}, 503)
            return
        self.send_json({"error": "not_found"}, 404)

    def serve_static(self, url_path: str) -> None:
        relative = "index.html" if url_path == "/" else url_path.lstrip("/")
        candidate = (STATIC / relative).resolve()
        if STATIC.resolve() not in candidate.parents and candidate != STATIC.resolve():
            self.send_error(403)
            return
        if not candidate.is_file():
            self.send_error(404)
            return
        body = candidate.read_bytes()
        content_type = mimetypes.guess_type(candidate.name)[0] or "application/octet-stream"
        self.send_response(200)
        self.send_header("Content-Type", content_type + ("; charset=utf-8" if content_type.startswith("text/") else ""))
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main() -> None:
    parser = argparse.ArgumentParser(description="Τοπικό network observability dashboard")
    parser.add_argument("--demo", action="store_true", help="χρήση συνθετικών δεδομένων")
    parser.add_argument("--config", default=str(ROOT / "data" / "config.json"))
    parser.add_argument("--port", type=int, help="προσωρινή αλλαγή θύρας")
    args = parser.parse_args()

    config_path = Path(args.config).resolve()
    config = load_config(config_path)
    if args.port:
        config.port = args.port
    db_path = config_path.parent / ("network-monitor-demo.db" if args.demo else "network-monitor.db")
    db = Database(db_path)
    collector = Collector(config, db, demo=args.demo)
    collector.start()
    server = AppServer((config.host, config.port), collector, db)

    def shutdown(_signum, _frame):
        collector.stop()
        # BaseServer.shutdown must run outside the serve_forever thread.
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, shutdown)
    print(f"Network Observatory: http://{config.host}:{config.port}")
    print(f"Interface: {collector.interface} | Satellite/Gateway: {collector.satellite_ip or 'δεν βρέθηκε'}")
    if not args.demo and not collector.nethogs.available:
        print("Προειδοποίηση: εκτέλεσε με sudo για στοιχεία ανά εφαρμογή.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        collector.stop()
        server.server_close()
        db.close()


if __name__ == "__main__":
    main()
