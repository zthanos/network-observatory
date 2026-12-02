import json
import tempfile
import threading
import time
import unittest
import sqlite3
from pathlib import Path
from unittest.mock import patch
from unittest.mock import Mock

from network_monitor.collector import SpikeDetector, parse_nethogs_line, resolve_mesh_nodes
from network_monitor.analysis import classify_incident
from network_monitor.config import Config
from network_monitor.correlation import correlate_rf_network
from network_monitor.db import Database
from network_monitor.discovery import satellite_candidates
from network_monitor.discovery import active_arp_candidates, observed_neighbor_rows
from network_monitor.incidents import IncidentTracker, assess_fault
from network_monitor.ollama_analysis import (OllamaError, build_evidence_packet,
                                             packet_hash, validate_analysis)
from network_monitor.probes import probe_all, resolve_targets
from network_monitor.privacy import sanitize_application_name
from network_monitor.rf import identify_mesh_radio, parse_iw_scan, signal_quality, update_sensor_state


class NethogsParserTests(unittest.TestCase):
    def test_normal_process(self):
        parsed = parse_nethogs_line("/usr/lib/firefox/firefox/1234/1000 12.50 42.25")
        self.assertEqual(parsed["name"], "firefox")
        self.assertEqual(parsed["pid"], 1234)
        self.assertEqual(parsed["tx_kbps"], 12.5)
        self.assertEqual(parsed["rx_kbps"], 42.25)

    def test_refresh_marker(self):
        self.assertIsNone(parse_nethogs_line("Refreshing:"))

    def test_command_arguments_are_not_used_as_application_name(self):
        parsed = parse_nethogs_line("/opt/app/bin/client --token secret --url private/4321/1000 1.0 2.0")
        self.assertEqual(parsed["name"], "client")
        self.assertNotIn("secret", parsed["name"])
        self.assertEqual(sanitize_application_name("Codex --token abc --user name"), "Codex")


class SpikeTests(unittest.TestCase):
    def test_detects_jump_after_baseline(self):
        cfg = Config(spike_minimum_mbps=5, spike_cooldown_seconds=0)
        detector = SpikeDetector(cfg)
        now = time.time()
        for i in range(10):
            detected, _ = detector.observe(now + i, 1.0)
            self.assertFalse(detected)
        detected, threshold = detector.observe(now + 11, 12.0)
        self.assertTrue(detected)
        self.assertGreaterEqual(threshold, 5)

    def test_incident_classifier_detects_bufferbloat(self):
        result = classify_incident({
            "gateway_ms": 4, "internet_ms": 90, "rx_mbps": 4, "tx_mbps": 8,
            "top_processes": [{"name": "backup"}],
        })
        self.assertEqual(result["category"], "bufferbloat")


class MeshTests(unittest.TestCase):
    def test_gateway_alias_and_unconfigured_satellite(self):
        cfg = Config(mesh_nodes=[
            {"name": "Living room", "role": "Gateway", "ip": "gateway"},
            {"name": "Office", "role": "Satellite", "ip": None},
        ])
        nodes = resolve_mesh_nodes(cfg, "192.168.31.1")
        self.assertEqual(nodes[0]["ip"], "192.168.31.1")
        self.assertTrue(nodes[0]["configured"])
        self.assertFalse(nodes[1]["configured"])

    def test_resolves_independent_probe_targets(self):
        targets = resolve_targets([
            {"id": "office", "address": "mesh:Office"},
            {"id": "living", "address": "gateway"},
        ], "192.168.31.1", [{"name": "Office", "ip": "192.168.31.3"}])
        self.assertEqual(targets[0]["resolved_address"], "192.168.31.3")
        self.assertEqual(targets[1]["resolved_address"], "192.168.31.1")

    def test_resolved_mesh_node_preserves_device_and_arp_macs(self):
        cfg = Config(mesh_nodes=[{
            "name": "Office", "role": "Satellite", "ip": "192.168.31.20",
            "mac": "02:11:22:33:44:70", "arp_mac": "02:aa:bb:cc:20:30",
        }])
        node = resolve_mesh_nodes(cfg, "192.168.31.1")[0]
        self.assertEqual(node["mac"], "02:11:22:33:44:70")
        self.assertEqual(node["arp_mac"], "02:aa:bb:cc:20:30")
        self.assertEqual(node["ip"], "192.168.31.20")

    def test_mac_match_remains_unverified_candidate(self):
        cfg = Config(mesh_nodes=[
            {"name": "Office", "role": "Satellite", "ip": None, "mac": "aa:bb:cc:dd:ee:ff"},
        ])
        nodes = resolve_mesh_nodes(cfg, None, {"aa:bb:cc:dd:ee:ff": "192.168.31.8"})
        self.assertIsNone(nodes[0]["ip"])
        self.assertFalse(nodes[0]["configured"])
        candidates = satellite_candidates(cfg.mesh_nodes, {"aa:bb:cc:dd:ee:ff": "192.168.31.8"})
        self.assertEqual(candidates[0]["candidate_ip"], "192.168.31.8")
        self.assertFalse(candidates[0]["verified"])

    @patch("network_monitor.discovery._proc_neighbors")
    @patch("network_monitor.discovery._ping_sweep")
    @patch("network_monitor.discovery.shutil.which")
    def test_builtin_discovery_fallback_when_arp_scan_is_missing(self, which, sweep, neighbors):
        which.return_value = None
        sweep.return_value = (True, "sweep ok")
        neighbors.return_value = {"aa:bb:cc:dd:ee:ff": "192.168.31.8"}
        result = active_arp_candidates("enp1s0", [
            {"name": "Office", "role": "Satellite", "ip": None,
             "mac": "aa:bb:cc:dd:ee:ff"},
            {"name": "Living room", "role": "Gateway", "ip": "gateway",
             "mac": "aa:bb:cc:dd:ee:01"},
        ])
        self.assertTrue(result["available"])
        self.assertEqual(result["method"], "builtin_subnet_sweep")
        self.assertEqual(result["candidates"][0]["candidate_ip"], "192.168.31.8")
        self.assertEqual(result["candidates"][0]["source"], "subnet_sweep+neighbor_table")
        self.assertIn("1 γνωστά satellites", result["message"])

    def test_observed_neighbors_highlight_related_macs_without_assigning(self):
        rows = observed_neighbor_rows({
            "02:11:22:33:44:71": "192.168.31.9",
            "10:20:30:40:50:60": "192.168.31.20",
        }, [{"name": "Office", "mac": "02:11:22:33:44:70"}])
        self.assertEqual(rows[0]["relationship"], "near_mac")
        self.assertEqual(rows[0]["related_name"], "Office")
        self.assertEqual(rows[1]["relationship"], "other")
        self.assertNotIn("candidate_ip", rows[0])


class RfSensorTests(unittest.TestCase):
    def setUp(self):
        self.nodes = [
            {"name": "Living room", "arp_mac": "02:aa:bb:cc:10:20"},
            {"name": "Office", "arp_mac": "02:aa:bb:cc:20:30"},
            {"name": "Bedroom", "arp_mac": "02:aa:bb:cc:30:40"},
        ]

    def test_radio_bssids_map_to_known_mesh_nodes(self):
        self.assertEqual(identify_mesh_radio("02:aa:bb:cc:20:31", self.nodes)["node_name"], "Office")
        self.assertEqual(identify_mesh_radio("02:aa:bb:cc:30:41", self.nodes)["node_name"], "Bedroom")
        self.assertEqual(identify_mesh_radio("12:aa:bb:cc:10:21", self.nodes)["node_name"], "Living room")

    def test_explicit_mapping_precedes_mac_inference(self):
        result = identify_mesh_radio("02:aa:bb:cc:20:31", self.nodes, [{
            "bssid": "02:aa:bb:cc:20:31", "node_name": "Office", "band": "5 GHz",
            "network_role": "client", "verification": "configured",
        }])
        self.assertEqual(result["mapping_status"], "configured")
        self.assertEqual(result["network_role"], "client")
        self.assertEqual(result["association"], "explicit_bssid_mapping")

    def test_two_bands_remain_independent_for_same_node(self):
        output = """
BSS 02:aa:bb:cc:10:21(on wlp194s0)
        freq: 5240
        signal: -82.00 dBm
        SSID: example_mesh_5G
        primary channel: 48
BSS 02:aa:bb:cc:10:22(on wlp194s0)
        freq: 2437
        signal: -70.00 dBm
        SSID: example_mesh
        DS Parameter set: channel 6
"""
        mappings = [
            {"bssid": "02:aa:bb:cc:10:21", "node_name": "Living room", "band": "5 GHz"},
            {"bssid": "02:aa:bb:cc:10:22", "node_name": "Living room", "band": "2.4 GHz"},
        ]
        readings = parse_iw_scan(output, self.nodes, mappings)
        self.assertEqual([(r["band"], r["signal_dbm"]) for r in readings],
                         [("5 GHz", -82), ("2.4 GHz", -70)])

    def test_hidden_ssid_does_not_imply_backhaul(self):
        readings = parse_iw_scan("""
BSS 12:aa:bb:cc:10:21(on wlp194s0)
        freq: 5240
        signal: -80.00 dBm
        SSID:
""", self.nodes)
        self.assertTrue(readings[0]["hidden"])
        self.assertEqual(readings[0]["mapping_status"], "inferred")
        self.assertEqual(readings[0]["network_role"], "unknown")

    def test_unmatched_bssid_stays_unverified(self):
        reading = parse_iw_scan("""
BSS aa:bb:cc:dd:ee:ff(on wlp194s0)
        freq: 2412
        signal: -50.00 dBm
        SSID: neighbor
""", self.nodes)[0]
        self.assertIsNone(reading["node_name"])
        self.assertEqual(reading["mapping_status"], "unverified")

    def test_failed_scan_preserves_last_value_but_marks_stale(self):
        last = [{"bssid": "aa:bb:cc:dd:ee:01", "signal_dbm": -60}]
        failed = {"status": "failed", "completed_at": 1000, "readings": [], "error": "timeout"}
        state, readings, success, failures = update_sensor_state(
            failed, last, 600, 1, [{"bssid": "aa:bb:cc:dd:ee:01"}], 120, now=1000,
        )
        self.assertEqual(readings, last)
        self.assertEqual(success, 600)
        self.assertEqual(failures, 2)
        self.assertTrue(state["stale"])
        self.assertEqual(state["missing_bssids"], [])

    def test_successful_scan_marks_missing_band_without_substitution(self):
        success = {"status": "success", "completed_at": 1000,
                   "readings": [{"bssid": "aa:bb:cc:dd:ee:02", "band": "2.4 GHz", "signal_dbm": -70}]}
        state, *_ = update_sensor_state(
            success, [], None, 0,
            [{"bssid": "aa:bb:cc:dd:ee:01", "band": "5 GHz"},
             {"bssid": "aa:bb:cc:dd:ee:02", "band": "2.4 GHz"}],
            120, now=1000,
        )
        self.assertEqual(state["missing_bssids"], ["aa:bb:cc:dd:ee:01"])
        self.assertEqual(len(state["readings"]), 1)

    def test_parse_iw_scan_exposes_rssi_without_inventing_noise(self):
        output = """
BSS 02:aa:bb:cc:20:31(on wlp194s0)
        freq: 5240.0
        signal: -38.00 dBm
        SSID: example_mesh_5G
        VHT operation:
                 * channel width: 1 (80 MHz)
                 * center freq segment 1: 42
                 * center freq segment 2: 0
                 * VHT basic MCS set: 0xfffc
        primary channel: 48
BSS 12:aa:bb:cc:10:21(on wlp194s0)
        freq: 5240.0
        signal: -82.00 dBm
        SSID:
        primary channel: 48
"""
        readings = parse_iw_scan(output, self.nodes)
        self.assertEqual(readings[0]["node_name"], "Office")
        self.assertEqual(readings[0]["channel_width_mhz"], 80)
        self.assertEqual(readings[0]["quality"], "excellent")
        self.assertEqual(readings[1]["node_name"], "Living room")
        self.assertTrue(readings[1]["hidden"])
        self.assertEqual(readings[1]["quality"], "critical")
        self.assertIsNone(readings[1]["noise_dbm"])
        self.assertIsNone(readings[1]["snr_db"])

    def test_signal_thresholds(self):
        self.assertEqual(signal_quality(-55), "excellent")
        self.assertEqual(signal_quality(-67), "good")
        self.assertEqual(signal_quality(-75), "weak")
        self.assertEqual(signal_quality(-76), "critical")


class RfNetworkCorrelationTests(unittest.TestCase):
    mapping = [{"bssid": "aa:bb:cc:dd:ee:01", "node_name": "Office",
                "band": "5 GHz", "network_role": "client", "verification": "configured"}]

    @staticmethod
    def network(ts=1000, gateway_ok=False, gateway_ms=None, internet_ok=False,
                internet_ms=None, rx=1, tx=0):
        return {"ts": ts, "gateway_ok": gateway_ok, "gateway_ms": gateway_ms,
                "internet_ok": internet_ok, "internet_ms": internet_ms,
                "rx_mbps": rx, "tx_mbps": tx}

    @staticmethod
    def rf(ts, signal=-60, channel=48, role="client"):
        return {"ts": ts, "bssid": "aa:bb:cc:dd:ee:01", "node_name": "Office",
                "band": "5 GHz", "signal_dbm": signal, "channel": channel,
                "mapping_status": "configured", "network_role": role}

    def test_stale_rf_cannot_support_wireless_classification(self):
        result = correlate_rf_network(
            [self.network()], [], [self.rf(600, -82)], [], self.mapping, rf_interval=120,
        )["findings"][0]
        self.assertEqual(result["category"], "insufficient_evidence")
        self.assertEqual(result["data_freshness"]["fresh_rf_count"], 0)
        self.assertIn("not interpolated", " ".join(result["known_limitations"]))

    def test_client_rssi_is_never_called_backhaul(self):
        result = correlate_rf_network(
            [self.network()], [], [self.rf(900, -82)], [], self.mapping,
        )["findings"][0]
        self.assertNotEqual(result["category"], "suspected_weak_wireless_backhaul")
        self.assertIn("not backhaul telemetry", " ".join(result["evidence"]))

    def test_explicit_backhaul_observation_can_support_weak_backhaul(self):
        mapping = [{**self.mapping[0], "network_role": "backhaul"}]
        result = correlate_rf_network(
            [self.network()], [], [self.rf(900, -82, role="backhaul")], [], mapping,
        )["findings"][0]
        self.assertEqual(result["category"], "suspected_weak_wireless_backhaul")
        self.assertEqual(result["confidence"], "medium")

    def test_successful_scan_gap_can_support_mesh_interruption(self):
        scans = [{"completed_at": 995, "status": "success"}]
        result = correlate_rf_network(
            [self.network()], [], [self.rf(800)], scans, self.mapping,
        )["findings"][0]
        self.assertEqual(result["category"], "possible_mesh_connectivity_interruption")

    def test_failed_scan_is_not_a_bssid_gap(self):
        scans = [{"completed_at": 995, "status": "failed"}]
        result = correlate_rf_network(
            [self.network()], [], [self.rf(800)], scans, self.mapping,
        )["findings"][0]
        self.assertEqual(result["category"], "insufficient_evidence")
        self.assertEqual(result["data_freshness"]["failed_scans_in_window"], 1)

    def test_gateway_healthy_internet_bad_supports_wan_classification(self):
        result = correlate_rf_network(
            [self.network(gateway_ok=True, gateway_ms=4, internet_ok=False)],
            [], [self.rf(900, -55)], [], self.mapping,
        )["findings"][0]
        self.assertEqual(result["category"], "possible_wan_isp_issue")

    def test_load_and_latency_support_bufferbloat_hypothesis(self):
        result = correlate_rf_network(
            [self.network(gateway_ok=True, gateway_ms=4, internet_ok=True,
                          internet_ms=180, rx=2, tx=8)],
            [], [self.rf(900, -55)], [], self.mapping,
        )["findings"][0]
        self.assertEqual(result["category"], "suspected_load_induced_queueing")

    def test_nearby_channel_change_is_exposed_with_measurements(self):
        result = correlate_rf_network(
            [self.network()], [], [self.rf(800, channel=48), self.rf(995, channel=44)],
            [], self.mapping,
        )["findings"][0]
        self.assertEqual(result["category"], "possible_channel_switching_interruption")
        self.assertIn("48→44", " ".join(result["evidence"]))
        self.assertIn("rf_observations", result["measurements"])


class IndependentProbeTests(unittest.TestCase):
    @patch("network_monitor.probes.subprocess.run")
    def test_targets_have_independent_results_and_timestamps(self, run):
        barrier = threading.Barrier(2, timeout=.5)
        def fake(command, **_kwargs):
            barrier.wait()
            address = command[-1]
            latency = {"192.168.31.1": "4.2", "1.1.1.1": "18.7"}[address]
            return type("Result", (), {"returncode": 0, "stdout": f"64 bytes time={latency} ms", "stderr": ""})()
        run.side_effect = fake
        results = probe_all([
            {"id": "living", "resolved_address": "192.168.31.1", "enabled": True},
            {"id": "cloudflare", "resolved_address": "1.1.1.1", "enabled": True},
        ])
        self.assertIsNot(results[0], results[1])
        self.assertEqual([r["id"] for r in results], ["living", "cloudflare"])
        self.assertEqual([r["latency_ms"] for r in results], [4.2, 18.7])
        self.assertTrue(all(r["started_at"] <= r["finished_at"] for r in results))


class FaultIsolationTests(unittest.TestCase):
    @staticmethod
    def results(failed=(), slow=()):
        now = 1000.0
        values = []
        for target in ("office", "living", "vodafone", "cloudflare", "google"):
            values.append({"id": target, "name": target, "status": "timeout" if target in failed else "success",
                           "latency_ms": None if target in failed else (180 if target in slow else 5),
                           "warning_ms": 100, "critical_ms": 250, "observed_at": now})
        return values

    def test_isolates_mesh_backhaul(self):
        result = assess_fault(self.results(failed=("living",)), 1, now=1000)
        self.assertEqual(result["fault_domain"], "mesh_backhaul")

    def test_two_external_failures_isolate_wan(self):
        result = assess_fault(self.results(failed=("cloudflare", "google")), 1, now=1000)
        self.assertEqual(result["fault_domain"], "wan_isp")

    def test_latency_without_load_remains_explainable(self):
        result = assess_fault(self.results(slow=("cloudflare",)), 1, now=1000)
        self.assertEqual(result["fault_domain"], "undetermined")
        self.assertEqual(result["kind"], "latency")

    def test_isolates_latency_at_first_slow_hop(self):
        result = assess_fault(self.results(slow=("living", "cloudflare")), 1, now=1000)
        self.assertEqual(result["fault_domain"], "mesh_backhaul")
        self.assertEqual(result["confidence"], "high")

    def test_exact_observed_state_does_not_claim_mesh_backhaul(self):
        now = 1000.0
        results = [
            {"id": "office", "name": "Office", "status": "unconfigured", "latency_ms": None, "observed_at": now},
            {"id": "bedroom", "name": "Bedroom", "status": "unconfigured", "latency_ms": None, "observed_at": now},
            *[{"id": key, "name": key, "status": "timeout", "latency_ms": None, "observed_at": now}
              for key in ("living", "vodafone", "cloudflare", "google")],
        ]
        result = assess_fault(results, 1, now=now)
        self.assertEqual(result["fault_domain"], "local_unknown")
        self.assertEqual(result["confidence"], "low")
        self.assertNotIn("Office responds", " ".join(result["evidence"]))
        self.assertFalse(result["coverage"]["complete"])

    def test_stale_office_is_not_supporting_evidence(self):
        results = self.results(failed=("living",))
        results[0]["observed_at"] = 980
        result = assess_fault(results, 1, now=1000, max_age_seconds=8)
        self.assertEqual(result["fault_domain"], "local_unknown")
        self.assertIn("office", [name.lower() for name in result["missing_measurements"]])


class DatabaseTests(unittest.TestCase):
    def test_existing_rf_history_survives_schema_migration(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "legacy.db"
            conn = sqlite3.connect(path)
            conn.execute("""CREATE TABLE rf_samples (
                ts REAL NOT NULL, interface TEXT NOT NULL, bssid TEXT NOT NULL,
                ssid TEXT, node_name TEXT, band TEXT, frequency_mhz REAL,
                channel INTEGER, channel_width_mhz INTEGER, signal_dbm REAL,
                quality TEXT, scan_mode TEXT, PRIMARY KEY (ts,bssid))""")
            conn.execute("INSERT INTO rf_samples VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                         (10, "wlp194s0", "aa:bb:cc:dd:ee:01", "mesh", "Office",
                          "5 GHz", 5240, 48, 80, -50, "excellent", "passive"))
            conn.commit(); conn.close()
            db = Database(path)
            row = db.rf_history(0)[0]
            self.assertEqual(row["signal_dbm"], -50)
            self.assertIn("mapping_status", row)
            self.assertIsNone(row["mapping_status"])
            db.close()

    def test_legacy_process_metadata_is_sanitized_without_losing_samples(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "test.db"
            db = Database(path)
            db.connection().execute("INSERT INTO process_samples VALUES (?,?,?,?,?)",
                                    (1, "Codex --token private", 9, 2, 3))
            db.connection().execute(
                """INSERT INTO events (ts,kind,total_mbps,threshold_mbps,rx_mbps,tx_mbps,
                   top_processes,gateway_ms,internet_ms) VALUES (?,?,?,?,?,?,?,?,?)""",
                (1, "bandwidth_spike", 5, 4, 4, 1,
                 '[{"name":"Claude --secret value","pid":4,"rx_kbps":1,"tx_kbps":1}]', 2, 3),
            )
            db.connection().commit()
            db.connection().close()
            db._local.conn = None
            migrated = Database(path)
            self.assertEqual(migrated.connection().execute("SELECT name FROM process_samples").fetchone()[0], "Codex")
            self.assertEqual(migrated.events(0)[0]["top_processes"][0]["name"], "Claude")
            migrated.close()

    def test_round_trip(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Database(Path(directory) / "test.db")
            ts = time.time()
            sample = {"ts": ts, "rx_mbps": 4, "tx_mbps": 1, "gateway_ms": 3,
                      "gateway_ok": True, "internet_ms": 22, "internet_ok": True}
            db.add_sample(sample, [{"name": "curl", "pid": 2, "rx_kbps": 20, "tx_kbps": 3}])
            self.assertEqual(len(db.history(ts - 1)), 1)
            self.assertEqual(db.recent_processes(ts - 1)[0]["name"], "curl")
            analysis = db.analysis(ts - 1, 2.0)
            self.assertEqual(analysis["summary"]["samples"], 1)
            self.assertEqual(analysis["daily"][0]["samples"], 1)
            self.assertEqual(analysis["applications"][0]["name"], "curl")
            db.close()

    def test_rf_samples_round_trip(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Database(Path(directory) / "test.db")
            ts = time.time()
            db.add_rf_samples(ts, "wlp194s0", [{
                "bssid": "02:aa:bb:cc:20:31", "ssid": "example_mesh_5G",
                "node_name": "Office", "band": "5 GHz", "frequency_mhz": 5240,
                "channel": 48, "channel_width_mhz": 80, "signal_dbm": -38,
                "quality": "excellent",
            }])
            rows = db.rf_history(ts - 1)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["node_name"], "Office")
            self.assertEqual(rows[0]["signal_dbm"], -38)
            self.assertEqual(rows[0]["scan_mode"], "passive")
            db.close()

    def test_failed_rf_scan_creates_health_record_not_rssi_sample(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Database(Path(directory) / "test.db")
            scan = {"started_at": 10, "completed_at": 12, "interface": "wlp194s0",
                    "status": "failed", "scan_mode": "passive", "duration_ms": 2000,
                    "readings": [], "error": "timeout", "network_state_preserved": True,
                    "network_state_before": {"associated": False},
                    "network_state_after": {"associated": False}}
            db.add_rf_scan(scan)
            self.assertEqual(len(db.rf_scans(0)), 1)
            self.assertEqual(db.rf_scans(0)[0]["status"], "failed")
            self.assertEqual(db.rf_history(0), [])
            db.close()

    def test_legacy_rf_samples_cannot_produce_coverage_above_100(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Database(Path(directory) / "test.db")
            reading = {"bssid": "aa:bb:cc:dd:ee:01", "node_name": "Office",
                       "band": "5 GHz", "signal_dbm": -50, "quality": "excellent"}
            db.add_rf_samples(10, "wlp194s0", [reading])
            db.add_rf_samples(20, "wlp194s0", [reading])
            scan = {"started_at": 19, "completed_at": 20, "interface": "wlp194s0",
                    "status": "success", "scan_mode": "passive", "duration_ms": 1000,
                    "readings": [reading], "error": None, "network_state_preserved": True,
                    "network_state_before": {}, "network_state_after": {}}
            db.add_rf_scan(scan)
            self.assertEqual(db.rf_statistics(0)[0]["observation_coverage_pct"], 100)
            db.close()

    def test_rf_statistics_are_not_truncated_by_history_transport_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Database(Path(directory) / "test.db")
            rows = []
            for index in range(5001):
                rows.append((100 + index, "wlp194s0", "aa:bb:cc:dd:ee:01", "mesh",
                             "Office", "5 GHz", 5240, 48, 80, -50, "excellent",
                             "passive", 0, "configured", "client", None, None, None))
            rows.append((99, "wlp194s0", "aa:bb:cc:dd:ee:02", "mesh",
                         "Bedroom", "5 GHz", 5240, 48, 80, -70, "weak",
                         "passive", 0, "configured", "client", None, None, None))
            db.connection().executemany(
                "INSERT INTO rf_samples VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows,
            )
            db.connection().commit()
            self.assertEqual(len(db.rf_history(0)), 5000)
            stats = db.rf_statistics(0)
            self.assertEqual({item["node_name"] for item in stats}, {"Office", "Bedroom"})
            self.assertEqual(next(item for item in stats if item["node_name"] == "Office")["samples"], 5001)
            db.close()

    def test_rf_timeline_preserves_gaps_and_reports_channel_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Database(Path(directory) / "test.db")
            first = {"bssid": "aa:bb:cc:dd:ee:01", "node_name": "Living room",
                     "band": "5 GHz", "signal_dbm": -82, "channel": 48,
                     "quality": "critical", "mapping_status": "configured"}
            second = {**first, "signal_dbm": -75, "channel": 44}
            db.add_rf_samples(100, "wlp194s0", [first])
            db.add_rf_samples(340, "wlp194s0", [second])
            for completed in (100, 220, 340):
                db.add_rf_scan({"started_at": completed - 1, "completed_at": completed,
                                "interface": "wlp194s0", "status": "success",
                                "scan_mode": "passive", "duration_ms": 1000,
                                "readings": [first], "network_state_preserved": True})
            timeline = db.rf_timeline(0)
            self.assertEqual(len(timeline["series"]), 1)
            self.assertEqual(len(timeline["series"][0]["points"]), 2)
            self.assertGreater(340 - 100, timeline["gap_threshold_seconds"])
            self.assertEqual(timeline["channel_changes"][0]["from_channel"], 48)
            self.assertEqual(timeline["channel_changes"][0]["to_channel"], 44)
            db.close()

    def test_network_timeline_uses_independent_aggregated_population(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Database(Path(directory) / "test.db")
            base = time.time() - 30
            db.add_sample({"ts": base, "rx_mbps": 4, "tx_mbps": 1,
                           "gateway_ms": 3, "gateway_ok": True,
                           "internet_ms": 20, "internet_ok": True}, [])
            db.add_sample({"ts": base + 2, "rx_mbps": 8, "tx_mbps": 3,
                           "gateway_ms": None, "gateway_ok": False,
                           "internet_ms": None, "internet_ok": False}, [])
            timeline = db.network_timeline(base - 1, max_points=1000)
            self.assertEqual(timeline["samples"], 2)
            self.assertEqual(sum(point["samples"] for point in timeline["points"]), 2)
            self.assertTrue(any(point["internet_loss_pct"] > 0 for point in timeline["points"]))
            db.close()

    def test_database_exposes_timestamp_aligned_rf_network_correlations(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Database(Path(directory) / "test.db")
            ts = time.time()
            db.add_sample({"ts": ts, "rx_mbps": 1, "tx_mbps": .1,
                           "gateway_ms": 4, "gateway_ok": True,
                           "internet_ms": None, "internet_ok": False}, [])
            result = db.rf_network_correlations(
                ts - 1, rf_interval=120, sample_interval=2, mappings=[],
            )
            self.assertEqual(result["coverage"]["anomaly_episodes"], 1)
            self.assertEqual(result["findings"][0]["category"], "possible_wan_isp_issue")
            db.close()

    def test_configuration_event_persists_across_database_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "test.db"
            db = Database(path)
            event = db.add_configuration_event({
                "ts": 100, "node_name": "Office", "event_type": "mesh_node_relocation",
                "previous_value": "desk", "new_value": "shelf", "notes": "controlled test",
            })
            db.close()
            reopened = Database(path)
            stored = reopened.configuration_events(0)
            self.assertEqual(stored[0]["id"], event["id"])
            self.assertEqual(stored[0]["new_value"], "shelf")
            reopened.close()

    def test_before_after_comparison_uses_equal_windows_and_coverage(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Database(Path(directory) / "test.db")
            event_ts = time.time() - 120
            event = db.add_configuration_event({
                "ts": event_ts, "node_name": "Living room", "event_type": "channel_change",
                "previous_value": "48", "new_value": "44", "notes": None,
            })
            db.connection().execute(
                """INSERT INTO incidents
                   (kind,severity,started_at,status,affected_targets,evidence,
                    contradictions,missing_measurements)
                   VALUES (?,?,?,?,?,?,?,?)""",
                ("legacy", "warning", event_ts - 30, "legacy_unverified",
                 "[]", "[]", "[]", "[]"),
            )
            db.connection().commit()
            for offset in range(-60, 60, 2):
                after = offset >= 0
                db.add_sample({"ts": event_ts + offset, "rx_mbps": 9 if after else 1,
                               "tx_mbps": 1, "gateway_ms": 12 if after else 5,
                               "gateway_ok": True, "internet_ms": 30 if after else 20,
                               "internet_ok": True}, [])
            reading = {"bssid": "aa:bb:cc:dd:ee:01", "node_name": "Living room",
                       "band": "5 GHz", "signal_dbm": -70, "channel": 44,
                       "quality": "weak", "mapping_status": "configured"}
            for offset in (-40, -20, 0, 20, 40):
                current = {**reading, "signal_dbm": -65 if offset < 0 else -75}
                completed = event_ts + offset
                db.add_rf_samples(completed, "wlp194s0", [current])
                db.add_rf_scan({"started_at": completed - 1, "completed_at": completed,
                                "interface": "wlp194s0", "status": "success",
                                "scan_mode": "passive", "duration_ms": 1000,
                                "readings": [current], "network_state_preserved": True})
            comparison = db.configuration_comparison(
                event["id"], 60, sample_interval=2, rf_interval=20, now=event_ts + 61,
            )
            self.assertTrue(comparison["sufficient"])
            self.assertEqual(comparison["before"]["duration_seconds"], comparison["after"]["duration_seconds"])
            self.assertEqual(comparison["before"]["network_samples"], 30)
            self.assertEqual(comparison["after"]["network_samples"], 30)
            self.assertEqual(comparison["before"]["incidents"]["count"], 0)
            self.assertEqual(comparison["after"]["incidents"]["count"], 0)
            self.assertLess(comparison["before"]["traffic"]["avg_mbps"],
                            comparison["after"]["traffic"]["avg_mbps"])
            self.assertEqual(comparison["before"]["rf"][0]["mean_rssi"], -65)
            self.assertEqual(comparison["after"]["rf"][0]["mean_rssi"], -75)
            incomplete = db.configuration_comparison(
                event["id"], 60, sample_interval=2, rf_interval=20, now=event_ts + 30,
            )
            self.assertFalse(incomplete["sufficient"])
            self.assertIn("after window", " ".join(incomplete["limitations"]))
            db.close()

    def test_probe_statistics_and_incident_recovery(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Database(Path(directory) / "test.db")
            target = {"id": "cloudflare", "name": "Cloudflare", "type": "internet",
                      "address": "1.1.1.1", "resolved_address": "1.1.1.1", "enabled": True,
                      "warning_ms": 100, "critical_ms": 250}
            db.sync_targets([target])
            config_id = db.ensure_configuration({"id": "test", "name": "Test"})
            base = time.time()
            db.add_probe_samples(base, [{**target, "status": "success", "latency_ms": 10}], config_id)
            db.add_probe_samples(base + 2, [{**target, "status": "timeout", "latency_ms": None}], config_id)
            stats = db.probe_statistics(base - 1)[0]
            self.assertEqual(stats["samples"], 2)
            self.assertEqual(stats["loss_pct"], 50)
            tracker = IncidentTracker(db, config_id)
            failed = [{**target, "status": "timeout", "latency_ms": None, "observed_at": base + 3}]
            tracker.observe(base + 3, failed, 1)
            self.assertEqual(len(db.incidents(base)), 1)
            tracker.observe(base + 5, [{**target, "status": "success", "latency_ms": 10, "observed_at": base + 5}], 1)
            self.assertEqual(db.incidents(base)[0]["status"], "recovered")
            db.close()

    def test_legacy_and_probe_windows_remain_separate(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Database(Path(directory) / "test.db")
            base = time.time()
            for offset in (-100, -50, 0):
                db.add_sample({"ts": base + offset, "rx_mbps": 1, "tx_mbps": 0,
                               "gateway_ms": 2, "gateway_ok": True,
                               "internet_ms": 20, "internet_ok": offset != -50}, [])
            target = {"id": "cloudflare", "name": "Cloudflare", "type": "internet",
                      "address": "1.1.1.1", "resolved_address": "1.1.1.1", "enabled": True,
                      "warning_ms": 100, "critical_ms": 250}
            db.sync_targets([target])
            config_id = db.ensure_configuration({"id": "test", "name": "Test"})
            for offset, status in ((-10, "timeout"), (0, "success")):
                db.add_probe_samples(base + offset, [{**target, "status": status,
                                     "latency_ms": 20 if status == "success" else None}], config_id)
            legacy = db.analysis(base - 200, 2)["summary"]
            probe = db.probe_statistics(base - 200)[0]
            self.assertEqual(legacy["samples"], 3)
            self.assertEqual(probe["samples"], 2)
            self.assertNotEqual(legacy["first_ts"], probe["first_measured_ts"])
            db.close()


class LocalAIAnalysisTests(unittest.TestCase):
    def test_qwen_uses_json_mode_and_local_evidence_validation(self):
        from network_monitor.ollama_analysis import OllamaAnalyst
        analyst = OllamaAnalyst("http://127.0.0.1:11434", "qwen3.5:4b")
        analyst._request = Mock(return_value={"message": {"content": json.dumps({
            "summary": {"text": "Measured summary", "evidence_refs": ["period:summary"]},
            "observations": [], "hypotheses": [], "recommended_checks": [], "limitations": [],
        })}})
        result = analyst.analyze({"evidence_catalog": [{"id": "period:summary"}]})
        request_payload = analyst._request.call_args.args[1]
        self.assertEqual(request_payload["format"], "json")
        self.assertFalse(request_payload["think"])
        self.assertEqual(result["summary"]["evidence_refs"], ["period:summary"])

    def test_output_drops_claims_without_known_evidence_references(self):
        evidence = {"evidence_catalog": [{
            "id": "probe:living", "kind": "probe_statistics",
            "data": {"id": "living", "name": "Living room"},
        }]}
        output = validate_analysis({
            "summary": {"text": "Σύνοψη", "evidence_refs": ["probe:living"]},
            "observations": [
                {"text": "supported", "evidence_refs": ["probe:living"]},
                {"text": "invented", "evidence_refs": ["missing:thing"]},
            ],
            "hypotheses": [{"text": "possible", "confidence": "medium",
                             "evidence_refs": ["probe:living"], "limitations": ["correlation"]}],
            "recommended_checks": ["check"], "limitations": ["limited"],
        }, evidence)
        self.assertEqual([item["text"] for item in output["observations"]], ["supported"])
        self.assertEqual(output["hypotheses"][0]["evidence_refs"], ["probe:living"])

    def test_output_requires_summary(self):
        with self.assertRaises(OllamaError):
            validate_analysis({"summary": {"text": "unsupported", "evidence_refs": []},
                               "observations": [], "hypotheses": []}, {"evidence_catalog": []})

    def test_semantic_validation_replaces_unsupported_fault_summary(self):
        evidence = {"evidence_catalog": [
            {"id": "period:summary", "kind": "measured_summary", "data": {"samples": 100}},
            {"id": "probe:office", "kind": "probe_statistics",
             "data": {"id": "office", "name": "Office"}},
            {"id": "probe:living", "kind": "probe_statistics",
             "data": {"id": "living", "name": "Living room"}},
            {"id": "probe:bedroom", "kind": "probe_statistics",
             "data": {"id": "bedroom", "name": "Bedroom"}},
            {"id": "incident:618", "kind": "classified_incident", "data": {
                "fault_domain": "mesh_backhaul", "classification": "Wireless mesh backhaul latency",
                "affected_targets": ["bedroom", "living"],
            }},
        ]}
        output = validate_analysis({
            "summary": {
                "text": "Το Office ήταν υγιές, ενώ Living room και Bedroom είχαν απώλειες· "
                        "τα δεδομένα δείχνουν πρόβλημα στο backhaul.",
                "evidence_refs": ["period:summary", "probe:office"],
            },
            "observations": [{
                "text": "Το Bedroom και το Living room είχαν καθυστέρηση.",
                "evidence_refs": ["probe:living"],
            }],
            "hypotheses": [{
                "text": "Το rule engine ταξινόμησε πιθανή αστάθεια mesh backhaul.",
                "confidence": "medium", "evidence_refs": ["incident:618"],
                "limitations": ["Δεν αποτελεί απόδειξη φυσικής αιτίας."],
            }],
            "recommended_checks": [], "limitations": [],
        }, evidence)
        self.assertNotIn("backhaul", output["summary"]["text"].lower())
        self.assertEqual(output["observations"], [])
        self.assertEqual(len(output["hypotheses"]), 1)
        self.assertIn("αντικαταστάθηκε", output["limitations"][-1])

    def test_semantic_validation_keeps_supported_backhaul_claim(self):
        evidence = {"evidence_catalog": [
            {"id": "incident:618", "kind": "classified_incident", "data": {
                "fault_domain": "mesh_backhaul", "classification": "Wireless mesh backhaul latency",
                "affected_targets": ["bedroom", "living"],
            }},
        ]}
        output = validate_analysis({
            "summary": {
                "text": "Το rule engine ταξινόμησε πιθανό mesh backhaul συμβάν για Bedroom και Living.",
                "evidence_refs": ["incident:618"],
            },
            "observations": [], "hypotheses": [],
            "recommended_checks": [], "limitations": [],
        }, evidence)
        self.assertIn("backhaul", output["summary"]["text"])

    def test_inferred_fault_domain_is_non_causal_and_at_most_medium_confidence(self):
        evidence = {"evidence_catalog": [
            {"id": "incident:618", "kind": "classified_incident", "data": {
                "fault_domain": "mesh_backhaul", "classification": "Wireless mesh backhaul latency",
                "affected_targets": ["living"],
            }},
        ]}
        output = validate_analysis({
            "summary": {"text": "Το rule engine ταξινόμησε πιθανό backhaul συμβάν.",
                        "evidence_refs": ["incident:618"]},
            "observations": [{
                "text": "Το πρόβλημα περιορίζεται στο wireless backhaul.",
                "evidence_refs": ["incident:618"],
            }],
            "hypotheses": [{
                "text": "Το ασταθές wireless mesh backhaul προκαλεί αυξημένο latency στο Living.",
                "confidence": "high", "evidence_refs": ["incident:618"],
                "limitations": ["Δεν υπάρχει άμεση μέτρηση backhaul."],
            }],
            "recommended_checks": [], "limitations": [],
        }, evidence)
        self.assertEqual(output["observations"], [])
        self.assertEqual(output["hypotheses"][0]["confidence"], "medium")
        self.assertNotIn("προκαλεί", output["hypotheses"][0]["text"])
        self.assertIn("ενδέχεται", output["hypotheses"][0]["text"])

    def test_evidence_packet_and_cache_are_separate_from_measurements(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Database(Path(directory) / "test.db")
            now = time.time()
            db.add_sample({"ts": now, "rx_mbps": 1, "tx_mbps": .2,
                           "gateway_ms": 3, "gateway_ok": True,
                           "internet_ms": 20, "internet_ok": True}, [])
            target = {"id": "cloudflare", "name": "Cloudflare", "type": "internet",
                      "address": "1.1.1.1", "resolved_address": "1.1.1.1", "enabled": True,
                      "warning_ms": 100, "critical_ms": 250}
            db.sync_targets([target])
            db.add_probe_samples(now, [{**target, "status": "success", "latency_ms": 20}], "test")
            packet = build_evidence_packet(db, now - 60, now + 1, 2, 120, [])
            self.assertEqual(packet["source_counts"]["network_samples"], 1)
            self.assertEqual(packet["source_counts"]["probe_samples"], 1)
            self.assertIn("probe:cloudflare", {item["id"] for item in packet["evidence_catalog"]})
            digest = packet_hash(packet)
            db.add_ai_analysis(window_start=now - 60, window_end=now, model="test:1b",
                               prompt_version="v1", input_hash=digest, status="success",
                               input_payload=packet, output={"summary": "local result"})
            cached = db.cached_ai_analysis(digest, "test:1b", "v1")
            self.assertEqual(cached["analysis"]["summary"], "local result")
            self.assertNotIn("input_json", cached)
            self.assertEqual(len(db.history(0)), 1)
            db.close()

    def test_ai_history_and_comparison_use_measurements_not_llm_wording(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Database(Path(directory) / "test.db")
            baseline_packet = {
                "source_counts": {"network_samples": 100, "incidents": 1},
                "evidence_catalog": [
                    {"id": "period:summary", "kind": "measured_summary",
                     "data": {"samples": 100, "coverage_hours": 2, "total_gb": 1,
                              "peak_mbps": 10, "internet_ms": 20, "internet_loss_pct": 1,
                              "spikes": 2}},
                    {"id": "incident:1", "kind": "classified_incident",
                     "data": {"classification": "Possible congestion"}},
                ],
            }
            comparison_packet = {
                "source_counts": {"network_samples": 120, "incidents": 1},
                "evidence_catalog": [
                    {"id": "period:summary", "kind": "measured_summary",
                     "data": {"samples": 120, "coverage_hours": 2.5, "total_gb": 1.5,
                              "peak_mbps": 18, "internet_ms": 35, "internet_loss_pct": 3,
                              "spikes": 4}},
                    {"id": "incident:2", "kind": "classified_incident",
                     "data": {"classification": "Wireless mesh backhaul latency"}},
                ],
            }
            output = {"summary": {"text": "LLM wording", "evidence_refs": ["period:summary"]},
                      "observations": [], "hypotheses": []}
            first = db.add_ai_analysis(window_start=100, window_end=200, model="test:1b",
                                       prompt_version="v1", input_hash="first", status="success",
                                       input_payload=baseline_packet, output=output)
            second = db.add_ai_analysis(window_start=150, window_end=250, model="test:1b",
                                        prompt_version="v2", input_hash="second", status="success",
                                        input_payload=comparison_packet, output=output)
            history = db.ai_analysis_history()
            self.assertEqual([item["id"] for item in history], [second, first])
            self.assertNotIn("input_payload", history[0])
            comparison = db.ai_analysis_comparison(first, second)
            peak = next(item for item in comparison["metrics"] if item["key"] == "peak_mbps")
            self.assertEqual(peak["delta"], 8)
            self.assertEqual(comparison["classifications"]["added"],
                             ["Wireless mesh backhaul latency"])
            self.assertEqual(comparison["classifications"]["removed"],
                             ["Possible congestion"])
            self.assertEqual(comparison["window_overlap_pct"], 50)
            db.close()


if __name__ == "__main__":
    unittest.main()
