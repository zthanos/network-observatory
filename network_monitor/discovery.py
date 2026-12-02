from __future__ import annotations

import fcntl
import ipaddress
import re
import shutil
import socket
import struct
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any


def satellite_candidates(mesh_nodes: list[dict[str, Any]], neighbors: dict[str, str]) -> list[dict[str, Any]]:
    candidates = []
    for node in mesh_nodes:
        mac = str(node.get("arp_mac") or node.get("mac") or "").lower()
        if not mac or node.get("ip") not in (None, ""):
            continue
        candidate_ip = neighbors.get(mac)
        if candidate_ip:
            candidates.append({
                "name": node.get("name"), "mac": mac, "candidate_ip": candidate_ip,
                "source": "neighbor_table", "verified": False, "discovered_at": time.time(),
            })
    return candidates


def _proc_neighbors() -> dict[str, str]:
    found: dict[str, str] = {}
    try:
        for line in Path("/proc/net/arp").read_text().splitlines()[1:]:
            fields = line.split()
            if len(fields) >= 6 and fields[3] != "00:00:00:00:00:00":
                found[fields[3].lower()] = fields[0]
    except OSError:
        pass
    return found


def _interface_network(interface: str) -> ipaddress.IPv4Network | None:
    if not interface or interface == "lo":
        return None
    encoded = interface[:15].encode()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            address = socket.inet_ntoa(fcntl.ioctl(
                sock.fileno(), 0x8915, struct.pack("256s", encoded)
            )[20:24])
            netmask = socket.inet_ntoa(fcntl.ioctl(
                sock.fileno(), 0x891b, struct.pack("256s", encoded)
            )[20:24])
        return ipaddress.ip_network(f"{address}/{netmask}", strict=False)
    except (OSError, ValueError):
        return None


def _ping_sweep(interface: str) -> tuple[bool, str]:
    """Populate the kernel neighbor table without requiring arp-scan."""
    network = _interface_network(interface)
    if network is None:
        return False, "Δεν προσδιορίστηκε το τοπικό subnet."
    hosts = list(network.hosts())
    if len(hosts) > 1024:
        return False, f"Το subnet {network} είναι πολύ μεγάλο για ασφαλή αυτόματη σάρωση."

    def touch(address: ipaddress.IPv4Address) -> None:
        try:
            subprocess.run(
                ["ping", "-n", "-c", "1", "-W", "1", str(address)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=1.5,
            )
        except (OSError, subprocess.SubprocessError):
            pass

    with ThreadPoolExecutor(max_workers=min(48, max(1, len(hosts)))) as pool:
        list(pool.map(touch, hosts))
    return True, f"Έγινε ενσωματωμένη σάρωση του {network}."


def _candidate_rows(
    wanted: dict[str, dict[str, Any]], neighbors: dict[str, str], source: str
) -> list[dict[str, Any]]:
    now = time.time()
    return [
        {"name": wanted[mac].get("name"), "mac": mac, "candidate_ip": ip,
         "source": source, "verified": False, "discovered_at": now}
        for mac, ip in neighbors.items() if mac in wanted
    ]


def observed_neighbor_rows(
    neighbors: dict[str, str], mesh_nodes: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    known = [
        (str(node.get(key) or "").lower(), str(node.get("name") or "Satellite"))
        for node in mesh_nodes for key in ("mac", "arp_mac") if node.get(key)
    ]
    rows = []
    for mac, ip in neighbors.items():
        octets = mac.split(":")
        relationship, related_name, rank = "other", None, 3
        for expected, name in known:
            expected_octets = expected.split(":")
            if mac == expected:
                relationship, related_name, rank = "exact", name, 0
                break
            if len(octets) == 6 and len(expected_octets) == 6 and octets[:5] == expected_octets[:5]:
                relationship, related_name, rank = "near_mac", name, min(rank, 1)
            elif len(octets) >= 3 and octets[:3] == expected_octets[:3] and rank > 1:
                relationship, related_name, rank = "same_vendor_prefix", name, 2
        rows.append({"ip": ip, "mac": mac, "relationship": relationship,
                     "related_name": related_name, "rank": rank})
    rows.sort(key=lambda row: (row["rank"], tuple(int(part) for part in row["ip"].split("."))))
    for row in rows:
        row.pop("rank", None)
    return rows[:100]


def active_arp_candidates(interface: str, mesh_nodes: list[dict[str, Any]]) -> dict[str, Any]:
    wanted = {
        str(node.get("arp_mac") or node.get("mac") or "").lower(): node
        for node in mesh_nodes
        if (node.get("arp_mac") or node.get("mac")) and node.get("ip") in (None, "")
        and str(node.get("role") or "").lower() == "satellite"
    }
    scanner = shutil.which("arp-scan")
    if not scanner:
        completed, detail = _ping_sweep(interface)
        neighbors = _proc_neighbors()
        found = _candidate_rows(wanted, neighbors, "subnet_sweep+neighbor_table")
        message = (
            f"{detail} Βρέθηκαν {len(found)} από τα {len(wanted)} γνωστά satellites."
            if completed else detail
        )
        return {"available": completed, "method": "builtin_subnet_sweep",
                "message": message, "candidates": found,
                "observed_neighbors": observed_neighbor_rows(neighbors, mesh_nodes)}
    try:
        completed = subprocess.run(
            [scanner, "--localnet", "--interface", interface], capture_output=True,
            text=True, timeout=20,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"available": False, "method": "arp_scan", "message": str(exc), "candidates": []}
    found = []
    scanned_neighbors: dict[str, str] = {}
    for line in completed.stdout.splitlines():
        match = re.match(r"^(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:]{17})\b", line)
        if not match:
            continue
        ip, mac = match.group(1), match.group(2).lower()
        scanned_neighbors[mac] = ip
        if mac in wanted:
            found.append({"name": wanted[mac].get("name"), "mac": mac,
                          "candidate_ip": ip, "source": "user_initiated_arp_scan",
                          "verified": False, "discovered_at": time.time()})
    if completed.returncode != 0:
        detail = completed.stderr.strip() or f"arp-scan exit code {completed.returncode}"
        return {"available": False, "method": "arp_scan", "message": detail,
                "candidates": found,
                "observed_neighbors": observed_neighbor_rows(scanned_neighbors, mesh_nodes)}
    return {"available": True, "method": "arp_scan",
            "message": f"Η σάρωση ολοκληρώθηκε. Βρέθηκαν {len(found)} από τα {len(wanted)} γνωστά satellites.",
            "candidates": found,
            "observed_neighbors": observed_neighbor_rows(scanned_neighbors, mesh_nodes)}
