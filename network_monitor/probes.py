from __future__ import annotations

import re
import subprocess
import time
import os
from concurrent.futures import ThreadPoolExecutor
from typing import Any


def resolve_targets(raw_targets: list[dict[str, Any]], gateway: str | None,
                    mesh_nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    mesh = {str(node.get("name", "")).lower(): node.get("ip") for node in mesh_nodes}
    targets = []
    for raw in raw_targets:
        target = dict(raw)
        address = target.get("address")
        if address == "gateway":
            resolved = gateway
        elif isinstance(address, str) and address.startswith("mesh:"):
            resolved = mesh.get(address.split(":", 1)[1].lower())
        else:
            resolved = address
        target["resolved_address"] = resolved
        targets.append(target)
    return targets


def probe_once(target: dict[str, Any]) -> dict[str, Any]:
    result = dict(target)
    started_at = time.time()
    result["started_at"] = started_at
    if not target.get("enabled", True):
        finished_at = time.time()
        result.update(status="disabled", latency_ms=None, finished_at=finished_at,
                      duration_ms=(finished_at - started_at) * 1000)
        return result
    address = target.get("resolved_address")
    if not address:
        finished_at = time.time()
        result.update(status="unconfigured", latency_ms=None, finished_at=finished_at,
                      duration_ms=(finished_at - started_at) * 1000)
        return result
    timeout = max(.2, float(target.get("timeout_seconds", 1.5)))
    try:
        completed = subprocess.run(
            ["ping", "-n", "-c", "1", "-W", f"{timeout:.3f}", str(address)],
            capture_output=True, text=True, timeout=timeout + 1,
            env={**os.environ, "LC_ALL": "C"},
        )
        match = re.search(r"time[=<]([0-9.]+)\s*ms", completed.stdout)
        if completed.returncode == 0:
            result.update(status="success", latency_ms=float(match.group(1)) if match else None)
        elif "unreachable" in (completed.stdout + completed.stderr).lower():
            result.update(status="unreachable", latency_ms=None)
        else:
            result.update(status="timeout", latency_ms=None)
    except subprocess.TimeoutExpired:
        result.update(status="timeout", latency_ms=None)
    except OSError:
        result.update(status="error", latency_ms=None)
    result["finished_at"] = time.time()
    result["duration_ms"] = (result["finished_at"] - started_at) * 1000
    return result


def probe_all(targets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    with ThreadPoolExecutor(max_workers=max(1, len(targets))) as pool:
        return list(pool.map(probe_once, targets))
