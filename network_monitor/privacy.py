from __future__ import annotations

import re
import shlex
from pathlib import Path


def sanitize_application_name(value: str | None) -> str:
    raw = str(value or "").strip()
    if not raw or raw.lower() == "unknown":
        return "Άγνωστη διεργασία"
    if re.match(r"^\d+\.\d+\.\d+\.\d+:\d+-\d+\.\d+\.\d+\.\d+:\d+$", raw):
        return "network connection"
    try:
        executable = shlex.split(raw)[0]
    except (ValueError, IndexError):
        executable = raw.split()[0] if raw.split() else "unknown"
    name = Path(executable).name
    return name[:120] if name else "Άγνωστη διεργασία"
