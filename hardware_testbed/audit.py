"""Append-only JSONL audit trail for hardware device tool operations."""

from __future__ import annotations

import json
import os
import threading
from datetime import datetime
from pathlib import Path
from typing import Any


class DeviceAudit:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()

    def record(self, *, tool: str, principal: str, decision: str, arguments: dict[str, Any],
               outcome: dict[str, Any] | None = None, error: str = "") -> None:
        row = {
            "timestamp": datetime.now().astimezone().isoformat(timespec="milliseconds"),
            "tool": tool,
            "principal": principal,
            "decision": decision,
            "arguments": arguments,
            "outcome": outcome,
            "error": error[:300],
        }
        encoded = json.dumps(row, ensure_ascii=True, sort_keys=True) + "\n"
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                with os.fdopen(fd, "a", encoding="utf-8") as stream:
                    stream.write(encoded)
                    stream.flush()
                    os.fsync(stream.fileno())
            except Exception:
                # fdopen owns and closes fd once entered.
                raise
