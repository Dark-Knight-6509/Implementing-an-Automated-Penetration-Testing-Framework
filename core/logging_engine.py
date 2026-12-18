"""
core.logging_engine
====================
Accountability layer for Dark_Hunter-APT.

Produces two complementary streams:

* **Human log**  — a readable, colourised console + rotating file log.
* **Audit log**  — append-only JSON-Lines, one event per line, optionally
  linked into a SHA-256 hash chain so that any later tampering (edit/delete of
  a middle record) is detectable. This is the record of "who did what, to
  which target, when, and with what result" required for accountability and
  for shipping to the ELK stack.

Every security-relevant action in the framework flows through
``AuditLogger.event(...)``.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import socket
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

try:
    from rich.logging import RichHandler
    from rich.console import Console
    _RICH = True
except Exception:  # pragma: no cover
    _RICH = False


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class AuditLogger:
    """Hash-chained, append-only audit trail plus a human-readable logger."""

    def __init__(self, audit_dir: Path, level: str = "INFO", hash_chain: bool = True,
                 raw_dir: Optional[Path] = None):
        self.audit_dir = Path(audit_dir)
        self.audit_dir.mkdir(parents=True, exist_ok=True)
        self.raw_dir = Path(raw_dir) if raw_dir else self.audit_dir.parent / "raw"
        self.raw_dir.mkdir(parents=True, exist_ok=True)

        self.hash_chain = hash_chain
        self._host = socket.gethostname()

        # One audit file per UTC day keeps files manageable and rotation simple.
        day = datetime.now(timezone.utc).strftime("%Y%m%d")
        self.audit_file = self.audit_dir / f"audit-{day}.jsonl"
        self._last_hash = self._read_last_hash()

        # ---- human-readable logger ----
        self.log = logging.getLogger("dark_hunter")
        self.log.setLevel(getattr(logging, level.upper(), logging.INFO))
        self.log.handlers.clear()
        if _RICH:
            # Log to stderr so stdout stays clean for command data (JSON output,
            # piped OTP codes, etc.). The plain fallback below already uses stderr.
            handler: logging.Handler = RichHandler(rich_tracebacks=True, show_path=False,
                                                   markup=True, console=Console(stderr=True))
            fmt = "%(message)s"
        else:
            handler = logging.StreamHandler(sys.stderr)
            fmt = "%(asctime)s [%(levelname)s] %(message)s"
        handler.setFormatter(logging.Formatter(fmt, datefmt="%H:%M:%S"))
        self.log.addHandler(handler)

        file_handler = logging.FileHandler(self.audit_dir / "dark_hunter.log", encoding="utf-8")
        file_handler.setFormatter(logging.Formatter(
            "%(asctime)s [%(levelname)s] %(message)s"))
        self.log.addHandler(file_handler)

    # --------------------------------------------------------------- hash chain
    def _read_last_hash(self) -> str:
        if not self.audit_file.exists():
            return "0" * 64
        last = "0" * 64
        try:
            with open(self.audit_file, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                        last = rec.get("_hash", last)
                    except json.JSONDecodeError:
                        continue
        except OSError:
            pass
        return last

    @staticmethod
    def _hash_record(prev_hash: str, payload: str) -> str:
        return hashlib.sha256((prev_hash + payload).encode("utf-8")).hexdigest()

    # -------------------------------------------------------------------- events
    def event(self, action: str, *, actor: str = "system", target: str = "-",
              result: str = "info", detail: Optional[Dict[str, Any]] = None,
              severity: str = "info") -> Dict[str, Any]:
        """
        Record one audit event.

        Parameters
        ----------
        action   : machine-readable action id, e.g. ``scan.network.start``
        actor    : username (or 'system') responsible for the action
        target   : the asset the action was performed against
        result   : ``success`` | ``failure`` | ``denied`` | ``info``
        detail   : arbitrary JSON-serialisable context
        severity : ``info`` | ``low`` | ``medium`` | ``high`` | ``critical``
        """
        record: Dict[str, Any] = {
            "ts": _utc_now(),
            "host": self._host,
            "pid": os.getpid(),
            "actor": actor,
            "action": action,
            "target": target,
            "result": result,
            "severity": severity,
            "detail": detail or {},
        }
        if self.hash_chain:
            record["_prev"] = self._last_hash
            payload = json.dumps(record, sort_keys=True, ensure_ascii=False)
            record["_hash"] = self._hash_record(self._last_hash, payload)
            self._last_hash = record["_hash"]

        line = json.dumps(record, ensure_ascii=False)
        with open(self.audit_file, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")

        # Mirror to the human log at an appropriate level.
        msg = f"[{actor}] {action} -> {target} ({result})"
        if result == "failure" or severity in ("high", "critical"):
            self.log.error(msg)
        elif result == "denied" or severity == "medium":
            self.log.warning(msg)
        else:
            self.log.info(msg)
        return record

    # --------------------------------------------------------- integrity check
    def verify_chain(self, audit_file: Optional[Path] = None) -> Dict[str, Any]:
        """
        Re-walk the hash chain of an audit file and report the first break.

        A record is valid when (a) its ``_prev`` equals the previous record's
        ``_hash`` and (b) recomputing SHA-256 over ``_prev + <record without
        _hash>`` reproduces the stored ``_hash`` — i.e. exactly how it was
        written in :meth:`event`.
        """
        path = Path(audit_file) if audit_file else self.audit_file
        if not path.exists():
            return {"ok": True, "checked": 0, "message": "no audit file yet"}

        prev_hash = "0" * 64
        count = 0
        with open(path, "r", encoding="utf-8") as fh:
            for i, line in enumerate(fh, 1):
                line = line.strip()
                if not line:
                    continue
                rec = json.loads(line)
                stored = rec.pop("_hash", None)
                if stored is None:            # chain not enabled for this record
                    count += 1
                    continue
                rec_prev = rec.get("_prev", "0" * 64)
                payload = json.dumps(rec, sort_keys=True, ensure_ascii=False)
                recomputed = self._hash_record(rec_prev, payload)
                count += 1
                if rec_prev != prev_hash or stored != recomputed:
                    return {"ok": False, "checked": count, "break_at_line": i,
                            "message": f"hash chain broken at line {i}"}
                prev_hash = stored
        return {"ok": True, "checked": count, "message": "chain intact"}

    # --------------------------------------------------------------- raw output
    def save_raw(self, name: str, content: str, ext: str = "txt") -> Path:
        """Persist raw tool output and return its path (referenced from reports)."""
        ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in name)
        out = self.raw_dir / f"{ts}_{safe}.{ext}"
        out.write_text(content, encoding="utf-8")
        return out

    # convenience passthroughs -------------------------------------------------
    def info(self, msg: str) -> None: self.log.info(msg)
    def warn(self, msg: str) -> None: self.log.warning(msg)
    def error(self, msg: str) -> None: self.log.error(msg)
    def debug(self, msg: str) -> None: self.log.debug(msg)
