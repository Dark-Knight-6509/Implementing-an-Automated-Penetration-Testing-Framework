"""
modules.base
============
Shared building blocks for every testing module.

* :class:`Finding` — the normalized result record every module emits, so that
  reporting, ML prioritisation and platform integrations all speak one schema.
* :class:`BaseModule` — common plumbing: tool-availability checks, a guarded
  subprocess runner with timeout + raw-output capture, and audit hooks.

Modules never call ``subprocess`` directly; they go through
:meth:`BaseModule.run_tool`, which enforces timeouts, records the exact command
line to the audit trail, and persists raw output for evidence.
"""
from __future__ import annotations

import shlex
import shutil
import subprocess
import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from core.context import RunContext

SEVERITY_ORDER = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "unknown": 0}


@dataclass
class Finding:
    """A single normalized security finding."""
    title: str
    target: str
    severity: str = "info"              # critical|high|medium|low|info
    source: str = ""                    # module / tool that produced it
    description: str = ""
    evidence: str = ""                  # short excerpt proving the finding
    remediation: str = ""
    cvss: Optional[float] = None
    cve: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)
    raw_ref: str = ""                   # path to raw tool output on disk
    risk_score: Optional[float] = None  # filled by the ML/heuristic prioritiser
    metadata: Dict[str, Any] = field(default_factory=dict)
    finding_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def severity_rank(self) -> int:
        return SEVERITY_ORDER.get(self.severity.lower(), 0)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class ToolResult:
    def __init__(self, rc: int, stdout: str, stderr: str, raw_path: Optional[Path], cmd: str):
        self.rc = rc
        self.stdout = stdout
        self.stderr = stderr
        self.raw_path = raw_path
        self.cmd = cmd

    @property
    def ok(self) -> bool:
        return self.rc == 0


class ModuleError(Exception):
    pass


class BaseModule:
    #: Human name, the permission required to run it, and the phase it belongs to.
    name: str = "base"
    permission: str = ""
    phase: str = "misc"

    def __init__(self, ctx: RunContext):
        self.ctx = ctx
        self.cfg = ctx.config
        self.audit = ctx.audit
        self.guard = ctx.guard

    # ------------------------------------------------------------- tool helpers
    def tool_bin(self, key: str, default: str) -> str:
        return self.cfg.get(f"tools.{key}.bin", default) or default

    def tool_available(self, binary: str) -> bool:
        return shutil.which(binary) is not None

    def require_tool(self, binary: str) -> None:
        if not self.tool_available(binary):
            raise ModuleError(
                f"Required tool '{binary}' is not on PATH. See install.sh / README.md.")

    # --------------------------------------------------------- subprocess runner
    def run_tool(self, cmd: List[str], *, timeout: int = 1800,
                 raw_name: Optional[str] = None, raw_ext: str = "txt",
                 input_text: Optional[str] = None) -> ToolResult:
        """
        Execute an external tool safely.

        * ``cmd`` is always a list (no shell) to avoid injection.
        * the full command line is recorded to the audit trail *before* running,
        * stdout/stderr are captured, truncated-safely, and saved as raw evidence,
        * a timeout prevents runaway scans.
        """
        printable = " ".join(shlex.quote(c) for c in cmd)
        self.audit.event(f"tool.exec", actor=self.ctx.actor, target=self._target_hint(cmd),
                         result="info", detail={"module": self.name, "cmd": printable})
        self.audit.debug(f"[{self.name}] exec: {printable}")
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=timeout,
                input=input_text, check=False,
            )
            out, err, rc = proc.stdout, proc.stderr, proc.returncode
        except FileNotFoundError:
            raise ModuleError(f"Tool not found: {cmd[0]}")
        except subprocess.TimeoutExpired as e:
            out = (e.stdout or b"").decode() if isinstance(e.stdout, bytes) else (e.stdout or "")
            err = f"[timeout after {timeout}s]\n" + (
                (e.stderr or b"").decode() if isinstance(e.stderr, bytes) else (e.stderr or ""))
            rc = 124

        raw_path = None
        if raw_name:
            body = f"$ {printable}\n\n----- STDOUT -----\n{out}\n----- STDERR -----\n{err}\n"
            raw_path = self.audit.save_raw(raw_name, body, ext=raw_ext)
        return ToolResult(rc, out, err, raw_path, printable)

    @staticmethod
    def _target_hint(cmd: List[str]) -> str:
        # Best-effort: the last non-flag token is usually the target.
        for token in reversed(cmd):
            if not token.startswith("-"):
                return token
        return "-"

    # --------------------------------------------------------------- interface
    def run(self, target: str, options: Dict[str, Any]) -> List[Finding]:
        """Override in subclasses. Returns a list of Finding objects."""
        raise NotImplementedError
