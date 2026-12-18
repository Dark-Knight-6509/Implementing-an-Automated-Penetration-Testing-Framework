"""
core.context
============
The small, explicit object threaded through every module and the orchestrator.
It carries the shared services (config, audit logger, scope guard) plus the
per-run state (operator, authorized scope, aggressive flag, output locations).

Keeping this in its own module avoids circular imports between the orchestrator
and the testing modules.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional


@dataclass
class RunContext:
    config: object                      # core.config.Config
    audit: object                       # core.logging_engine.AuditLogger
    guard: object                       # core.scope_guard.ScopeGuard
    actor: str = "system"               # authenticated operator username
    permissions: List[str] = field(default_factory=list)
    aggressive: bool = False            # gated: enables exploit/brute techniques
    run_id: str = ""
    raw_dir: Optional[Path] = None

    def can(self, permission: str) -> bool:
        return "*" in self.permissions or permission in self.permissions
