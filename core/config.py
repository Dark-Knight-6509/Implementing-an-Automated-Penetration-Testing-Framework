"""
core.config
===========
Loads and validates Dark_Hunter-APT configuration.

Resolves all relative paths against the project root so the framework works
regardless of the current working directory. Values from ``config/config.yaml``
can be overridden programmatically (e.g. from CLI flags).
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict

try:
    import yaml
except ImportError:  # pragma: no cover
    raise SystemExit(
        "PyYAML is required. Install dependencies first:\n"
        "    pip install -r requirements.txt"
    )

# Project root = parent of this file's directory (…/Dark_Hunter-APT)
PROJECT_ROOT = Path(__file__).resolve().parent.parent


class Config:
    """Thin wrapper around the parsed YAML with dotted-key access and path resolution."""

    def __init__(self, data: Dict[str, Any], path: Path):
        self._data = data
        self._path = path

    # ------------------------------------------------------------------ access
    def get(self, dotted_key: str, default: Any = None) -> Any:
        """Fetch a nested value using ``a.b.c`` notation."""
        node: Any = self._data
        for part in dotted_key.split("."):
            if isinstance(node, dict) and part in node:
                node = node[part]
            else:
                return default
        return node

    def set(self, dotted_key: str, value: Any) -> None:
        parts = dotted_key.split(".")
        node = self._data
        for part in parts[:-1]:
            node = node.setdefault(part, {})
        node[parts[-1]] = value

    def __getitem__(self, key: str) -> Any:
        return self._data[key]

    @property
    def raw(self) -> Dict[str, Any]:
        return self._data

    # -------------------------------------------------------------------- paths
    def path(self, dotted_key: str, default: str = "") -> Path:
        """Resolve a configured path (relative values are anchored to the project root)."""
        value = self.get(dotted_key, default)
        return self.resolve(value)

    @staticmethod
    def resolve(value: str | os.PathLike) -> Path:
        p = Path(value)
        return p if p.is_absolute() else (PROJECT_ROOT / p)

    # ------------------------------------------------------------------- secrets
    @staticmethod
    def secret(env_var: str) -> str | None:
        """Read a secret from the environment (never store secrets in config)."""
        return os.environ.get(env_var) if env_var else None


def load_config(config_path: str | os.PathLike | None = None) -> Config:
    """Load the main configuration file and merge in the roles file."""
    cfg_path = Path(config_path) if config_path else (PROJECT_ROOT / "config" / "config.yaml")
    if not cfg_path.is_absolute():
        cfg_path = PROJECT_ROOT / cfg_path
    if not cfg_path.exists():
        raise FileNotFoundError(f"Configuration file not found: {cfg_path}")

    with open(cfg_path, "r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}

    cfg = Config(data, cfg_path)

    # Ensure required working directories exist.
    for key in ("logging.audit_dir", "logging.raw_dir", "reporting.output_dir", "auth.session_dir"):
        p = cfg.path(key)
        p.mkdir(parents=True, exist_ok=True)

    return cfg
