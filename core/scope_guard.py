"""
core.scope_guard
================
Technical safety rail. Two responsibilities:

1. **Target normalization & validation** — turn whatever the operator typed
   (``https://app.example.com:8443/login``, ``10.0.0.0/24``, ``host.example.com``)
   into a canonical host/IP/CIDR, and confirm it is a syntactically valid target.

2. **Non-destructive enforcement** — refuse tool invocations that use known-
   disruptive techniques (DoS/brute/exploit nmap scripts, Metasploit DoS
   modules) unless aggressive mode is explicitly enabled by a sufficiently-
   privileged operator.

The tool takes a URL/IP directly and runs; the operator is responsible for
being authorized to test the target.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from typing import List, Optional
from urllib.parse import urlparse


# --------------------------------------------------------------------------- #
#  Target normalization
# --------------------------------------------------------------------------- #
def normalize_target(raw: str) -> str:
    """
    Reduce a user-supplied target to a canonical host/IP/CIDR string.

    * URLs            -> their hostname (``https://a.b/c`` -> ``a.b``)
    * host:port       -> host
    * IPs / CIDRs     -> unchanged
    * bare hostnames  -> unchanged (lower-cased)
    """
    raw = (raw or "").strip()
    if not raw:
        return raw
    if "://" in raw:
        host = urlparse(raw).hostname or raw
        return host.lower()
    # CIDR?
    if "/" in raw:
        try:
            ipaddress.ip_network(raw, strict=False)
            return raw
        except ValueError:
            pass
    # host:port (but not IPv6 literals)
    if raw.count(":") == 1 and not _looks_like_ipv6(raw):
        raw = raw.split(":")[0]
    return raw.lower()


def _looks_like_ipv6(value: str) -> bool:
    try:
        ipaddress.IPv6Address(value.strip("[]"))
        return True
    except ValueError:
        return value.count(":") >= 2


def is_valid_target(raw: str) -> bool:
    """A target is valid if it is a resolvable host, an IP, a CIDR, or a URL host."""
    t = normalize_target(raw)
    if not t:
        return False
    # IP or CIDR
    try:
        ipaddress.ip_network(t, strict=False)
        return True
    except ValueError:
        pass
    # hostname pattern (RFC-1123-ish)
    return bool(re.match(r"^(?=.{1,253}$)([a-z0-9_](-?[a-z0-9_])*\.)*[a-z0-9_](-?[a-z0-9_])*$", t))


def resolve_ip(target: str) -> Optional[str]:
    try:
        return socket.gethostbyname(normalize_target(target))
    except OSError:
        return None


def is_private(target: str) -> Optional[bool]:
    """True/False if the (resolved) target is RFC1918/loopback/link-local; None if unknown."""
    t = normalize_target(target)
    ip = t if _is_ip(t) else resolve_ip(t)
    if not ip:
        return None
    try:
        addr = ipaddress.ip_address(ip)
        return addr.is_private or addr.is_loopback or addr.is_link_local
    except ValueError:
        return None


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


# --------------------------------------------------------------------------- #
#  Non-destructive enforcement + target validation
# --------------------------------------------------------------------------- #
@dataclass
class GuardDecision:
    allowed: bool
    reason: str


class ScopeGuard:
    def __init__(self, config, audit=None):
        self.cfg = config
        self.audit = audit
        self.non_destructive = bool(config.get("safety.non_destructive_mode", True))
        self.bad_nmap = config.get("safety.dangerous_nmap_scripts", []) or []
        self.bad_msf = config.get("safety.dangerous_msf_fragments", []) or []

    # ---- target-level check -------------------------------------------------
    def check_target(self, target: str, actor: str = "system") -> GuardDecision:
        """Confirm the target is a syntactically valid host / IP / CIDR / URL."""
        t = normalize_target(target)
        if not is_valid_target(t):
            return self._deny(actor, target, "target is not a valid host/IP/CIDR/URL")
        return GuardDecision(True, "target permitted")

    # ---- technique-level checks --------------------------------------------
    def check_nmap_scripts(self, script_value: str, aggressive: bool) -> GuardDecision:
        if not script_value:
            return GuardDecision(True, "no scripts")
        low = script_value.lower()
        for bad in self.bad_nmap:
            if bad in low:
                if bad == "brute" and aggressive:
                    continue
                if self.non_destructive and not aggressive:
                    return GuardDecision(False, f"nmap script '{bad}' blocked in non-destructive mode")
                if bad in ("dos", "broadcast") and not aggressive:
                    return GuardDecision(False, f"nmap script '{bad}' requires aggressive mode")
        return GuardDecision(True, "scripts permitted")

    def check_msf_module(self, module: str, aggressive: bool) -> GuardDecision:
        low = (module or "").lower()
        for bad in self.bad_msf:
            if bad in low:
                return GuardDecision(False, f"Metasploit module '{module}' is disruptive and is refused")
        if low.startswith("exploit/") and self.non_destructive and not aggressive:
            return GuardDecision(False,
                                 "actual exploit modules require aggressive mode + confirmation "
                                 "(non-destructive mode is on)")
        return GuardDecision(True, "module permitted")

    # ---- helper -------------------------------------------------------------
    def _deny(self, actor: str, target: str, reason: str) -> GuardDecision:
        if self.audit:
            self.audit.event("target.invalid", actor=actor, target=target,
                             result="denied", severity="medium", detail={"reason": reason})
        return GuardDecision(False, reason)
