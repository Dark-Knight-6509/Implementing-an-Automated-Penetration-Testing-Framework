"""
core.auth
=========
User authentication and Role-Based Access Control (RBAC) for Dark_Hunter-APT.

Design goals
------------
* **No compiled dependencies** for the security-critical path: passwords are
  hashed with :func:`hashlib.pbkdf2_hmac` (PBKDF2-HMAC-SHA256) from the standard
  library, with a per-user random salt and a high iteration count.
* **Strong password policy** enforced on every set/change.
* **Account lockout** after N consecutive failures for a configurable window.
* **TOTP MFA (RFC 6238) via PyOTP** — a user enrols by scanning an ``otpauth://``
  QR code with an authenticator app (e.g. **Aegis Authenticator**, Google
  Authenticator, Authy). The app then generates rotating 6-digit codes which are
  verified here with :mod:`pyotp`. Enrolment is confirmed with a live code before
  it is activated, so a mis-scanned secret can never lock an account out.
* **RBAC**: roles (config/roles.yaml) map to permissions; every privileged
  action is gated by :meth:`User.can`.

User records live in ``config/users.json`` (0600). Secrets (password hashes,
TOTP seeds) never leave that file; nothing sensitive is logged.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

try:
    import yaml
except ImportError:  # pragma: no cover
    raise SystemExit("PyYAML is required. Run: pip install -r requirements.txt")

try:
    import pyotp
    _HAS_OTP = True
except Exception:  # pragma: no cover
    _HAS_OTP = False


# A tiny built-in weak-password list. Extend via the policy if needed.
_COMMON_PASSWORDS = {
    "password", "password1", "password123", "123456", "12345678", "qwerty",
    "letmein", "admin", "admin123", "welcome", "welcome1", "changeme",
    "p@ssw0rd", "passw0rd", "iloveyou", "dragon", "monkey", "root", "toor",
}


class AuthError(Exception):
    """Raised for authentication / authorization failures."""


class MFARequired(AuthError):
    """Password was correct but a TOTP code is still needed.

    This is *not* a failed login — it signals the caller to prompt for the
    6-digit authenticator code and retry — so it is deliberately not written to
    the audit log as a denial.
    """


# ---------------------------------------------------------------------------
# Password hashing (PBKDF2-HMAC-SHA256, stdlib only)
# ---------------------------------------------------------------------------
def hash_password(password: str, iterations: int, salt: Optional[bytes] = None) -> str:
    salt = salt or secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return "pbkdf2_sha256${}${}${}".format(
        iterations,
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(dk).decode("ascii"),
    )


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iters, b64salt, b64hash = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        salt = base64.b64decode(b64salt)
        expected = base64.b64decode(b64hash)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, int(iters))
        return hmac.compare_digest(dk, expected)   # constant-time comparison
    except Exception:
        return False


def check_password_policy(password: str, policy: Dict) -> List[str]:
    """Return a list of policy violations (empty list == compliant)."""
    problems: List[str] = []
    if len(password) < policy.get("min_length", 12):
        problems.append(f"must be at least {policy.get('min_length', 12)} characters")
    if policy.get("require_upper", True) and not re.search(r"[A-Z]", password):
        problems.append("must contain an uppercase letter")
    if policy.get("require_lower", True) and not re.search(r"[a-z]", password):
        problems.append("must contain a lowercase letter")
    if policy.get("require_digit", True) and not re.search(r"\d", password):
        problems.append("must contain a digit")
    if policy.get("require_symbol", True) and not re.search(r"[^A-Za-z0-9]", password):
        problems.append("must contain a symbol")
    if policy.get("forbid_common", True) and password.lower() in _COMMON_PASSWORDS:
        problems.append("is a commonly-used password")
    return problems


# ---------------------------------------------------------------------------
# TOTP secret generation (PyOTP)
# ---------------------------------------------------------------------------
def generate_totp_secret() -> str:
    """Return a new random base32 TOTP secret (compatible with any RFC 6238 app)."""
    if not _HAS_OTP:
        raise AuthError("PyOTP is required for MFA. Run: pip install -r requirements.txt")
    return pyotp.random_base32()


# ---------------------------------------------------------------------------
# User model
# ---------------------------------------------------------------------------
@dataclass
class User:
    username: str
    pw_hash: str
    roles: List[str] = field(default_factory=list)
    permissions: List[str] = field(default_factory=list)   # effective, computed
    mfa_secret: Optional[str] = None                       # TOTP seed (base32)
    disabled: bool = False
    failed_logins: int = 0
    locked_until: float = 0.0
    created: str = ""
    last_login: str = ""

    @property
    def mfa_enabled(self) -> bool:
        """True if a TOTP second factor is active."""
        return bool(self.mfa_secret)

    def can(self, permission: str) -> bool:
        return "*" in self.permissions or permission in self.permissions

    def require(self, permission: str) -> None:
        if not self.can(permission):
            raise AuthError(
                f"User '{self.username}' lacks permission '{permission}' "
                f"(roles: {', '.join(self.roles) or 'none'})"
            )

    def to_record(self) -> Dict:
        return {
            "username": self.username,
            "pw_hash": self.pw_hash,
            "roles": self.roles,
            "mfa_secret": self.mfa_secret,
            "disabled": self.disabled,
            "failed_logins": self.failed_logins,
            "locked_until": self.locked_until,
            "created": self.created,
            "last_login": self.last_login,
        }


class AuthManager:
    """Loads users + roles, authenticates, and enforces RBAC."""

    def __init__(self, config, audit=None):
        self.cfg = config
        self.audit = audit
        self.users_file = config.path("auth.users_file")
        self.roles = self._load_roles(config.path("auth.roles_file"))
        self.policy = config.get("auth.password_policy", {})
        self.iterations = int(config.get("auth.pbkdf2_iterations", 480000))
        self.max_failed = int(config.get("auth.max_failed_logins", 5))
        self.lockout_minutes = int(config.get("auth.lockout_minutes", 15))
        # MFA = TOTP (RFC 6238) via PyOTP, paired with an authenticator app
        # (Aegis / Google Authenticator / Authy / ...).
        self.mfa_enabled = bool(config.get("auth.mfa.enabled", True))
        self.mfa_issuer = str(config.get("auth.mfa.issuer", "Dark_Hunter-APT"))
        self.mfa_digits = int(config.get("auth.mfa.digits", 6))
        self.mfa_period = int(config.get("auth.mfa.period", 30))
        self.mfa_valid_window = int(config.get("auth.mfa.valid_window", 1))
        self.users: Dict[str, User] = self._load_users()

    # ------------------------------------------------------------- persistence
    def _load_roles(self, path: Path) -> Dict:
        with open(path, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
        return data.get("roles", {})

    def _load_users(self) -> Dict[str, User]:
        if not self.users_file.exists():
            return {}
        with open(self.users_file, "r", encoding="utf-8") as fh:
            records = json.load(fh)
        users: Dict[str, User] = {}
        for rec in records:
            u = User(
                username=rec["username"], pw_hash=rec["pw_hash"],
                roles=rec.get("roles", []), mfa_secret=rec.get("mfa_secret"),
                disabled=rec.get("disabled", False),
                failed_logins=rec.get("failed_logins", 0),
                locked_until=rec.get("locked_until", 0.0),
                created=rec.get("created", ""), last_login=rec.get("last_login", ""),
            )
            u.permissions = self._effective_permissions(u.roles)
            users[u.username] = u
        return users

    def _save_users(self) -> None:
        self.users_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.users_file.with_suffix(".tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump([u.to_record() for u in self.users.values()], fh, indent=2)
        os.replace(tmp, self.users_file)
        try:
            os.chmod(self.users_file, 0o600)   # protect password hashes
        except OSError:
            pass

    def _effective_permissions(self, roles: List[str]) -> List[str]:
        perms: set = set()
        for role in roles:
            rdef = self.roles.get(role, {})
            for p in rdef.get("permissions", []):
                perms.add(p)
        return sorted(perms)

    def role_requires_mfa(self, roles: List[str]) -> bool:
        return any(self.roles.get(r, {}).get("require_mfa", False) for r in roles)

    # -------------------------------------------------------------- user admin
    def create_user(self, username: str, password: str, roles: List[str],
                    actor: str = "system") -> User:
        if username in self.users:
            raise AuthError(f"User '{username}' already exists")
        unknown = [r for r in roles if r not in self.roles]
        if unknown:
            raise AuthError(f"Unknown role(s): {', '.join(unknown)}")
        problems = check_password_policy(password, self.policy)
        if problems:
            raise AuthError("Password policy violation: " + "; ".join(problems))
        u = User(
            username=username,
            pw_hash=hash_password(password, self.iterations),
            roles=roles,
            created=datetime.now(timezone.utc).isoformat(),
        )
        u.permissions = self._effective_permissions(roles)
        self.users[username] = u
        self._save_users()
        if self.audit:
            self.audit.event("auth.user.create", actor=actor, target=username,
                             result="success", detail={"roles": roles})
        return u

    def set_password(self, username: str, password: str, actor: str = "system") -> None:
        u = self._get(username)
        problems = check_password_policy(password, self.policy)
        if problems:
            raise AuthError("Password policy violation: " + "; ".join(problems))
        u.pw_hash = hash_password(password, self.iterations)
        u.failed_logins = 0
        u.locked_until = 0.0
        self._save_users()
        if self.audit:
            self.audit.event("auth.user.setpw", actor=actor, target=username, result="success")

    def set_disabled(self, username: str, disabled: bool, actor: str = "system") -> None:
        u = self._get(username)
        u.disabled = disabled
        self._save_users()
        if self.audit:
            self.audit.event("auth.user.disable" if disabled else "auth.user.enable",
                             actor=actor, target=username, result="success")

    def assign_roles(self, username: str, roles: List[str], actor: str = "system") -> None:
        unknown = [r for r in roles if r not in self.roles]
        if unknown:
            raise AuthError(f"Unknown role(s): {', '.join(unknown)}")
        u = self._get(username)
        u.roles = roles
        u.permissions = self._effective_permissions(roles)
        self._save_users()
        if self.audit:
            self.audit.event("auth.user.roles", actor=actor, target=username,
                             result="success", detail={"roles": roles})

    def delete_user(self, username: str, actor: str = "system") -> None:
        """Permanently remove a user account from the store.

        Refuses to delete the last remaining admin so the framework can never be
        locked out of its own user management. Prefer ``set_disabled`` when you
        want to keep the account's audit history intact.
        """
        u = self._get(username)
        if "admin" in u.roles:
            other_admins = [name for name, usr in self.users.items()
                            if name != username and "admin" in usr.roles]
            if not other_admins:
                raise AuthError(
                    f"Refusing to delete '{username}': it is the last admin account")
        del self.users[username]
        self._save_users()
        if self.audit:
            self.audit.event("auth.user.delete", actor=actor, target=username,
                             result="success", detail={"roles": u.roles})

    def _get(self, username: str) -> User:
        if username not in self.users:
            raise AuthError(f"No such user: {username}")
        return self.users[username]

    # ----------------------------------------------------------------- MFA (TOTP)
    def _totp(self, secret: str) -> "pyotp.TOTP":
        return pyotp.TOTP(secret, digits=self.mfa_digits, interval=self.mfa_period)

    def provisioning_uri(self, username: str, secret: str) -> str:
        """Build the ``otpauth://`` URI to show as a QR for an authenticator app."""
        if not _HAS_OTP:
            raise AuthError("PyOTP is required for MFA. Run: pip install -r requirements.txt")
        return self._totp(secret).provisioning_uri(name=username,
                                                    issuer_name=self.mfa_issuer)

    def verify_totp_code(self, secret: Optional[str], token: Optional[str]) -> bool:
        """True if *token* is currently valid for *secret* (± ``valid_window`` steps)."""
        if not (_HAS_OTP and secret and token):
            return False
        token = token.replace(" ", "").strip()
        if not (token.isdigit() and len(token) == self.mfa_digits):
            return False
        return self._totp(secret).verify(token, valid_window=self.mfa_valid_window)

    def set_mfa_secret(self, username: str, secret: str, actor: str = "system") -> None:
        """Store a (confirmed) TOTP secret for the user, activating MFA."""
        if not self.mfa_enabled:
            raise AuthError("MFA is disabled in configuration (auth.mfa.enabled).")
        if not secret:
            raise AuthError("A TOTP secret is required to enable MFA.")
        u = self._get(username)
        u.mfa_secret = secret
        self._save_users()
        if self.audit:
            self.audit.event("auth.mfa.enroll", actor=actor, target=username,
                             result="success", detail={"method": "totp"})

    def disable_mfa(self, username: str, actor: str = "system") -> bool:
        """Turn off MFA for a user by clearing their TOTP secret.

        Returns True if a secret was cleared, False if MFA was already off. A role
        with ``require_mfa: true`` will still log an unenrolled warning at login,
        but the user can then sign in with their password alone.
        """
        u = self._get(username)
        had = u.mfa_enabled
        u.mfa_secret = None
        self._save_users()
        if had and self.audit:
            self.audit.event("auth.mfa.disable", actor=actor, target=username,
                             result="success", severity="medium")
        return had

    # ----------------------------------------------------------------- login
    def authenticate(self, username: str, password: str,
                     mfa_token: Optional[str] = None) -> User:
        u = self.users.get(username)
        now = time.time()
        if u is None:
            # Run a dummy hash to keep timing uniform (user-enumeration resistance).
            hash_password(password, self.iterations)
            self._deny(username, "unknown user")
        if u.disabled:
            self._deny(username, "account disabled")
        if u.locked_until and now < u.locked_until:
            mins = int((u.locked_until - now) / 60) + 1
            self._deny(username, f"account locked for ~{mins} min")

        if not verify_password(password, u.pw_hash):
            u.failed_logins += 1
            if u.failed_logins >= self.max_failed:
                u.locked_until = now + self.lockout_minutes * 60
                u.failed_logins = 0
                self._save_users()
                self._deny(username, "too many failures — account locked")
            self._save_users()
            self._deny(username, "bad password")

        # Password OK — enforce MFA where it applies. MFA = TOTP: the caller
        # prompts for the authenticator's 6-digit code and passes it as
        # `mfa_token`. A role that *requires* MFA for a user who has not enrolled
        # is surfaced as a warning rather than a lockout (matching the original
        # policy, which skipped the check when no secret was stored).
        if u.mfa_enabled:
            if not mfa_token:
                # Not a failure — the caller just hasn't been asked for the code
                # yet. Don't log a denial; let them prompt and retry.
                exc = MFARequired("A 6-digit authenticator code is required.")
                exc.channel = "totp"
                raise exc
            if not self.verify_totp_code(u.mfa_secret, mfa_token):
                self._deny(username, "invalid MFA code")
        elif self.role_requires_mfa(u.roles) and self.audit:
            self.audit.event("auth.mfa.unenrolled", actor=username, target="framework",
                             result="success", severity="low",
                             detail={"note": "role requires MFA but user has not enrolled"})

        u.failed_logins = 0
        u.locked_until = 0.0
        u.last_login = datetime.now(timezone.utc).isoformat()
        self._save_users()
        if self.audit:
            self.audit.event("auth.login", actor=username, target="framework",
                             result="success",
                             detail={"mfa": u.mfa_enabled,
                                     "method": "totp" if u.mfa_enabled else "none"})
        return u

    def _deny(self, username: str, reason: str):
        if self.audit:
            self.audit.event("auth.login", actor=username or "?", target="framework",
                             result="denied", severity="medium", detail={"reason": reason})
        raise AuthError(f"Authentication failed: {reason}")
