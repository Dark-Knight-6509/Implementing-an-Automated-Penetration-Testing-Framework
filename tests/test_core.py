"""
Unit tests for Dark_Hunter-APT core safety & correctness logic.

Run from the project root:
    source .venv/bin/activate
    python -m pytest tests/ -v          # if pytest is installed
    python tests/test_core.py           # plain-stdlib fallback runner
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import json
import tempfile

from core.scope_guard import normalize_target, is_valid_target
from core.auth import (check_password_policy, hash_password, verify_password,
                       generate_totp_secret,
                       AuthManager, AuthError, MFARequired)
from modules.web_scan import WebScanModule
from modules.base import Finding
from ml.prioritize import heuristic_score


POLICY = {"min_length": 12, "require_upper": True, "require_lower": True,
          "require_digit": True, "require_symbol": True, "forbid_common": True}


# ---------------------------------------------------------------- scope guard
def test_normalize_target():
    assert normalize_target("https://App.Example.com:8443/login") == "app.example.com"
    assert normalize_target("10.0.0.5:22") == "10.0.0.5"
    assert normalize_target("192.168.0.0/24") == "192.168.0.0/24"
    assert normalize_target("HOST.local") == "host.local"


def test_is_valid_target():
    assert is_valid_target("192.168.1.1")
    assert is_valid_target("10.0.0.0/8")
    assert is_valid_target("example.com")
    assert is_valid_target("http://example.com/path")
    assert not is_valid_target("not a target!!")
    assert not is_valid_target("")


# ---------------------------------------------------------------- auth
def test_password_policy():
    assert check_password_policy("Str0ng!Passw0rd", POLICY) == []
    assert "at least 12" in " ".join(check_password_policy("Ab1!", POLICY))
    assert check_password_policy("password123", POLICY)         # common + no symbol/upper
    assert check_password_policy("alllowercase1!", POLICY)      # no uppercase


def test_pbkdf2_roundtrip():
    h = hash_password("Correct!Horse12", iterations=50000)
    assert verify_password("Correct!Horse12", h)
    assert not verify_password("wrong", h)
    assert h.startswith("pbkdf2_sha256$")


# ---------------------------------------------------------------- MFA login flow
class _FakeConfig:
    """Minimal Config stand-in for AuthManager (temp user store, real roles)."""
    def __init__(self, users_file):
        self._users_file = Path(users_file)
        self._roles_file = Path(__file__).resolve().parent.parent / "config" / "roles.yaml"

    def path(self, key, default=None):
        return self._users_file if key == "auth.users_file" else self._roles_file

    def get(self, key, default=None):
        return {
            "auth.password_policy": POLICY,
            "auth.pbkdf2_iterations": 50000,
            "auth.mfa.enabled": True,
            "auth.mfa.issuer": "Dark_Hunter-APT",
            "auth.mfa.digits": 6,
            "auth.mfa.period": 30,
            "auth.mfa.valid_window": 1,
        }.get(key, default)


# ---------------------------------------------------------------- TOTP helpers
def test_totp_secret_and_provisioning_uri():
    try:
        import pyotp
    except ImportError:
        print("SKIP  test_totp_secret_and_provisioning_uri (pyotp not installed)"); return
    with tempfile.TemporaryDirectory() as d:
        am = AuthManager(_FakeConfig(Path(d) / "users.json"))
        secret = generate_totp_secret()
        assert secret and secret.isalnum()
        uri = am.provisioning_uri("alice", secret)
        assert uri.startswith("otpauth://totp/")
        assert "issuer=Dark_Hunter-APT" in uri
        assert f"secret={secret}" in uri
        # verify_totp_code accepts a live code and rejects a wrong one
        good = pyotp.TOTP(secret, digits=6, interval=30).now()
        assert am.verify_totp_code(secret, good)
        assert not am.verify_totp_code(secret, "000000")
        assert not am.verify_totp_code(secret, "12345")      # wrong length
        assert not am.verify_totp_code(None, good)           # no secret


# ---------------------------------------------------------------- TOTP MFA login
def test_totp_mfa_login_flow():
    try:
        import pyotp
    except ImportError:
        print("SKIP  test_totp_mfa_login_flow (pyotp not installed)"); return
    with tempfile.TemporaryDirectory() as d:
        am = AuthManager(_FakeConfig(Path(d) / "users.json"))
        am.create_user("mallory", "Str0ng!Passw0rd", roles=["analyst"])

        # Not enrolled -> password alone authenticates (no MFA demanded).
        assert am.authenticate("mallory", "Str0ng!Passw0rd").username == "mallory"
        assert not am.users["mallory"].mfa_enabled

        # Enrol: generate a secret, confirm a live code, then activate.
        secret = generate_totp_secret()
        assert am.verify_totp_code(secret, pyotp.TOTP(secret, interval=30).now())
        am.set_mfa_secret("mallory", secret)
        assert am.users["mallory"].mfa_enabled

        # No code -> MFARequired (totp channel), not a denial.
        try:
            am.authenticate("mallory", "Str0ng!Passw0rd")
            assert False, "expected MFARequired for an enrolled user"
        except MFARequired as e:
            assert getattr(e, "channel", None) == "totp"

        # Correct code -> OK.
        good = pyotp.TOTP(secret, interval=30).now()
        assert am.authenticate("mallory", "Str0ng!Passw0rd",
                               mfa_token=good).username == "mallory"

        # Wrong code -> AuthError, specifically NOT MFARequired.
        try:
            am.authenticate("mallory", "Str0ng!Passw0rd", mfa_token="000000")
            assert False, "expected AuthError for a wrong code"
        except MFARequired:
            assert False, "a wrong code must deny, not re-prompt"
        except AuthError:
            pass

        # disable_mfa clears the secret -> password-only login again.
        assert am.disable_mfa("mallory")
        assert not am.users["mallory"].mfa_enabled
        assert am.users["mallory"].mfa_secret is None
        assert am.authenticate("mallory", "Str0ng!Passw0rd").username == "mallory"


# ---------------------------------------------------------------- nikto severity
def test_nikto_severity_no_false_positives():
    # "force" must NOT trigger "rce"
    assert WebScanModule._nikto_severity("use '-C all' to force check all dirs") == "info"
    assert WebScanModule._nikto_severity("brute force file names via MultiViews") == "low"
    assert WebScanModule._nikto_severity("possible SQL injection in id") == "high"
    assert WebScanModule._nikto_severity("phpinfo() output was found") == "medium"
    assert WebScanModule._nikto_severity("header missing: content-security-policy") == "low"


# ---------------------------------------------------------------- prioritiser
def test_heuristic_score_orders_risk():
    confirmed = Finding(title="Confirmed vulnerable (check)", target="t", severity="high",
                        source="metasploit", cvss=9.0, cve=["CVE-2021-1"])
    info = Finding(title="Open port", target="t", severity="info", source="nmap")
    assert heuristic_score(confirmed) > heuristic_score(info)
    assert 0 <= heuristic_score(info) <= 100
    assert heuristic_score(confirmed) >= 90


# ---------------------------------------------------------------- runner
def _run():
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    passed = 0
    for fn in fns:
        try:
            fn(); passed += 1; print(f"PASS  {fn.__name__}")
        except AssertionError as e:
            print(f"FAIL  {fn.__name__}: {e}")
        except Exception as e:
            print(f"ERROR {fn.__name__}: {type(e).__name__}: {e}")
    print(f"\n{passed}/{len(fns)} tests passed")
    return passed == len(fns)


if __name__ == "__main__":
    sys.exit(0 if _run() else 1)
