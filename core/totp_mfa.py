"""
core.totp_mfa
=============
Helpers for TOTP (RFC 6238) multi-factor auth using **PyOTP**, designed to pair
with a standard authenticator app such as **Aegis Authenticator** (open-source,
Android) — or Google Authenticator / Authy / FreeOTP, etc.

Enrolment shows an ``otpauth://`` provisioning URI as a scannable QR code; the
user adds it to their authenticator, which then generates the rotating 6-digit
codes entered at login. The verification itself lives in :mod:`core.auth`; this
module only renders the QR so the auth path has no display dependencies.
"""
from __future__ import annotations

from typing import Optional


def render_qr(data: str) -> Optional[str]:
    """Return an ASCII/ANSI QR code for *data*, or None if ``qrcode`` is absent.

    Pure-Python (no image libraries needed) — rendered straight to the terminal
    so it can be scanned with a phone authenticator app.
    """
    try:
        import qrcode  # optional dependency
    except Exception:
        return None
    try:
        import io
        qr = qrcode.QRCode(border=1)
        qr.add_data(data)
        qr.make(fit=True)
        buf = io.StringIO()
        qr.print_ascii(out=buf, invert=True)
        return buf.getvalue()
    except Exception:
        return None
