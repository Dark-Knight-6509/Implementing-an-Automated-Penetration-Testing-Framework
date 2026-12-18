#!/usr/bin/env python3
"""
Dark_Hunter-APT — Automated Penetration Testing Framework
=========================================================
Modular CLI orchestrator that integrates Nmap, Searchsploit/OpenVAS, Nikto,
WhatWeb, Wfuzz, OWASP ZAP and the Metasploit Framework behind one safe,
auditable, role-based workflow — non-destructive defaults, tamper-evident audit
logging, ML-assisted risk prioritisation, optional Faraday/TheHive/Cortex/ELK
integration, and automated reporting.

Point it at a target and it runs:  dark_hunter.py scan <ip-or-url>
Run ``python3 dark_hunter.py --help`` for commands, or ``... doctor`` to check
your tool installation.

LEGAL: Only test systems you own or are explicitly authorized in writing to
test. Unauthorized access is illegal — you are responsible for your authorization.
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from datetime import datetime
from pathlib import Path

# Make the project importable regardless of CWD.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from core.config import load_config
from core.logging_engine import AuditLogger
from core.scope_guard import ScopeGuard, is_valid_target, normalize_target
from core.auth import AuthManager, AuthError, MFARequired, generate_totp_secret
from core import totp_mfa
from core.context import RunContext
from core.orchestrator import Orchestrator, DEFAULT_PHASES

try:
    from rich.console import Console
    from rich.table import Table
    _c = Console()
    def out(msg=""): _c.print(msg)
except Exception:  # pragma: no cover
    _c = None
    def out(msg=""): print(msg)

BANNER = r"""
[bold red]
  ╔═══════════════════════════════════════════════════════════╗
  ║   ____             _      _   _             _               ║
  ║  |  _ \  __ _ _ __| | __ | | | |_   _ _ __ | |_ ___ _ __    ║
  ║  | | | |/ _` | '__| |/ / | |_| | | | | '_ \| __/ _ \ '__|   ║
  ║  | |_| | (_| | |  |   <  |  _  | |_| | | | | ||  __/ |      ║
  ║  |____/ \__,_|_|  |_|\_\ |_| |_|\__,_|_| |_|\__\___|_|      ║
  ║                                                             ║
  ║            D A R K _ H U N T E R - A P T   v1.0.0           ║
  ║     Automated Penetration Testing Framework · Authorized    ║
  ╚═══════════════════════════════════════════════════════════╝
[/bold red]"""

PLAIN_BANNER = "=== Dark_Hunter-APT v1.0.0 — Automated Penetration Testing Framework ==="


def banner(cfg):
    if cfg.get("framework.banner", True):
        out(BANNER if _c else PLAIN_BANNER)


# --- input helpers --------------------------------------------------------- #
# For automation/CI, credentials and prompts can be supplied via environment
# variables instead of interactive input. Interactive use is unaffected.
def ask_secret(prompt: str, env: str) -> str:
    val = os.environ.get(env)
    if val is not None:
        return val
    try:
        return getpass.getpass(prompt)
    except (EOFError, Exception):
        # No TTY (piped/automation) and no env var provided.
        raise SystemExit(f"[!] {prompt.strip()} required. Set ${env} for non-interactive use.")


def ask_line(prompt: str, env: str, default: str = "") -> str:
    val = os.environ.get(env)
    if val is not None:
        return val
    try:
        return input(prompt).strip() or default
    except EOFError:
        return default


def _prompt_totp_code(username: str | None = None) -> str:
    """Prompt for the authenticator's rotating 6-digit code ($DH_MFA for automation)."""
    env = os.environ.get("DH_MFA")
    if env is not None:
        return env.replace(" ", "").strip()
    who = username or "<user>"
    for _ in range(3):
        try:
            raw = input("Authenticator 6-digit code: ")
        except EOFError:
            raise SystemExit("[!] MFA code required. Set $DH_MFA for non-interactive use.")
        code = raw.replace(" ", "").strip()
        if code.isdigit() and len(code) == 6:
            return code
        out("[yellow]Enter the 6-digit code from your authenticator app "
            f"(Aegis/Authy/…) for '{who}'.[/yellow]" if _c else
            f"Enter the 6-digit code from your authenticator app for '{who}'.")
    raise SystemExit("[!] No valid 6-digit MFA code entered.")


def _show_totp_enrollment(username: str, secret: str, uri: str, issuer: str) -> None:
    """Show the otpauth QR + manual secret so the user can add it to Aegis/etc."""
    out("")
    out(f"[bold cyan]Scan this with your authenticator app[/bold cyan] "
        "(Aegis Authenticator, Google Authenticator, Authy, …):" if _c else
        "Scan this with your authenticator app (Aegis Authenticator, Authy, …):")
    qr = totp_mfa.render_qr(uri)
    if qr:
        out(qr)
    else:
        out("[dim](install the 'qrcode' package to show a scannable QR)[/dim]"
            if _c else "(install the 'qrcode' package to show a scannable QR)")
    out(f"  Issuer:  {issuer}")
    out(f"  Account: {username}")
    out(f"  Can't scan? Enter this key manually:  [bold]{secret}[/bold]" if _c
        else f"  Can't scan? Enter this key manually:  {secret}")
    out("")


# --------------------------------------------------------------------------- #
#  bootstrap
# --------------------------------------------------------------------------- #
def bootstrap(args):
    cfg = load_config(getattr(args, "config", None))
    audit = AuditLogger(cfg.path("logging.audit_dir"),
                        level=cfg.get("logging.level", "INFO"),
                        hash_chain=cfg.get("logging.hash_chain", True),
                        raw_dir=cfg.path("logging.raw_dir"))
    guard = ScopeGuard(cfg, audit)
    return cfg, audit, guard


def authenticate(cfg, audit, args) -> RunContext:
    """Interactive login. Returns a RunContext carrying the operator's permissions."""
    am = AuthManager(cfg, audit)
    if not am.users:
        out("[!] No users exist yet. Run:  python3 dark_hunter.py init")
        sys.exit(2)
    username = getattr(args, "user", None) or ask_line("Username: ", "DH_USER")
    password = ask_secret("Password: ", "DH_PASSWORD")
    user = None
    try:
        # If the account has TOTP MFA enrolled, the first attempt raises
        # MFARequired (not a denial); we then prompt for the authenticator code.
        try:
            user = am.authenticate(username, password,
                                   mfa_token=os.environ.get("DH_MFA"))
        except MFARequired:
            token = _prompt_totp_code(username)
            user = am.authenticate(username, password, mfa_token=token)
    except AuthError as e:
        out(f"[red]Login failed:[/red] {e}" if _c else f"Login failed: {e}")
        sys.exit(3)
    out(f"[green]✓ Authenticated as {user.username} "
        f"(roles: {', '.join(user.roles)})[/green]" if _c
        else f"Authenticated as {user.username} ({', '.join(user.roles)})")
    return RunContext(config=cfg, audit=audit, guard=ScopeGuard(cfg, audit),
                      actor=user.username, permissions=user.permissions)


# --------------------------------------------------------------------------- #
#  user-listing helpers
# --------------------------------------------------------------------------- #
def _fmt_last_login(iso: str) -> str:
    """Render an ISO-8601 login timestamp as a short, readable UTC string."""
    if not iso:
        return "never"
    try:
        return datetime.fromisoformat(iso).strftime("%Y-%m-%d %H:%M")
    except ValueError:
        return iso


def _perm_summary(user) -> str:
    """'all' for wildcard, otherwise the count of effective permissions."""
    return "all" if "*" in user.permissions else str(len(user.permissions))


def _mfa_label(user) -> str:
    """Short description of a user's active second factor for listings."""
    return "totp" if user.mfa_enabled else "no"


def _render_users(am, as_json: bool = False, role_filter: str | None = None) -> None:
    """Print the framework's RBAC accounts as a table, or as JSON."""
    users = [u for u in am.users.values()
             if not role_filter or role_filter in u.roles]
    users.sort(key=lambda u: u.username.lower())

    if as_json:
        print(json.dumps([{
            "username": u.username,
            "roles": u.roles,
            "permissions": u.permissions,
            "mfa": u.mfa_enabled,
            "mfa_method": _mfa_label(u),
            "disabled": u.disabled,
            "created": u.created or None,
            "last_login": u.last_login or None,
        } for u in users], indent=2))
        return

    if not users:
        if role_filter:
            out(f"No users with role '{role_filter}'.")
        else:
            out("[yellow]No users yet.[/yellow] Run:  python3 dark_hunter.py init"
                if _c else "No users yet. Run: python3 dark_hunter.py init")
        return

    if _c:
        t = Table(title="Users (framework accounts)")
        for col in ("username", "roles", "perms", "mfa", "status", "last login"):
            t.add_column(col, overflow="fold")
        for u in users:
            t.add_row(
                u.username, ",".join(u.roles) or "-", _perm_summary(u),
                _mfa_label(u),
                "[red]disabled[/red]" if u.disabled else "[green]active[/green]",
                _fmt_last_login(u.last_login),
            )
        _c.print(t)
    else:
        print(f"{'USERNAME':16} {'ROLES':24} {'PERMS':5} {'MFA':6} "
              f"{'STATUS':9} LAST LOGIN")
        for u in users:
            print(f"{u.username:16} {(','.join(u.roles) or '-'):24} "
                  f"{_perm_summary(u):5} {_mfa_label(u):6} "
                  f"{'disabled' if u.disabled else 'active':9} {_fmt_last_login(u.last_login)}")

    active = sum(1 for u in users if not u.disabled)
    footer = f"\n{len(users)} user(s): {active} active, {len(users) - active} disabled"
    if role_filter:
        footer += f"  (role '{role_filter}')"
    out(footer)


# --------------------------------------------------------------------------- #
#  commands
# --------------------------------------------------------------------------- #
def cmd_init(args):
    cfg, audit, _ = bootstrap(args)
    banner(cfg)
    am = AuthManager(cfg, audit)
    if am.users and not args.force:
        out("[!] Users already exist. Use 'user add' to add more, or --force to re-seed admin.")
        return
    out("First-run setup — create the administrator account.")
    username = args.user or ask_line("Admin username: ", "DH_USER")
    env_pw = os.environ.get("DH_NEW_PASSWORD")
    while True:
        pw1 = env_pw if env_pw is not None else getpass.getpass("Admin password: ")
        pw2 = env_pw if env_pw is not None else getpass.getpass("Confirm password: ")
        if pw1 != pw2:
            out("Passwords do not match, try again."); continue
        try:
            am.create_user(username, pw1, roles=["admin"], actor="init")
            break
        except AuthError as e:
            out(f"[red]{e}[/red]" if _c else str(e))
            if env_pw is not None:
                sys.exit(2)
    out(f"[green]✓ Admin '{username}' created.[/green]" if _c else f"Admin '{username}' created.")
    out(f"Tip: enable TOTP MFA now with:  python3 dark_hunter.py user enroll-mfa {username}")


def cmd_user(args):
    cfg, audit, _ = bootstrap(args)
    am = AuthManager(cfg, audit)
    # Per-user actions need a username. Guard here for a clean message instead of
    # letting an AuthError("No such user: None") bubble up as a raw traceback.
    if args.action in ("add", "delete", "disable", "enable", "roles", "passwd",
                       "enroll-mfa", "disable-mfa") \
            and not args.target_user:
        out(f"[red]'user {args.action}' requires a username.[/red]"
            if _c else f"'user {args.action}' requires a username.")
        out(f"Usage: dark_hunter.py user {args.action} <username>")
        sys.exit(2)
    # user management requires an authenticated admin (except listing roles)
    if args.action in ("add", "delete", "disable", "enable", "roles", "passwd"):
        ctx = authenticate(cfg, audit, args)
        if not ctx.can("users.manage"):
            out("[red]Permission denied: users.manage[/red]" if _c else "Permission denied")
            return
        actor = ctx.actor
    else:
        actor = "self"

    try:
        if args.action == "add":
            pw = ask_secret(f"Password for {args.target_user}: ", "DH_NEW_PASSWORD")
            am.create_user(args.target_user, pw, roles=args.roles or ["analyst"], actor=actor)
            out(f"✓ user '{args.target_user}' created with roles {args.roles or ['analyst']}")
            out(f"Tip: enable TOTP MFA with:  dark_hunter.py user enroll-mfa {args.target_user}")
        elif args.action == "list":
            _render_users(am, as_json=args.json, role_filter=args.role)
        elif args.action == "delete":
            if args.target_user == actor:
                out("[red]You cannot delete the account you are logged in as.[/red]"
                    if _c else "Error: cannot delete your own account.")
                sys.exit(3)
            confirm = ask_line(f"Type '{args.target_user}' to confirm permanent deletion: ",
                               "DH_CONFIRM_DELETE")
            if confirm != args.target_user:
                out("Aborted: confirmation did not match."); return
            am.delete_user(args.target_user, actor=actor)
            out(f"✓ user '{args.target_user}' deleted")
        elif args.action == "disable":
            am.set_disabled(args.target_user, True, actor=actor); out("✓ disabled")
        elif args.action == "enable":
            am.set_disabled(args.target_user, False, actor=actor); out("✓ enabled")
        elif args.action == "roles":
            am.assign_roles(args.target_user, args.roles, actor=actor); out("✓ roles updated")
        elif args.action == "passwd":
            pw = ask_secret(f"New password for {args.target_user}: ", "DH_NEW_PASSWORD")
            am.set_password(args.target_user, pw, actor=actor); out("✓ password changed")
        elif args.action == "enroll-mfa":
            existing = am.users.get(args.target_user)
            if not existing:
                out(f"[red]No such user: {args.target_user}[/red]" if _c
                    else f"No such user: {args.target_user}"); sys.exit(3)
            if existing.mfa_enabled and not getattr(args, "force", False):
                out("[yellow]This user already has TOTP MFA. Re-enrolling generates a NEW "
                    "secret and invalidates the current authenticator entry.[/yellow]" if _c
                    else "This user already has TOTP MFA. Re-enrolling replaces the secret "
                    "and invalidates the current authenticator entry.")
                confirm = ask_line("Type 're-enroll' to confirm (or pass --force): ",
                                   "DH_CONFIRM_REENROLL")
                if confirm != "re-enroll":
                    out("Aborted: MFA unchanged."); return
            # Generate a secret, show the QR for the authenticator app, and confirm
            # a live code before activating — so a mis-scanned secret can't lock
            # the account out.
            secret = generate_totp_secret()
            uri = am.provisioning_uri(args.target_user, secret)
            _show_totp_enrollment(args.target_user, secret, uri, am.mfa_issuer)
            out("Enter the current 6-digit code from your app to confirm enrolment.")
            code = _prompt_totp_code(args.target_user)
            if not am.verify_totp_code(secret, code):
                out("[red]✗ That code didn't match — MFA NOT enabled. Re-run enroll-mfa "
                    "and try again (check your device clock).[/red]" if _c else
                    "That code didn't match — MFA not enabled. Re-run enroll-mfa to retry.")
                sys.exit(3)
            am.set_mfa_secret(args.target_user, secret, actor=actor)
            out(f"[green]✓ TOTP MFA enabled for '{args.target_user}'. The 6-digit code from "
                f"your authenticator is required at every login.[/green]" if _c else
                f"TOTP MFA enabled for '{args.target_user}'.")
        elif args.action == "disable-mfa":
            u = am.users.get(args.target_user)
            if not u:
                out(f"[red]No such user: {args.target_user}[/red]" if _c
                    else f"No such user: {args.target_user}"); sys.exit(3)
            if not u.mfa_enabled:
                out(f"'{args.target_user}' does not have MFA enabled — nothing to do."); return
            if not getattr(args, "force", False):
                out("[yellow]Disabling MFA clears the TOTP secret; this user then logs in "
                    "with their password alone.[/yellow]" if _c else
                    "Disabling MFA clears the TOTP secret; password-only login afterwards.")
                confirm = ask_line("Type 'disable-mfa' to confirm (or pass --force): ",
                                   "DH_CONFIRM_DISABLE_MFA")
                if confirm != "disable-mfa":
                    out("Aborted: MFA unchanged."); return
            am.disable_mfa(args.target_user, actor=actor)
            out(f"✓ MFA disabled for '{args.target_user}' — password-only login now.")
    except AuthError as e:
        out(f"[red]{e}[/red]" if _c else f"Error: {e}")
        sys.exit(3)


def cmd_users(args):
    """Convenience shortcut for 'user list' — view the framework's accounts."""
    cfg, audit, _ = bootstrap(args)
    am = AuthManager(cfg, audit)
    _render_users(am, as_json=args.json, role_filter=args.role)


def cmd_scan(args):
    cfg, audit, guard = bootstrap(args)
    banner(cfg)
    if not is_valid_target(args.target):
        out(f"[red]Invalid target:[/red] {args.target} (use an IP, CIDR, hostname, or URL)"
            if _c else f"Invalid target: {args.target}")
        sys.exit(2)
    ctx = authenticate(cfg, audit, args)
    ctx.aggressive = bool(args.aggressive)

    if args.aggressive and not ctx.can("exploit.aggressive"):
        out("[yellow]Note: aggressive mode requested but your role lacks 'exploit.aggressive'; "
            "active exploitation will be refused.[/yellow]" if _c else
            "Note: role lacks exploit.aggressive; active exploitation refused.")

    phases = args.phases.split(",") if args.phases else DEFAULT_PHASES
    options = {
        "engagement": args.engagement or "",
        "authorization_ref": args.auth_ref or "",
        "network": {"timing": args.timing, "ports": args.ports,
                    "privileged": args.privileged},
        "vuln": {"openvas": args.openvas},
        "web": {"zap": args.zap},
        "fuzz": args.fuzz,
        "fuzz_opts": {"zap_active": args.zap and args.aggressive,
                      "wordlist": args.wordlist},
        "force_web": args.web,
        "exploit": {"verify": not args.no_verify, "do_exploit": args.do_exploit,
                    "exploit_module": args.exploit_module,
                    "confirm_token": args.confirm_token, "lhost": args.lhost},
    }

    orch = Orchestrator(cfg, audit, guard)
    try:
        result = orch.run_assessment(args.target, ctx, phases=phases, options=options)
    except PermissionError as e:
        out(f"[red]⛔ {e}[/red]" if _c else f"BLOCKED: {e}")
        out("   Check the target is a valid IP, CIDR, hostname, or URL.")
        sys.exit(4)

    _print_summary(result)


def _print_summary(result):
    findings = result["findings"]
    out("\n" + ("[bold]Assessment complete.[/bold]" if _c else "Assessment complete."))
    out(f"Run ID: {result['run_id']}  |  Findings: {len(findings)}")
    if _c and findings:
        t = Table(title="Top findings (by risk score)")
        for col in ("risk", "severity", "source", "target", "title"):
            t.add_column(col, overflow="fold")
        for f in findings[:15]:
            t.add_row(str(f.risk_score or "-"), f.severity.upper(), f.source,
                      f.target, f.title[:60])
        _c.print(t)
    elif findings:
        for f in findings[:15]:
            print(f"  [{str(f.risk_score or '-'):>4}] {f.severity.upper():8} {f.source:12} "
                  f"{f.target:18} {f.title[:60]}")
    out("\nReports:")
    for fmt, path in result["reports"].items():
        out(f"  {fmt.upper():5} {path}")
    if result.get("integrations"):
        out("Integrations:")
        for r in result["integrations"]:
            out(f"  {r.name:10} {'ok' if r.ok else 'FAIL'}  {r.message}")


def cmd_logs(args):
    cfg, audit, _ = bootstrap(args)
    if args.action == "verify":
        res = audit.verify_chain()
        ok = res["ok"]
        out((f"[green]✓ audit chain intact[/green] ({res['checked']} events)" if ok
             else f"[red]✗ {res['message']}[/red]") if _c else str(res))
    elif args.action == "tail":
        f = cfg.path("logging.audit_dir") / (f"audit-{args.date}.jsonl" if args.date
                                             else sorted(cfg.path('logging.audit_dir').glob('audit-*.jsonl'))[-1].name)
        if not f.exists():
            out(f"No audit file: {f}"); return
        lines = f.read_text(encoding="utf-8").splitlines()[-args.n:]
        for ln in lines:
            out(ln)


def cmd_doctor(args):
    cfg, audit, _ = bootstrap(args)
    banner(cfg)
    import shutil
    out("Tool availability:")
    tools = {"nmap": "nmap", "nikto": "nikto", "whatweb": "whatweb", "wfuzz": "wfuzz",
             "searchsploit": "searchsploit", "msfconsole": "msfconsole", "zaproxy": "zaproxy",
             "gvm-cli": "gvm-cli"}
    for name, binr in tools.items():
        p = shutil.which(binr)
        mark = "[green]OK[/green]" if (p and _c) else ("OK" if p else "MISSING")
        out(f"  {name:14} {mark:6} {p or '(install it — see README.md)'}")
    out("\nPython libraries:")
    for mod in ("yaml", "rich", "requests", "pyotp", "qrcode", "gvm"):
        try:
            __import__(mod); state = "OK"
        except Exception:
            state = "missing (optional)" if mod in ("gvm", "qrcode") else "MISSING (pip install -r requirements.txt)"
        out(f"  {mod:14} {state}")
    out(f"\nMFA (TOTP): issuer={cfg.get('auth.mfa.issuer', 'Dark_Hunter-APT')}  "
        f"digits={cfg.get('auth.mfa.digits', 6)}  period={cfg.get('auth.mfa.period', 30)}s  "
        f"— pair with Aegis Authenticator / Authy / Google Authenticator")
    out(f"\nConfig: non_destructive_mode={cfg.get('safety.non_destructive_mode')}")
    out("Audit chain: " + str(audit.verify_chain()["message"]))


# --------------------------------------------------------------------------- #
#  arg parsing
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="dark_hunter.py",
        description="Dark_Hunter-APT — Automated Penetration Testing Framework (authorized use only).")
    p.add_argument("--config", help="path to config.yaml")
    sub = p.add_subparsers(dest="command", required=True)

    # init
    pi = sub.add_parser("init", help="first-run setup: create the admin account")
    pi.add_argument("--user"); pi.add_argument("--force", action="store_true")
    pi.set_defaults(func=cmd_init)

    # user
    pu = sub.add_parser("user", help="manage users (RBAC)")
    pu.add_argument("action", choices=["add", "list", "delete", "disable", "enable",
                                        "roles", "passwd", "enroll-mfa", "disable-mfa"])
    pu.add_argument("target_user", nargs="?", help="the user to act on")
    pu.add_argument("--roles", nargs="*", help="roles (e.g. pentester analyst)")
    pu.add_argument("--user", help="your admin username for authentication")
    pu.add_argument("--role", help="(list) only show users holding this role")
    pu.add_argument("--json", action="store_true", help="(list) output as JSON")
    pu.add_argument("--force", action="store_true",
                    help="(enroll-mfa / disable-mfa) skip the confirmation prompt")
    pu.set_defaults(func=cmd_user)

    # users — convenience shortcut for 'user list'
    puu = sub.add_parser("users", help="list framework user accounts (shortcut for 'user list')")
    puu.add_argument("--role", help="only show users holding this role")
    puu.add_argument("--json", action="store_true", help="output as JSON")
    puu.set_defaults(func=cmd_users)

    # scan
    ps = sub.add_parser("scan", help="run an assessment against a target")
    ps.add_argument("target", help="IP, CIDR, hostname, or URL")
    ps.add_argument("--user")
    ps.add_argument("--phases", help="comma list: network,vuln,web,exploit,post")
    ps.add_argument("--engagement"); ps.add_argument("--auth-ref", dest="auth_ref")
    ps.add_argument("--timing", type=int, default=3, help="nmap timing 0-5 (default 3)")
    ps.add_argument("--ports", help="e.g. 1-1024, or 'top'")
    ps.add_argument("--privileged", action="store_true", help="use SYN scan (needs root)")
    ps.add_argument("--web", action="store_true", help="force web phase even on bare host")
    ps.add_argument("--no-fuzz", dest="fuzz", action="store_false",
                    help="disable wfuzz content discovery (on by default)")
    ps.set_defaults(fuzz=True)
    ps.add_argument("--wordlist", help="wordlist for fuzzing")
    ps.add_argument("--zap", action="store_true", help="use a running OWASP ZAP daemon")
    ps.add_argument("--openvas", action="store_true", help="run an OpenVAS/GVM scan (heavy)")
    ps.add_argument("--aggressive", action="store_true",
                    help="enable brute/active-exploit techniques (gated by role + confirmation)")
    ps.add_argument("--no-verify", action="store_true", help="skip metasploit 'check' verification")
    ps.add_argument("--do-exploit", action="store_true",
                    help="actually launch a vetted exploit (requires --aggressive + token)")
    ps.add_argument("--exploit-module", dest="exploit_module", help="vetted msf module to fire")
    ps.add_argument("--confirm-token", dest="confirm_token",
                    help="required confirmation token: EXPLOIT-<target-ip>")
    ps.add_argument("--lhost", help="LHOST for reverse payloads")
    ps.set_defaults(func=cmd_scan)

    # logs
    pl = sub.add_parser("logs", help="audit log tools")
    pl.add_argument("action", choices=["verify", "tail"])
    pl.add_argument("--n", type=int, default=20); pl.add_argument("--date")
    pl.set_defaults(func=cmd_logs)

    # doctor
    pd = sub.add_parser("doctor", help="check tools, libraries, and config")
    pd.set_defaults(func=cmd_doctor)
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        args.func(args)
    except KeyboardInterrupt:
        out("\n[!] interrupted")
        sys.exit(130)


if __name__ == "__main__":
    main()
