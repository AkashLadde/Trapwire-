"""
TRAPWIRE — Secure Administrator & Operator Provisioning CLI
==========================================================
Provision or rotate database-backed operator accounts securely using bcrypt hashing,
strict password complexity validation, optional MFA secret generation, and audit logging.
Zero default passwords exist in the application.

Usage:
    python -m app.provision_admin --username admin --email soc-admin@example.com --role Administrator
    python -m app.provision_admin --username sec_lead --email lead@example.com --role "Security Lead" --enable-mfa
"""

from __future__ import annotations

import argparse
import getpass
import sys

from app import database, security


def provision_user(
    username: str,
    email: str,
    password: str,
    name: str = "",
    role: str = "Administrator",
    enable_mfa: bool = False,
    verify_email: bool = True,
) -> dict:
    database.init_db()
    username = username.strip()
    email = email.strip().lower()
    if not username or len(username) < 3:
        raise ValueError("Username must be at least 3 characters.")
    if "@" not in email:
        raise ValueError("Valid email address is required.")

    errors = security.validate_password_policy(password, username=username, email=email)
    if errors:
        raise ValueError("Password policy failed:\n  - " + "\n  - ".join(errors))

    canonical_role = security.normalize_role(role)
    pw_hash = security.hash_password(password)

    mfa_secret = ""
    mfa_enc = ""
    recovery_plain: list[str] = []
    recovery_hashes: list[str] = []
    if enable_mfa:
        mfa_secret = security.generate_totp_secret()
        mfa_enc = security.encrypt_secret(mfa_secret)
        recovery_plain, recovery_hashes = security.generate_recovery_codes()

    record = database.db_upsert_auth_user(
        username=username,
        email=email,
        name=name.strip() or username,
        role=canonical_role,
        password_hash=pw_hash,
        email_verified=verify_email,
        mfa_enabled=enable_mfa,
        mfa_secret_enc=mfa_enc,
        recovery_hashes=recovery_hashes,
        created_by="cli:provision_admin",
    )
    database.db_log_audit(
        event_type="user_provisioned",
        actor_username="cli:provision_admin",
        actor_role="System",
        severity="info",
        target=f"{username} ({email})",
        outcome="success",
        ip_address="localhost",
        details={"role": canonical_role, "mfa_enabled": enable_mfa},
    )
    return {
        "user": record,
        "mfa_secret": mfa_secret,
        "provisioning_uri": (
            security.get_totp_provisioning_uri(mfa_secret, email) if enable_mfa else ""
        ),
        "recovery_codes": recovery_plain,
    }


def unlock_user_account(identifier: str) -> bool:
    """Offline break-glass unlock for legitimately locked-out operators/admins."""
    database.init_db()
    user = database.db_get_auth_user(identifier)
    if not user:
        return False
    ok = database.db_set_user_lock(user["email"], locked=False)
    if ok:
        database.db_log_audit(
            event_type="user_unlocked_cli",
            severity="warning",
            actor_username="cli:provision_admin",
            actor_role="System",
            target=user["email"],
            outcome="success",
            ip_address="localhost",
        )
    return ok


def rotate_mfa_encryption_keys() -> dict[str, int]:
    """Re-encrypt stored user TOTP secrets under current TRAPWIRE_MFA_KEY."""
    database.init_db()
    stats = database.db_rotate_all_mfa_ciphers()
    database.db_log_audit(
        event_type="mfa_encryption_keys_rotated",
        severity="warning",
        actor_username="cli:provision_admin",
        actor_role="System",
        target="users.mfa_secret_enc",
        outcome="success",
        ip_address="localhost",
        details=stats,
    )
    return stats


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Provision or manage TRAPWIRE operator accounts.")
    parser.add_argument("--username", help="Login username (>=3 chars)")
    parser.add_argument("--email", help="Operator email address")
    parser.add_argument("--name", default="", help="Display name")
    parser.add_argument(
        "--role",
        default="Administrator",
        choices=sorted(security.CANONICAL_ROLES),
        help="RBAC role",
    )
    parser.add_argument("--enable-mfa", action="store_true", help="Provision PyOTP TOTP secret")
    parser.add_argument(
        "--password-stdin",
        action="store_true",
        help="Read password from stdin (for scripted provisioning)",
    )
    parser.add_argument("--unlock", metavar="IDENTIFIER", help="Break-glass unlock an existing account")
    parser.add_argument("--rotate-mfa-key", action="store_true", help="Re-encrypt stored MFA secrets with active TRAPWIRE_MFA_KEY")
    args = parser.parse_args(argv)

    if args.unlock:
        ok = unlock_user_account(args.unlock)
        if not ok:
            print(f"Error: user '{args.unlock}' not found.", file=sys.stderr)
            return 1
        print(f"[UNLOCKED] account={args.unlock}")
        return 0

    if args.rotate_mfa_key:
        stats = rotate_mfa_encryption_keys()
        print(f"[MFA KEY ROTATION] scanned={stats['scanned']} rotated={stats['rotated']} failed={stats['failed']}")
        return 1 if stats["failed"] else 0

    if not args.username or not args.email:
        parser.error("--username and --email are required when provisioning an account.")

    if args.password_stdin:
        password = sys.stdin.readline().rstrip("\r\n")
    else:
        password = getpass.getpass("Enter strong password (>=12 chars, upper/lower/digit/symbol): ")
        confirm = getpass.getpass("Confirm password: ")
        if password != confirm:
            print("Error: passwords do not match.", file=sys.stderr)
            return 1

    try:
        res = provision_user(
            username=args.username,
            email=args.email,
            password=password,
            name=args.name,
            role=args.role,
            enable_mfa=args.enable_mfa,
        )
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(
        f"[PROVISIONED] username={res['user']['username']} role={res['user']['role']} "
        f"engine={database.DB_ENGINE} mfa_enabled={res['user']['mfa_enabled']}"
    )
    if args.enable_mfa:
        print("Enroll TOTP authenticator with URI:")
        print("  ", res["provisioning_uri"])
        print("Single-use recovery codes (store offline immediately; shown once):")
        for code in res["recovery_codes"]:
            print("  ", code)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
