"""
Secure CLI utility for provisioning initial or emergency ThreatView ADMIN accounts.
Never logs plaintext passwords or provision tokens.
Requires explicit authorization (--confirm-admin-provision) and, if configured,
ADMIN_PROVISION_TOKEN matching the environment.
"""
import argparse
import getpass
import os
import sys

from app.core.security import hash_password
from app.database.session import SessionLocal
from app.models.domain import IndustryType, User, UserPlan, UserRole
from app.services.audit import create_audit_log


def provision_admin_user(
    name: str,
    email: str,
    password: str,
    industry: str = IndustryType.TECHNOLOGY.value,
    promote_existing: bool = False,
) -> int:
    clean_email = email.strip().lower()
    clean_name = name.strip()
    if len(clean_name) < 2:
        raise ValueError("Administrator name must be at least 2 characters.")
    if len(password) < 12 or len(password) > 128:
        raise ValueError("Administrator password must be between 12 and 128 characters.")

    with SessionLocal() as db:
        existing = db.query(User).filter(User.email == clean_email).first()
        if existing:
            if not promote_existing:
                raise ValueError(
                    f"Account '{clean_email}' already exists. Pass --promote-existing to elevate it."
                )
            existing.role = UserRole.ADMIN.value
            existing.plan = UserPlan.PRO.value
            existing.is_active = True
            existing.password_hash = hash_password(password)
            db.commit()
            db.refresh(existing)
            create_audit_log(
                db=db,
                action="CLI_ADMIN_PROMOTED",
                user_id=existing.id,
                details=f"CLI provisioned ADMIN/PRO privileges for account '{clean_email}'",
                status="SUCCESS",
            )
            return existing.id

        admin_user = User(
            name=clean_name,
            email=clean_email,
            password_hash=hash_password(password),
            role=UserRole.ADMIN.value,
            plan=UserPlan.PRO.value,
            industry=industry,
            is_active=True,
        )
        db.add(admin_user)
        db.commit()
        db.refresh(admin_user)
        create_audit_log(
            db=db,
            action="CLI_ADMIN_PROVISIONED",
            user_id=admin_user.id,
            details=f"CLI provisioned initial ADMIN account '{clean_email}'",
            status="SUCCESS",
        )
        return admin_user.id


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Securely provision a ThreatView ADMIN/PRO account (never exposes secrets in logs)."
    )
    parser.add_argument("--name", required=True, help="Administrator display name")
    parser.add_argument("--email", required=True, help="Administrator email address")
    parser.add_argument(
        "--industry",
        default=IndustryType.TECHNOLOGY.value,
        choices=[i.value for i in IndustryType],
        help="Industry sector",
    )
    parser.add_argument(
        "--confirm-admin-provision",
        action="store_true",
        help="Explicit authorization flag confirming ADMIN account creation",
    )
    parser.add_argument(
        "--promote-existing",
        action="store_true",
        help="Explicitly allow elevating an existing account to ADMIN/PRO",
    )
    args = parser.parse_args()

    if not args.confirm_admin_provision:
        print(
            "ERROR: Explicit authorization flag --confirm-admin-provision is required.",
            file=sys.stderr,
        )
        return 2

    expected_token = (os.getenv("ADMIN_PROVISION_TOKEN") or "").strip()
    if expected_token:
        supplied_token = getpass.getpass("Provision authorization token: ").strip()
        if supplied_token != expected_token:
            print("ERROR: Invalid provision authorization token.", file=sys.stderr)
            return 3

    password = os.getenv("THREATVIEW_ADMIN_PASSWORD") or ""
    if not password:
        pwd1 = getpass.getpass("Administrator password (min 12 chars): ")
        pwd2 = getpass.getpass("Confirm password: ")
        if pwd1 != pwd2:
            print("ERROR: Passwords do not match.", file=sys.stderr)
            return 4
        password = pwd1

    try:
        user_id = provision_admin_user(
            name=args.name,
            email=args.email,
            password=password,
            industry=args.industry,
            promote_existing=args.promote_existing,
        )
        print(f"SUCCESS: Provisioned ADMIN user #{user_id} ({args.email.strip().lower()}).")
        return 0
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

