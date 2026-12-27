"""Administrative CLI for CTFForge database initialization and user provisioning."""

from __future__ import annotations

import argparse
import getpass
import sys

from sqlalchemy import select

from app.config import get_settings
from app.core.crypto import hash_password
from app.db.base import Base
from app.db.models import User
from app.db.session import build_engine, build_session_factory
from app.services.audit import log_audit


def _create_user(username: str, password_hash: str, role: str, email: str | None) -> int:
    settings = get_settings()
    engine = build_engine(settings.database_url)
    Base.metadata.create_all(bind=engine)
    session_factory = build_session_factory(engine)

    with session_factory() as db:
        existing = db.scalar(select(User).where(User.username == username))
        if existing is not None:
            print(f"User '{username}' already exists.", file=sys.stderr)
            return 1
        user = User(
            username=username,
            email=email,
            password_hash=password_hash,
            role=role,
            is_active=True,
        )
        db.add(user)
        db.flush()
        log_audit(
            db,
            action="user.created.cli",
            actor_user_id=user.id,
            target_type="user",
            target_id=str(user.id),
            metadata={"username": username, "role": role},
        )
        db.commit()
        print(f"Created {role} user '{username}' (id={user.id}).")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ctfforge-cli", description="CTFForge management CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init-db", help="Create database tables")

    for cmd_name, default_role in (("create-admin", "admin"), ("create-user", "member")):
        p = sub.add_parser(cmd_name, help=f"Create a {default_role} account")
        p.add_argument("--username", required=True)
        p.add_argument("--email", default=None)
        p.add_argument("--password", default=None)
        if cmd_name == "create-user":
            p.add_argument("--role", choices=["admin", "member"], default="member")

    args = parser.parse_args(argv)
    if args.command == "init-db":
        settings = get_settings()
        engine = build_engine(settings.database_url)
        Base.metadata.create_all(bind=engine)
        print("Database initialized.")
        return 0

    password = args.password
    if not password:
        password = getpass.getpass(f"Password for '{args.username}' (at least 8 characters): ")
        if getpass.getpass("Repeat password: ") != password:
            print("Passwords do not match. No account was created.", file=sys.stderr)
            return 1
    role = getattr(args, "role", "admin" if args.command == "create-admin" else "member")
    try:
        password_hash = hash_password(password)
    except ValueError as exc:
        print(f"{exc}. No account was created.", file=sys.stderr)
        return 1
    return _create_user(args.username, password_hash, role, args.email)


if __name__ == "__main__":
    raise SystemExit(main())
