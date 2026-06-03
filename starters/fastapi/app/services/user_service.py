"""User domain logic: registration and authentication.

Security philosophy:
- never trust client input; emails are normalized; uniqueness enforced at DB.
- authentication failures are GENERIC ("invalid credentials") and run in
  near-constant time (we still hash on unknown-user paths) to resist user
  enumeration and timing attacks (OWASP A07:2021).
- parameterized ORM queries only — no string-built SQL.
- transparent password rehash-on-login when KDF parameters are upgraded.
"""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.errors import AppError
from app.core.security import hash_password, needs_rehash, verify_password
from app.models.user import User

# A precomputed Argon2 hash of a throwaway value. Verifying against it on the
# "user not found" path keeps timing similar to the real path (anti-enumeration).
_DUMMY_HASH = hash_password("a-non-secret-dummy-password-for-timing")


def _normalize_email(email: str) -> str:
    return email.strip().lower()


def register_user(db: Session, email: str, password: str, role: str = "user") -> User:
    normalized = _normalize_email(email)
    user = User(email=normalized, password_hash=hash_password(password), role=role)
    db.add(user)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        # Generic message — do not confirm whether the email already exists.
        raise AppError("could not create account", status_code=409) from exc
    db.refresh(user)
    return user


def authenticate_user(db: Session, email: str, password: str) -> User:
    normalized = _normalize_email(email)
    user = db.execute(select(User).where(User.email == normalized)).scalar_one_or_none()

    if user is None:
        # Spend the same work as a real verify to flatten timing.
        verify_password(password, _DUMMY_HASH)
        raise AppError("invalid credentials", status_code=401)

    if not verify_password(password, user.password_hash):
        raise AppError("invalid credentials", status_code=401)

    if not user.is_active:
        raise AppError("invalid credentials", status_code=401)

    # Opportunistically upgrade the stored hash if KDF params changed.
    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
        db.commit()

    return user


def get_user_by_id(db: Session, user_id: str) -> User | None:
    return db.get(User, user_id)
