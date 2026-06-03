"""Note domain logic with ownership-scoped queries.

Security philosophy:
- authorization at the data layer: every read/write is filtered by owner_id, so
  an attacker cannot reach another user's row even if they guess its id
  (prevents IDOR / Broken Object Level Authorization — OWASP API1:2023, A01:2021).
- parameterized ORM queries only.
"""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.note import Note


def create_note(db: Session, owner_id: str, title: str, body: str) -> Note:
    note = Note(owner_id=owner_id, title=title, body=body)
    db.add(note)
    db.commit()
    db.refresh(note)
    return note


def list_notes(db: Session, owner_id: str) -> list[Note]:
    stmt = select(Note).where(Note.owner_id == owner_id).order_by(Note.created_at.desc())
    return list(db.execute(stmt).scalars().all())


def get_owned_note(db: Session, owner_id: str, note_id: str) -> Note | None:
    """Fetch a note ONLY if it belongs to owner_id. Returns None otherwise.

    Filtering by owner_id in the query (rather than fetch-then-check) means the
    row is never even loaded for non-owners — defense in depth against IDOR.
    """
    stmt = select(Note).where(Note.id == note_id, Note.owner_id == owner_id)
    return db.execute(stmt).scalar_one_or_none()


def delete_owned_note(db: Session, owner_id: str, note_id: str) -> bool:
    note = get_owned_note(db, owner_id, note_id)
    if note is None:
        return False
    db.delete(note)
    db.commit()
    return True
