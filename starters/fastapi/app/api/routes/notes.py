"""Protected, ownership-scoped resource: Notes.

Demonstrates:
- authentication required on every route (deny-by-default).
- ownership/authz enforced at the data layer (BOLA/IDOR defense): a caller can
  only read/delete notes whose owner_id matches their own user id.
- CSRF enforced on state-changing requests when authenticated via session cookie.
- a NOT-FOUND response for non-owned objects (don't reveal existence).

OWASP refs: A01:2021 Broken Access Control, API1:2023 BOLA.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.orm import Session

from app.api.deps import Principal, enforce_csrf, get_current_principal
from app.core.errors import AppError
from app.db.session import get_db
from app.schemas.note import NoteCreate, NotePublic
from app.services.note_service import (
    create_note,
    delete_owned_note,
    get_owned_note,
    list_notes,
)

router = APIRouter(prefix="/notes", tags=["notes"])


@router.get("", response_model=list[NotePublic])
def list_my_notes(
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> list[NotePublic]:
    notes = list_notes(db, owner_id=principal.user.id)
    return [NotePublic.model_validate(n) for n in notes]


@router.post("", response_model=NotePublic, status_code=status.HTTP_201_CREATED)
def create_my_note(
    request: Request,
    payload: NoteCreate,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> NotePublic:
    enforce_csrf(request, principal)  # state-changing; CSRF for cookie auth
    note = create_note(db, owner_id=principal.user.id, title=payload.title, body=payload.body)
    return NotePublic.model_validate(note)


@router.get("/{note_id}", response_model=NotePublic)
def get_my_note(
    note_id: str,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> NotePublic:
    # Ownership check: query is scoped to the caller; non-owned -> 404.
    note = get_owned_note(db, owner_id=principal.user.id, note_id=note_id)
    if note is None:
        raise AppError("note not found", status_code=status.HTTP_404_NOT_FOUND)
    return NotePublic.model_validate(note)


@router.delete("/{note_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_my_note(
    request: Request,
    note_id: str,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> None:
    enforce_csrf(request, principal)
    deleted = delete_owned_note(db, owner_id=principal.user.id, note_id=note_id)
    if not deleted:
        # 404 (not 403) so we don't confirm the object exists for non-owners.
        raise AppError("note not found", status_code=status.HTTP_404_NOT_FOUND)
