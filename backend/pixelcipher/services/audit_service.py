"""Security audit logging service (NFR-2.8, FR-9.7, FR-12.6)."""

import uuid

from sqlalchemy.orm import Session

from pixelcipher.models.entities import AuditLog


def record_audit_event(
    db: Session,
    event_type: str,
    outcome: str,
    user_id: uuid.UUID | None = None,
    operation_id: uuid.UUID | None = None,
    commit: bool = True,
) -> AuditLog:
    """Persist a non-sensitive security audit event without keys, passwords, or image data."""
    entry = AuditLog(
        user_id=user_id,
        operation_id=operation_id,
        event_type=event_type,
        outcome=outcome,
    )
    db.add(entry)
    if commit:
        db.commit()
        db.refresh(entry)
    return entry
