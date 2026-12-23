"""ORM entities implementing Table 5 of the PixelCipher SRS."""

from datetime import datetime, timezone
import uuid

from sqlalchemy import DateTime, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import Uuid

from pixelcipher.models.database import Base


def utcnow() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class User(Base):
    """Registered PixelCipher user account (single role: User)."""

    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    operations: Mapped[list["Operation"]] = relationship(
        "Operation", back_populates="user", cascade="all, delete-orphan"
    )
    audit_logs: Mapped[list["AuditLog"]] = relationship("AuditLog", back_populates="user")


class Operation(Base):
    """Non-sensitive metadata for encryption, decryption, analysis, tamper, or benchmark runs."""

    __tablename__ = "operations"
    __table_args__ = (
        Index("ix_operations_user_created", "user_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    op_type: Mapped[str] = mapped_column(String(32), nullable=False)
    algorithm: Mapped[str] = mapped_column(String(32), nullable=False, default="AES-256-GCM")
    key_source: Mapped[str] = mapped_column(String(32), nullable=False, default="none")
    kdf_iterations: Mapped[int | None] = mapped_column(Integer, nullable=True)
    nonce_b64: Mapped[str | None] = mapped_column(String(64), nullable=True)
    width: Mapped[int | None] = mapped_column(Integer, nullable=True)
    height: Mapped[int | None] = mapped_column(Integer, nullable=True)
    channels: Mapped[int | None] = mapped_column(Integer, nullable=True)
    input_size_bytes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    sha256_plain: Mapped[str | None] = mapped_column(String(64), nullable=True)
    sha256_cipher: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    duration_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    key_fingerprint: Mapped[str | None] = mapped_column(String(16), nullable=True)
    tag_hex: Mapped[str | None] = mapped_column(String(64), nullable=True)
    orig_format: Mapped[str | None] = mapped_column(String(16), nullable=True)
    non_secret_details: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    user: Mapped["User"] = relationship("User", back_populates="operations")
    analysis_result: Mapped["AnalysisResult | None"] = relationship(
        "AnalysisResult",
        back_populates="operation",
        uselist=False,
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    audit_logs: Mapped[list["AuditLog"]] = relationship("AuditLog", back_populates="operation")


class AnalysisResult(Base):
    """Statistical analysis metrics linked 1:1 to an operation."""

    __tablename__ = "analysis_results"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    operation_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("operations.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
        index=True,
    )
    entropy_orig: Mapped[float] = mapped_column(Float, nullable=False)
    entropy_enc: Mapped[float] = mapped_column(Float, nullable=False)
    corr_h_orig: Mapped[float] = mapped_column(Float, nullable=False)
    corr_v_orig: Mapped[float] = mapped_column(Float, nullable=False)
    corr_d_orig: Mapped[float] = mapped_column(Float, nullable=False)
    corr_h_enc: Mapped[float] = mapped_column(Float, nullable=False)
    corr_v_enc: Mapped[float] = mapped_column(Float, nullable=False)
    corr_d_enc: Mapped[float] = mapped_column(Float, nullable=False)
    chi_square: Mapped[float] = mapped_column(Float, nullable=False)
    p_value: Mapped[float] = mapped_column(Float, nullable=False)
    sample_pairs: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    operation: Mapped["Operation"] = relationship("Operation", back_populates="analysis_result")


class AuditLog(Base):
    """Security audit log retaining records even when operations are deleted (operation_id -> NULL)."""

    __tablename__ = "audit_log"
    __table_args__ = (
        Index("ix_audit_log_created", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    operation_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("operations.id", ondelete="SET NULL"), nullable=True, index=True
    )
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    outcome: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    user: Mapped["User | None"] = relationship("User", back_populates="audit_logs")
    operation: Mapped["Operation | None"] = relationship("Operation", back_populates="audit_logs")
