"""Initial schema for PixelCipher (users, operations, analysis_results, audit_log).

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-12
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0001_initial_schema"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Create initial tables matching Table 5 of PixelCipher SRS 2.0."""
    op.create_table(
        "users",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("username", sa.String(length=64), nullable=False),
        sa.Column("password_hash", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_users_username", "users", ["username"], unique=True)

    op.create_table(
        "operations",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "user_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("op_type", sa.String(length=32), nullable=False),
        sa.Column("algorithm", sa.String(length=32), nullable=False),
        sa.Column("key_source", sa.String(length=32), nullable=False),
        sa.Column("kdf_iterations", sa.Integer(), nullable=True),
        sa.Column("nonce_b64", sa.String(length=64), nullable=True),
        sa.Column("width", sa.Integer(), nullable=True),
        sa.Column("height", sa.Integer(), nullable=True),
        sa.Column("channels", sa.Integer(), nullable=True),
        sa.Column("input_size_bytes", sa.Integer(), nullable=True),
        sa.Column("sha256_plain", sa.String(length=64), nullable=True),
        sa.Column("sha256_cipher", sa.String(length=64), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("duration_ms", sa.Float(), nullable=False),
        sa.Column("key_fingerprint", sa.String(length=16), nullable=True),
        sa.Column("tag_hex", sa.String(length=64), nullable=True),
        sa.Column("orig_format", sa.String(length=16), nullable=True),
        sa.Column("non_secret_details", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_operations_user_id", "operations", ["user_id"])
    op.create_index("ix_operations_user_created", "operations", ["user_id", "created_at"])

    op.create_table(
        "analysis_results",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "operation_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("operations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("entropy_orig", sa.Float(), nullable=False),
        sa.Column("entropy_enc", sa.Float(), nullable=False),
        sa.Column("corr_h_orig", sa.Float(), nullable=False),
        sa.Column("corr_v_orig", sa.Float(), nullable=False),
        sa.Column("corr_d_orig", sa.Float(), nullable=False),
        sa.Column("corr_h_enc", sa.Float(), nullable=False),
        sa.Column("corr_v_enc", sa.Float(), nullable=False),
        sa.Column("corr_d_enc", sa.Float(), nullable=False),
        sa.Column("chi_square", sa.Float(), nullable=False),
        sa.Column("p_value", sa.Float(), nullable=False),
        sa.Column("sample_pairs", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_analysis_results_operation_id", "analysis_results", ["operation_id"], unique=True)

    op.create_table(
        "audit_log",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "user_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "operation_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("operations.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("outcome", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_audit_log_user_id", "audit_log", ["user_id"])
    op.create_index("ix_audit_log_operation_id", "audit_log", ["operation_id"])
    op.create_index("ix_audit_log_created", "audit_log", ["created_at"])


def downgrade() -> None:
    """Drop all PixelCipher tables."""
    op.drop_index("ix_audit_log_created", table_name="audit_log")
    op.drop_index("ix_audit_log_operation_id", table_name="audit_log")
    op.drop_index("ix_audit_log_user_id", table_name="audit_log")
    op.drop_table("audit_log")

    op.drop_index("ix_analysis_results_operation_id", table_name="analysis_results")
    op.drop_table("analysis_results")

    op.drop_index("ix_operations_user_created", table_name="operations")
    op.drop_index("ix_operations_user_id", table_name="operations")
    op.drop_table("operations")

    op.drop_index("ix_users_username", table_name="users")
    op.drop_table("users")
