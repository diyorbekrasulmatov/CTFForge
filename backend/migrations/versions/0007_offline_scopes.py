"""Add administrator records for offline review permissions."""

from alembic import op
import sqlalchemy as sa

from app.db.base import PortableJSON, UTCDateTime, UUIDPrimaryKey

revision = "0007_offline_scopes"
down_revision = "0006_security_hardening_1"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "scopes",
        sa.Column("id", UUIDPrimaryKey, primary_key=True),
        sa.Column("confirmed_by", UUIDPrimaryKey, sa.ForeignKey("users.id"), nullable=False),
        sa.Column("target_encrypted", sa.Text(), nullable=False),
        sa.Column("tools", PortableJSON, nullable=False),
        sa.Column("confirmed_at", UTCDateTime(), nullable=False),
        sa.Column("expires_at", UTCDateTime(), nullable=False),
        sa.Column("revoked_at", UTCDateTime(), nullable=True),
    )
    op.create_index("ix_scopes_confirmed_at", "scopes", ["confirmed_at"])


def downgrade() -> None:
    op.drop_table("scopes")
