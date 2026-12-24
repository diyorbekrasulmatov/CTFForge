"""Add consent and review records for the optional assistant."""

from alembic import op
import sqlalchemy as sa

from app.db.base import PortableJSON, UTCDateTime, UUIDPrimaryKey

revision = "0008_assistant"
down_revision = "0007_offline_scopes"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "ai_providers",
        sa.Column("id", UUIDPrimaryKey, primary_key=True),
        sa.Column("name", sa.String(100), nullable=False, unique=True),
        sa.Column("provider_type", sa.String(32), nullable=False, index=True),
        sa.Column("base_url", sa.String(512)),
        sa.Column("model_name", sa.String(128), nullable=False),
        sa.Column("api_key_encrypted", sa.Text()),
        sa.Column("is_enabled", sa.Boolean(), nullable=False),
        sa.Column("timeout_seconds", sa.Integer(), nullable=False),
        sa.Column("created_at", UTCDateTime(), nullable=False),
        sa.Column("updated_at", UTCDateTime(), nullable=False),
    )
    op.create_table(
        "ai_conversations",
        sa.Column("id", UUIDPrimaryKey, primary_key=True),
        sa.Column("challenge_id", UUIDPrimaryKey, sa.ForeignKey("challenges.id", ondelete="CASCADE"), index=True),
        sa.Column("provider_id", UUIDPrimaryKey, sa.ForeignKey("ai_providers.id"), nullable=False),
        sa.Column("user_id", UUIDPrimaryKey, sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True),
        sa.Column("mode", sa.String(24), nullable=False),
        sa.Column("title", sa.String(100), nullable=False),
        sa.Column("created_at", UTCDateTime(), nullable=False),
        sa.Column("updated_at", UTCDateTime(), nullable=False),
    )
    op.create_table(
        "ai_messages",
        sa.Column("id", UUIDPrimaryKey, primary_key=True),
        sa.Column("conversation_id", UUIDPrimaryKey, sa.ForeignKey("ai_conversations.id", ondelete="CASCADE"),
                  nullable=False, index=True),
        sa.Column("role", sa.String(16), nullable=False),
        sa.Column("content", sa.String(256), nullable=False),
        sa.Column("redaction_summary_json", PortableJSON),
        sa.Column("token_estimate", sa.Integer(), nullable=False),
        sa.Column("created_at", UTCDateTime(), nullable=False),
    )
    op.create_table(
        "ai_proposals",
        sa.Column("id", UUIDPrimaryKey, primary_key=True),
        sa.Column("message_id", UUIDPrimaryKey, sa.ForeignKey("ai_messages.id", ondelete="CASCADE"),
                  nullable=False, index=True),
        sa.Column("challenge_id", UUIDPrimaryKey, sa.ForeignKey("challenges.id", ondelete="CASCADE"),
                  nullable=False, index=True),
        sa.Column("proposal_type", sa.String(24), nullable=False),
        sa.Column("payload_json", PortableJSON, nullable=False),
        sa.Column("payload_sha256", sa.String(64), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("reviewed_by", UUIDPrimaryKey, sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("reviewed_at", UTCDateTime()),
        sa.Column("created_at", UTCDateTime(), nullable=False),
    )
    op.create_table(
        "ai_consent_log",
        sa.Column("id", UUIDPrimaryKey, primary_key=True),
        sa.Column("conversation_id", UUIDPrimaryKey, sa.ForeignKey("ai_conversations.id", ondelete="CASCADE"),
                  nullable=False, index=True),
        sa.Column("user_id", UUIDPrimaryKey, sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True),
        sa.Column("session_id", UUIDPrimaryKey, sa.ForeignKey("sessions.id", ondelete="SET NULL"), index=True),
        sa.Column("provider_id", UUIDPrimaryKey, sa.ForeignKey("ai_providers.id"), nullable=False),
        sa.Column("manifest_json", PortableJSON, nullable=False),
        sa.Column("payload_sha256", sa.String(64), nullable=False, index=True),
        sa.Column("token_hash", sa.String(64), unique=True, nullable=False),
        sa.Column("expires_at", UTCDateTime(), nullable=False),
        sa.Column("consumed_at", UTCDateTime()),
        sa.Column("created_at", UTCDateTime(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("ai_consent_log")
    op.drop_table("ai_proposals")
    op.drop_table("ai_messages")
    op.drop_table("ai_conversations")
    op.drop_table("ai_providers")
