"""Add knowledge base techniques, saved tool presets, and hash-bound safe scripts."""

from alembic import op
import sqlalchemy as sa

from app.db.base import PortableJSON, UTCDateTime, UUIDPrimaryKey

revision = "0009_kb_and_scripts"
down_revision = "0008_assistant"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "techniques",
        sa.Column("id", UUIDPrimaryKey, primary_key=True),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("category", sa.String(40), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("indicators_json", PortableJSON, nullable=False),
        sa.Column("references_json", PortableJSON, nullable=False),
        sa.Column("created_by", UUIDPrimaryKey, sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("created_at", UTCDateTime(), nullable=False),
        sa.Column("updated_at", UTCDateTime(), nullable=False),
        sa.UniqueConstraint("created_by", "name", name="uq_techniques_owner_name"),
    )
    op.create_index("ix_techniques_name", "techniques", ["name"], unique=False)
    op.create_index("ix_techniques_category", "techniques", ["category"])
    op.create_index("ix_techniques_created_by", "techniques", ["created_by"])

    op.create_table(
        "challenge_techniques",
        sa.Column(
            "challenge_id",
            UUIDPrimaryKey,
            sa.ForeignKey("challenges.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column(
            "technique_id",
            UUIDPrimaryKey,
            sa.ForeignKey("techniques.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("created_at", UTCDateTime(), nullable=False),
    )
    op.create_index("ix_challenge_techniques_technique_id", "challenge_techniques", ["technique_id"])

    op.create_table(
        "saved_commands",
        sa.Column("id", UUIDPrimaryKey, primary_key=True),
        sa.Column("tool_id", sa.String(64), nullable=False),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("params_json", PortableJSON, nullable=False),
        sa.Column("tags_json", PortableJSON, nullable=False),
        sa.Column("created_by", UUIDPrimaryKey, sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("created_at", UTCDateTime(), nullable=False),
    )
    op.create_index("ix_saved_commands_tool_id", "saved_commands", ["tool_id"])
    op.create_index("ix_saved_commands_created_by", "saved_commands", ["created_by"])

    op.create_table(
        "scripts",
        sa.Column("id", UUIDPrimaryKey, primary_key=True),
        sa.Column(
            "challenge_id",
            UUIDPrimaryKey,
            sa.ForeignKey("challenges.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("created_by", UUIDPrimaryKey, sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("language", sa.String(24), nullable=False),
        sa.Column("code", sa.Text(), nullable=False),
        sa.Column("code_sha256", sa.String(64), nullable=False),
        sa.Column("is_approved", sa.Boolean(), nullable=False),
        sa.Column("approved_by", UUIDPrimaryKey, sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("approved_at", UTCDateTime()),
        sa.Column("created_at", UTCDateTime(), nullable=False),
        sa.Column("updated_at", UTCDateTime(), nullable=False),
    )
    op.create_index("ix_scripts_challenge_id", "scripts", ["challenge_id"])
    op.create_index("ix_scripts_created_by", "scripts", ["created_by"])
    op.create_index("ix_scripts_code_sha256", "scripts", ["code_sha256"])


def downgrade() -> None:
    op.drop_index("ix_scripts_code_sha256", table_name="scripts")
    op.drop_index("ix_scripts_created_by", table_name="scripts")
    op.drop_index("ix_scripts_challenge_id", table_name="scripts")
    op.drop_table("scripts")

    op.drop_index("ix_saved_commands_created_by", table_name="saved_commands")
    op.drop_index("ix_saved_commands_tool_id", table_name="saved_commands")
    op.drop_table("saved_commands")

    op.drop_index("ix_challenge_techniques_technique_id", table_name="challenge_techniques")
    op.drop_table("challenge_techniques")

    op.drop_index("ix_techniques_created_by", table_name="techniques")
    op.drop_index("ix_techniques_category", table_name="techniques")
    op.drop_index("ix_techniques_name", table_name="techniques")
    op.drop_table("techniques")
