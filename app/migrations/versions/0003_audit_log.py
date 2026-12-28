"""Audit log table."""
import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"


def upgrade() -> None:
    if "audit_log" not in sa.inspect(op.get_bind()).get_table_names():
        op.create_table("audit_log",
                        sa.Column("id", sa.Integer(), primary_key=True),
                        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
                        sa.Column("action", sa.String(length=50), nullable=False),
                        sa.Column("detail", sa.String(), nullable=False))


def downgrade() -> None:
    op.drop_table("audit_log")
