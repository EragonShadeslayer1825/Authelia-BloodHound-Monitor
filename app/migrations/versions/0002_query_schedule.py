"""Per-query schedule and dedup strategy."""
import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"


def upgrade() -> None:
    have = {c["name"] for c in sa.inspect(op.get_bind()).get_columns("queries")}
    if "interval_minutes" not in have:
        op.add_column("queries", sa.Column("interval_minutes", sa.Integer(),
                                           nullable=False, server_default="0"))
    if "dedup" not in have:
        op.add_column("queries", sa.Column("dedup", sa.String(length=10),
                                           nullable=False, server_default="row"))


def downgrade() -> None:
    op.drop_column("queries", "dedup")
    op.drop_column("queries", "interval_minutes")
