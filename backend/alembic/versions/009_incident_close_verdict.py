"""incidents: verdict, summary, closed_by and closed_at, recorded when a case is closed

Additive only: four nullable columns, no default, no data written. Cases
closed before this revision keep NULL in all four ("No verdict").

Revision ID: 009
Revises: 008
Create Date: 2026-12-08
"""
from alembic import op
import sqlalchemy as sa

revision = '009'
down_revision = '008'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('incidents') as batch:
        batch.add_column(sa.Column('verdict',   sa.String(20),               nullable=True))
        batch.add_column(sa.Column('summary',   sa.Text(),                   nullable=True))
        batch.add_column(sa.Column('closed_by', sa.String(100),              nullable=True))
        batch.add_column(sa.Column('closed_at', sa.TIMESTAMP(timezone=True), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('incidents') as batch:
        batch.drop_column('closed_at')
        batch.drop_column('closed_by')
        batch.drop_column('summary')
        batch.drop_column('verdict')
