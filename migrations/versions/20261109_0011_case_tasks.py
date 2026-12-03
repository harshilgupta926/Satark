"""Add tenant-scoped FIRSTLIGHT case tasks with PostgreSQL RLS."""
import sqlalchemy as sa
from alembic import op

revision = "20261109_0011"
down_revision = "20261109_0010"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if "satark_case_tasks" not in inspector.get_table_names():
        op.create_table(
            "satark_case_tasks",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("satark_tenants.id", ondelete="CASCADE"), nullable=False),
            sa.Column("case_id", sa.String(length=36), sa.ForeignKey("satark_cases.id", ondelete="CASCADE"), nullable=False),
            sa.Column("title", sa.String(length=240), nullable=False),
            sa.Column("description", sa.Text(), nullable=False, server_default=""),
            sa.Column("status", sa.String(length=20), nullable=False, server_default="open"),
            sa.Column("priority", sa.String(length=16), nullable=False, server_default="normal"),
            sa.Column("assigned_to", sa.String(length=36), sa.ForeignKey("satark_users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("due_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("created_by", sa.String(length=36), sa.ForeignKey("satark_users.id", ondelete="RESTRICT"), nullable=False),
            sa.Column("updated_by", sa.String(length=36), sa.ForeignKey("satark_users.id", ondelete="RESTRICT"), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_satark_case_tasks_tenant_id", "satark_case_tasks", ["tenant_id"])
        op.create_index("ix_satark_case_tasks_case_id", "satark_case_tasks", ["case_id"])
        op.create_index("ix_satark_case_tasks_assigned_to", "satark_case_tasks", ["assigned_to"])
        op.create_index("ix_satark_case_tasks_due_at", "satark_case_tasks", ["due_at"])

    if bind.dialect.name == "postgresql":
        op.execute("ALTER TABLE public.satark_case_tasks ENABLE ROW LEVEL SECURITY")
        op.execute("ALTER TABLE public.satark_case_tasks FORCE ROW LEVEL SECURITY")
        op.execute("""
            CREATE POLICY satark_case_tasks_tenant_isolation
            ON public.satark_case_tasks
            USING (public.satark_has_tenant_access(tenant_id))
            WITH CHECK (public.satark_has_tenant_access(tenant_id))
        """)


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("DROP POLICY IF EXISTS satark_case_tasks_tenant_isolation ON public.satark_case_tasks")
        op.execute("ALTER TABLE public.satark_case_tasks NO FORCE ROW LEVEL SECURITY")
        op.execute("ALTER TABLE public.satark_case_tasks DISABLE ROW LEVEL SECURITY")
    op.drop_table("satark_case_tasks")
