from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.errors import EntityNotFoundError
from app.db.models import AnalysisExecution, ProductComponent


class ComponentRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def list_components(
        self,
        execution_id: UUID,
        page: int,
        page_size: int,
        name: str | None = None,
        component_role: str | None = None,
        included_in_product_build: bool | None = None,
        included_in_runtime_artifact: bool | None = None,
        review_status: str | None = None,
    ) -> tuple[list[ProductComponent], int]:
        if self.db.get(AnalysisExecution, execution_id) is None:
            raise EntityNotFoundError("analysis_execution", str(execution_id))

        filters = [ProductComponent.execution_id == execution_id]
        if name:
            filters.append(ProductComponent.name.ilike(f"%{name}%"))
        if component_role:
            filters.append(ProductComponent.component_role == component_role)
        if included_in_product_build is not None:
            filters.append(ProductComponent.included_in_product_build == included_in_product_build)
        if included_in_runtime_artifact is not None:
            filters.append(ProductComponent.included_in_runtime_artifact == included_in_runtime_artifact)
        if review_status:
            filters.append(ProductComponent.review_status == review_status)

        total_statement = select(func.count(ProductComponent.id)).where(*filters)
        total = int(self.db.scalar(total_statement) or 0)

        statement = (
            select(ProductComponent)
            .where(*filters)
            .order_by(ProductComponent.name, ProductComponent.version, ProductComponent.id)
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        return list(self.db.scalars(statement).all()), total
