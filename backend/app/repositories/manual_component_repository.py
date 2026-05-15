from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
from uuid import UUID, uuid4

from sqlalchemy import Select, and_, or_, select
from sqlalchemy.orm import Session

from app.core.errors import EntityNotFoundError
from app.db.models import COMPONENT_ROLES, ManualComponent, Project


class ManualComponentRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def list_components(
        self,
        project_id: UUID,
        enabled: bool | None = None,
    ) -> list[ManualComponent]:
        self._ensure_project(project_id)
        statement = self._base_statement(project_id)
        if enabled is not None:
            statement = statement.where(ManualComponent.enabled == enabled)
        return list(self.db.scalars(statement).all())

    def create_component(
        self,
        project_id: UUID,
        payload: dict,
    ) -> ManualComponent:
        self._ensure_project(project_id)
        data = self._normalize_payload(payload, partial=False)
        self._ensure_unique(project_id, data)
        now = datetime.now(timezone.utc)
        component = ManualComponent(
            id=uuid4(),
            project_id=project_id,
            created_at=now,
            updated_at=now,
            **data,
        )
        self.db.add(component)
        self.db.commit()
        self.db.refresh(component)
        return component

    def update_component(
        self,
        project_id: UUID,
        component_id: UUID,
        updates: dict,
    ) -> ManualComponent:
        component = self._get_component(project_id, component_id)
        data = self._normalize_payload(updates, partial=True)
        candidate = {
            "name": component.name,
            "version": component.version,
            "purl": component.purl,
            "cpe": component.cpe,
            **data,
        }
        self._ensure_unique(project_id, candidate, exclude_id=component.id)
        for field, value in data.items():
            setattr(component, field, value)
        component.updated_at = datetime.now(timezone.utc)
        self.db.commit()
        self.db.refresh(component)
        return component

    def delete_component(self, project_id: UUID, component_id: UUID) -> None:
        component = self._get_component(project_id, component_id)
        self.db.delete(component)
        self.db.commit()

    def export_cyclonedx(
        self,
        project_id: UUID,
        project_name: str | None = None,
    ) -> dict:
        project = self._ensure_project(project_id)
        components = self.list_components(project_id, enabled=True)
        name = project_name or project.name
        return build_cyclonedx_vendor_manifest(project_name=name, components=components)

    def export_cyclonedx_by_project_name(self, project_name: str) -> dict:
        project = self.db.scalar(select(Project).where(Project.name == project_name))
        if project is None:
            raise EntityNotFoundError("project", project_name)
        return self.export_cyclonedx(project.id, project_name=project.name)

    def _ensure_project(self, project_id: UUID) -> Project:
        project = self.db.get(Project, project_id)
        if project is None:
            raise EntityNotFoundError("project", str(project_id))
        return project

    def _get_component(self, project_id: UUID, component_id: UUID) -> ManualComponent:
        component = self.db.get(ManualComponent, component_id)
        if component is None or component.project_id != project_id:
            raise EntityNotFoundError("manual_component", str(component_id))
        return component

    @staticmethod
    def _base_statement(project_id: UUID) -> Select[tuple[ManualComponent]]:
        return (
            select(ManualComponent)
            .where(ManualComponent.project_id == project_id)
            .order_by(ManualComponent.enabled.desc(), ManualComponent.name, ManualComponent.version)
        )

    def _ensure_unique(
        self,
        project_id: UUID,
        data: dict,
        exclude_id: UUID | None = None,
    ) -> None:
        clauses = []
        purl = data.get("purl")
        if purl:
            clauses.append(ManualComponent.purl == purl)

        name = data.get("name")
        identity_clause = None
        if name:
            identity_clause = and_(
                ManualComponent.name == name,
                ManualComponent.version.is_(None)
                if data.get("version") is None
                else ManualComponent.version == data.get("version"),
                ManualComponent.cpe.is_(None)
                if data.get("cpe") is None
                else ManualComponent.cpe == data.get("cpe"),
            )
            clauses.append(identity_clause)
        if not clauses:
            return

        statement = select(ManualComponent.id).where(ManualComponent.project_id == project_id)
        if purl and identity_clause is not None:
            statement = statement.where(or_(ManualComponent.purl == purl, identity_clause))
        elif purl:
            statement = statement.where(ManualComponent.purl == purl)
        else:
            statement = statement.where(*clauses[0])
        if exclude_id is not None:
            statement = statement.where(ManualComponent.id != exclude_id)
        if self.db.scalar(statement) is not None:
            raise ValueError("manual component already exists for this project")

    @staticmethod
    def _normalize_payload(payload: dict, partial: bool) -> dict:
        data = dict(payload)
        if "name" in data:
            name = _normalize_name(data["name"])
            if not name:
                raise ValueError("name is required")
            data["name"] = name
        elif not partial:
            raise ValueError("name is required")

        if "version" in data:
            data["version"] = _normalize_optional(data["version"])
        if "purl" in data:
            data["purl"] = _normalize_purl(data["purl"])
        if "cpe" in data:
            data["cpe"] = _normalize_cpe(data["cpe"])
        if "notes" in data:
            data["notes"] = _normalize_optional(data["notes"])
        if "created_by" in data:
            data["created_by"] = _normalize_optional(data["created_by"])
        elif not partial:
            data["created_by"] = None

        if "component_role" in data and data["component_role"] not in COMPONENT_ROLES:
            raise ValueError("invalid component_role")
        elif not partial and "component_role" not in data:
            data["component_role"] = "product_dependency"

        for field in ("included_in_product_build", "included_in_runtime_artifact", "enabled"):
            if field not in data and not partial:
                data[field] = True
        return data


def build_cyclonedx_vendor_manifest(project_name: str, components: list[ManualComponent]) -> dict:
    timestamp = datetime.now(timezone.utc).isoformat()
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "devsecops-platform",
                        "version": "manual-component-catalog",
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": project_name,
            },
        },
        "components": [_component_to_cyclonedx(component) for component in components],
    }


def _component_to_cyclonedx(component: ManualComponent) -> dict:
    identity = component.purl or component.cpe or f"{component.name}@{component.version or 'unknown'}"
    cdx_component = {
        "bom-ref": f"manual:{sha256(identity.encode('utf-8')).hexdigest()}",
        "type": "library",
        "name": component.name,
        "properties": [
            {"name": "devsecops:source", "value": "manual-ui"},
            {"name": "devsecops:component-role", "value": component.component_role},
            {
                "name": "devsecops:included-in-product-build",
                "value": str(component.included_in_product_build).lower(),
            },
            {
                "name": "devsecops:included-in-runtime-artifact",
                "value": str(component.included_in_runtime_artifact).lower(),
            },
            {"name": "devsecops:confidence", "value": "1.0"},
        ],
    }
    if component.version:
        cdx_component["version"] = component.version
    if component.purl:
        cdx_component["purl"] = component.purl
    if component.cpe:
        cdx_component["cpe"] = component.cpe
    if component.notes:
        cdx_component["properties"].append({"name": "devsecops:notes", "value": component.notes})
    return cdx_component


def _normalize_name(value: object) -> str:
    return " ".join(str(value or "").split()).lower()


def _normalize_optional(value: object) -> str | None:
    if value is None:
        return None
    normalized = str(value).strip()
    return normalized or None


def _normalize_purl(value: object) -> str | None:
    normalized = _normalize_optional(value)
    if not normalized:
        return None
    lowered = normalized.strip("'\"").lower()
    if "?" in lowered:
        lowered = lowered.split("?", 1)[0]
    if "#" in lowered:
        lowered = lowered.split("#", 1)[0]
    return lowered.rstrip(" .;,") or None


def _normalize_cpe(value: object) -> str | None:
    normalized = _normalize_optional(value)
    if not normalized:
        return None
    return normalized.strip("'\"").lower().rstrip(" .;,") or None
