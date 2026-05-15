from datetime import datetime, timezone
from uuid import UUID, uuid4

from sqlalchemy.dialects import postgresql
from sqlalchemy.sql import Select

from app.db.models import ManualComponent
from app.repositories.manual_component_repository import (
    ManualComponentRepository,
    build_manual_component_identity,
    build_manual_component_identity_hash,
    build_cyclonedx_vendor_manifest,
)


PROJECT_ID = UUID("0f056859-1995-4137-8b39-a64a227e05a3")


def _compile(statement: Select) -> str:
    return str(
        statement.compile(
            dialect=postgresql.dialect(),
            compile_kwargs={"literal_binds": True},
        )
    )


def test_manual_component_query_is_project_scoped_and_ordered() -> None:
    sql = _compile(ManualComponentRepository._base_statement(PROJECT_ID))

    assert "manual_component.project_id = '0f056859-1995-4137-8b39-a64a227e05a3'" in sql
    assert "ORDER BY manual_component.enabled DESC, manual_component.name, manual_component.version" in sql


def test_cyclonedx_export_preserves_devsecops_properties() -> None:
    component = ManualComponent(
        id=uuid4(),
        project_id=PROJECT_ID,
        name="sqlite",
        version="3.39.1",
        purl="pkg:generic/sqlite@3.39.1",
        cpe="cpe:2.3:a:sqlite:sqlite:3.39.1:*:*:*:*:*:*:*",
        identity_hash=build_manual_component_identity_hash({
            "name": "sqlite",
            "version": "3.39.1",
            "purl": "pkg:generic/sqlite@3.39.1",
            "cpe": "cpe:2.3:a:sqlite:sqlite:3.39.1:*:*:*:*:*:*:*",
        }),
        component_role="product_dependency",
        included_in_product_build=True,
        included_in_runtime_artifact=False,
        notes="linked statically",
        enabled=True,
        created_by="ui",
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )

    manifest = build_cyclonedx_vendor_manifest("mosquitto", [component])

    assert manifest["bomFormat"] == "CycloneDX"
    exported = manifest["components"][0]
    assert exported["name"] == "sqlite"
    assert exported["purl"] == "pkg:generic/sqlite@3.39.1"
    assert {"name": "devsecops:component-role", "value": "product_dependency"} in exported["properties"]
    assert {
        "name": "devsecops:included-in-runtime-artifact",
        "value": "false",
    } in exported["properties"]


def test_manual_component_identity_prefers_purl_then_cpe_then_name_version() -> None:
    assert build_manual_component_identity({
        "name": "SQLite",
        "version": "3.39.1",
        "purl": "pkg:generic/sqlite@3.39.1?arch=x64",
        "cpe": "cpe:2.3:a:sqlite:sqlite:3.39.1:*:*:*:*:*:*:*",
    }) == "purl:pkg:generic/sqlite@3.39.1"
    assert build_manual_component_identity({
        "name": "SQLite",
        "version": "3.39.1",
        "purl": None,
        "cpe": "CPE:2.3:A:SQLite:SQLite:3.39.1:*:*:*:*:*:*:*",
    }) == "cpe:cpe:2.3:a:sqlite:sqlite:3.39.1:*:*:*:*:*:*:*"
    assert build_manual_component_identity({
        "name": " SQLite ",
        "version": None,
        "purl": None,
        "cpe": None,
    }) == "name-version:sqlite@unknown"
