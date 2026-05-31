from app.reports.security_control_audit_report import (
    DONUT_CIRCUMFERENCE,
    DONUT_START_OFFSET,
    STATUS_ORDER,
    _build_automation_donut,
    _build_capability_radar,
    _build_framework_compliance,
    _build_risk_matrix,
    _flatten_controls,
)


def _control(
    *,
    control_id: str,
    status: str,
    weight_key: str = "high",
    score_points: float = 0,
    max_score_points: float = 3,
    frameworks: tuple[str, ...] = ("NIST SSDF",),
    control_type: str = "automatic",
) -> dict:
    return {
        "id": control_id,
        "status": status,
        "weight_key": weight_key,
        "weight": {"critical": 4, "high": 3, "medium": 2, "low": 1}[weight_key],
        "score_points": score_points,
        "max_score_points": max_score_points,
        "frameworks": list(frameworks),
        "control_type": control_type,
    }


def _audit(categories: list[dict], summary: dict | None = None) -> dict:
    return {
        "categories": categories,
        "summary": summary or {},
    }


# ---------------------------------------------------------------------------
# framework_compliance
# ---------------------------------------------------------------------------

def test_framework_compliance_segments_only_include_present_statuses() -> None:
    controls = [
        _control(control_id="A", status="fulfilled", score_points=3, max_score_points=3),
        _control(control_id="B", status="partial", score_points=1.5, max_score_points=3),
        _control(control_id="C", status="not_fulfilled", score_points=0, max_score_points=3),
    ]

    rows = _build_framework_compliance(controls)

    assert len(rows) == 1
    row = rows[0]
    assert row["label"] == "NIST SSDF"
    assert row["total_controls"] == 3
    assert row["score"] == 50  # (3 + 1.5 + 0) / 9 = 0.5
    segment_keys = [segment["key"] for segment in row["segments"]]
    assert segment_keys == ["fulfilled", "partial", "not_fulfilled"]


def test_framework_compliance_excludes_not_applicable_from_score() -> None:
    controls = [
        _control(control_id="A", status="fulfilled", score_points=3, max_score_points=3),
        _control(control_id="B", status="not_applicable", score_points=0, max_score_points=0),
    ]

    [row] = _build_framework_compliance(controls)
    assert row["score"] == 100
    assert row["status_counts"]["not_applicable"] == 1


def test_framework_compliance_handles_controls_spanning_multiple_frameworks() -> None:
    controls = [
        _control(control_id="A", status="fulfilled", frameworks=("NIST SSDF", "ISO 27001"),
                 score_points=3, max_score_points=3),
        _control(control_id="B", status="not_fulfilled", frameworks=("ISO 27001",),
                 score_points=0, max_score_points=3),
    ]

    rows = {row["label"]: row for row in _build_framework_compliance(controls)}
    assert rows["NIST SSDF"]["score"] == 100
    assert rows["ISO 27001"]["score"] == 50
    assert rows["ISO 27001"]["total_controls"] == 2


# ---------------------------------------------------------------------------
# capability_radar
# ---------------------------------------------------------------------------

def test_capability_radar_returns_none_when_too_few_categories() -> None:
    categories = [
        {"id": "a", "title": "A", "capability": "A", "summary": {"score": 50}, "controls": []},
        {"id": "b", "title": "B", "capability": "B", "summary": {"score": 60}, "controls": []},
    ]
    assert _build_capability_radar(categories) is None


def test_capability_radar_produces_one_polygon_point_per_category() -> None:
    categories = [
        {"id": str(i), "title": f"Cat {i}", "capability": f"Cap {i}",
         "summary": {"score": 100}, "controls": []}
        for i in range(4)
    ]

    radar = _build_capability_radar(categories)

    assert radar is not None
    polygon_points = radar["polygon"].split(" ")
    assert len(polygon_points) == 4
    assert len(radar["axes"]) == 4
    assert len(radar["labels"]) == 4
    assert radar["average_score"] == 100


def test_capability_radar_identifies_weakest_capability_by_lowest_score() -> None:
    categories = [
        {"id": "gov", "title": "Gobernanza", "capability": "Gobernanza",
         "summary": {"score": 90}, "controls": []},
        {"id": "sast", "title": "SAST", "capability": "SAST",
         "summary": {"score": 40}, "controls": []},
        {"id": "fuzz", "title": "Fuzzing", "capability": "Fuzzing",
         "summary": {"score": 70}, "controls": []},
    ]

    radar = _build_capability_radar(categories)

    assert radar is not None
    assert radar["weakest_label"] == "SAST"
    assert radar["weakest_score"] == 40


def test_capability_radar_picks_first_weakest_on_tie() -> None:
    categories = [
        {"id": "a", "title": "Alfa", "capability": "Alfa",
         "summary": {"score": 30}, "controls": []},
        {"id": "b", "title": "Beta", "capability": "Beta",
         "summary": {"score": 30}, "controls": []},
        {"id": "c", "title": "Gamma", "capability": "Gamma",
         "summary": {"score": 90}, "controls": []},
    ]

    radar = _build_capability_radar(categories)

    assert radar is not None
    assert radar["weakest_label"] == "Alfa"


# ---------------------------------------------------------------------------
# automation_donut
# ---------------------------------------------------------------------------

def test_automation_donut_segments_sum_full_circumference() -> None:
    summary = {
        "total_controls": 10,
        "automatic_controls": 5,
        "semiautomatic_controls": 3,
        "manual_controls": 2,
    }

    donut = _build_automation_donut(summary, controls=[])

    assert donut is not None
    assert len(donut["segments"]) == 3
    # First segment dashoffset equals DONUT_START_OFFSET (starts at top)
    assert donut["segments"][0]["dashoffset"] == DONUT_START_OFFSET
    # Sum of pct ≈ 100
    total_pct = sum(s["pct"] for s in donut["segments"])
    assert abs(total_pct - 100.0) < 0.5


def test_automation_donut_omits_zero_segments() -> None:
    summary = {
        "total_controls": 4,
        "automatic_controls": 4,
        "semiautomatic_controls": 0,
        "manual_controls": 0,
    }

    donut = _build_automation_donut(summary, controls=[])

    assert donut is not None
    assert [s["key"] for s in donut["segments"]] == ["automatic"]
    assert donut["automation_pct"] == 100.0


def test_automation_donut_counts_manual_pending() -> None:
    summary = {"total_controls": 3, "automatic_controls": 1,
               "semiautomatic_controls": 0, "manual_controls": 2}
    controls = [
        _control(control_id="A", status="fulfilled", control_type="automatic"),
        _control(control_id="B", status="not_evaluated", control_type="manual"),
        _control(control_id="C", status="not_evaluated", control_type="manual"),
    ]

    donut = _build_automation_donut(summary, controls)

    assert donut is not None
    assert donut["manuals_pending"] == 2


def test_automation_donut_returns_none_when_no_controls() -> None:
    assert _build_automation_donut({"total_controls": 0}, controls=[]) is None


# ---------------------------------------------------------------------------
# risk_matrix
# ---------------------------------------------------------------------------

def test_risk_matrix_flags_critical_and_high_gaps_only() -> None:
    controls = [
        _control(control_id="A", status="not_fulfilled", weight_key="critical"),
        _control(control_id="B", status="partial", weight_key="high"),
        _control(control_id="C", status="not_fulfilled", weight_key="medium"),  # not a gap
        _control(control_id="D", status="not_evaluated", weight_key="critical"),  # not gap status
        _control(control_id="E", status="fulfilled", weight_key="critical"),
    ]

    matrix = _build_risk_matrix(controls)

    # Only A and B should count as gaps
    assert matrix["critical_gap_total"] == 2
    rows_by_weight = {row["weight_key"]: row for row in matrix["rows"]}
    critical_cells = {cell["status_key"]: cell for cell in rows_by_weight["critical"]["cells"]}
    assert critical_cells["not_fulfilled"]["is_gap"] is True
    assert critical_cells["fulfilled"]["is_gap"] is False
    medium_cells = {cell["status_key"]: cell for cell in rows_by_weight["medium"]["cells"]}
    assert medium_cells["not_fulfilled"]["is_gap"] is False


def test_risk_matrix_status_order_matches_module_constant() -> None:
    matrix = _build_risk_matrix([])
    assert [s["key"] for s in matrix["statuses"]] == list(STATUS_ORDER)
    for row in matrix["rows"]:
        assert [cell["status_key"] for cell in row["cells"]] == list(STATUS_ORDER)


# ---------------------------------------------------------------------------
# _flatten_controls
# ---------------------------------------------------------------------------

def test_flatten_controls_preserves_order_and_includes_all() -> None:
    audit = _audit(
        categories=[
            {"id": "a", "controls": [{"id": "A1"}, {"id": "A2"}]},
            {"id": "b", "controls": [{"id": "B1"}]},
        ]
    )
    assert [c["id"] for c in _flatten_controls(audit)] == ["A1", "A2", "B1"]


def test_donut_dasharray_uses_full_circumference() -> None:
    summary = {"total_controls": 4, "automatic_controls": 1,
               "semiautomatic_controls": 3, "manual_controls": 0}
    donut = _build_automation_donut(summary, controls=[])
    assert donut is not None
    # First segment is 25 % → "25.00 75.00"
    first_dasharray = donut["segments"][0]["dasharray"]
    a, b = (float(part) for part in first_dasharray.split())
    assert abs((a + b) - DONUT_CIRCUMFERENCE) < 0.01
