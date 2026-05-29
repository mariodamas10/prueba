from pathlib import Path

from ingestor.models import NormalizedSastLocation
from ingestor.sast_evidence import add_source_snippets


def test_add_source_snippets_reads_relative_path_inside_source_root(tmp_path: Path) -> None:
    source_file = tmp_path / "src" / "main.c"
    source_file.parent.mkdir()
    source_file.write_text("\n".join(f"line {line}" for line in range(1, 21)), encoding="utf-8")

    locations = add_source_snippets(
        [NormalizedSastLocation(file_path="src/main.c", start_line=10)],
        tmp_path,
        context_lines=2,
    )

    assert locations[0].snippet_start_line == 8
    assert locations[0].snippet_end_line == 12
    assert locations[0].snippet == "line 8\nline 9\nline 10\nline 11\nline 12"


def test_add_source_snippets_rejects_path_traversal(tmp_path: Path) -> None:
    secret_file = tmp_path.parent / "secret.c"
    secret_file.write_text("do not persist", encoding="utf-8")

    locations = add_source_snippets(
        [NormalizedSastLocation(file_path="../secret.c", start_line=1)],
        tmp_path,
    )

    assert locations[0].snippet is None


def test_add_source_snippets_rejects_absolute_paths(tmp_path: Path) -> None:
    source_file = tmp_path / "src" / "main.c"
    source_file.parent.mkdir()
    source_file.write_text("do not persist from absolute report paths", encoding="utf-8")

    locations = add_source_snippets(
        [NormalizedSastLocation(file_path=str(source_file), start_line=1)],
        tmp_path,
    )

    assert locations[0].snippet is None
