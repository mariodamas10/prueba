from __future__ import annotations

from ingestor.parsers.fuzzing import parse_libfuzzer


def test_fuzzing_parser(fixtures_dir):
    path = fixtures_dir / "fuzzing" / "libfuzzer"
    results, crashes = parse_libfuzzer(path)
    assert len(results) == 2
    assert crashes == []
