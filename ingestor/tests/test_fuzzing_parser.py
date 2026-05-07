from __future__ import annotations

from ingestor.parsers.fuzzing import parse_libfuzzer


def test_fuzzing_parser(fixtures_dir):
    path = fixtures_dir / "fuzzing" / "libfuzzer"
    results, crashes = parse_libfuzzer(path)
    assert len(results) == 2
    assert crashes == []


def test_libfuzzer_stats_parsed(tmp_path):
    harness_dir = tmp_path / "libfuzzer" / "fuzz_example"
    harness_dir.mkdir(parents=True)
    (harness_dir / "run.log").write_text(
        "stat::number_of_executed_units: 12529880\n"
        "stat::average_exec_per_sec: 205407\n"
        "stat::new_units_added: 33\n"
        "stat::peak_rss_mb: 503\n",
        encoding="utf-8",
    )
    (harness_dir / "metadata.txt").write_text(
        "corpus_count: 7\n"
        "persistent_synced: true\n"
        "persistent_corpus_used: true\n",
        encoding="utf-8",
    )
    (harness_dir / "exit_code.txt").write_text("0", encoding="utf-8")

    results, crashes = parse_libfuzzer(tmp_path / "libfuzzer")
    assert crashes == []
    assert len(results) == 1
    result = results[0]
    assert result.execs_total == 12529880
    assert result.execs_per_sec == 205407
    assert result.coverage_units == 33
    assert result.peak_rss_mb == 503
    assert result.persistent_synced is True
    assert result.persistent_corpus_used is True
