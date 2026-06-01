from __future__ import annotations

from ingestor.parsers.fuzzing import detect_libfuzzer_sanitizers, parse_libfuzzer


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


def test_libfuzzer_persistent_corpus_used_from_merged_entries(tmp_path):
    harness_dir = tmp_path / "libfuzzer" / "fuzz_packet_parser"
    harness_dir.mkdir(parents=True)
    (harness_dir / "run.log").write_text("Done 10 runs in 1 second(s)\n", encoding="utf-8")
    (harness_dir / "metadata.txt").write_text(
        "persistent_dir:             /opt/devsecops-lab/fuzzing-corpus/mosquitto/fuzz_packet_parser\n"
        "persistent_entries_merged:  1\n"
        "persistent_synced:          yes\n",
        encoding="utf-8",
    )
    (harness_dir / "exit_code.txt").write_text("0", encoding="utf-8")

    results, crashes = parse_libfuzzer(tmp_path / "libfuzzer")

    assert crashes == []
    assert len(results) == 1
    assert results[0].persistent_corpus_used is True
    assert results[0].persistent_synced is True


def test_libfuzzer_empty_persistent_corpus_not_marked_used(tmp_path):
    harness_dir = tmp_path / "libfuzzer" / "fuzz_bridge_remap"
    harness_dir.mkdir(parents=True)
    (harness_dir / "run.log").write_text("Done 10 runs in 1 second(s)\n", encoding="utf-8")
    (harness_dir / "metadata.txt").write_text(
        "persistent_dir:             /opt/devsecops-lab/fuzzing-corpus/mosquitto/fuzz_bridge_remap\n"
        "persistent_entries_merged:  0\n"
        "persistent_synced:          yes\n",
        encoding="utf-8",
    )
    (harness_dir / "exit_code.txt").write_text("0", encoding="utf-8")

    results, crashes = parse_libfuzzer(tmp_path / "libfuzzer")

    assert crashes == []
    assert len(results) == 1
    assert results[0].persistent_corpus_used is False
    assert results[0].persistent_synced is True


def test_libfuzzer_sanitizers_detected_from_metadata_and_run_log(tmp_path):
    first = tmp_path / "libfuzzer" / "fuzz_packet_parser"
    second = tmp_path / "libfuzzer" / "fuzz_bridge_remap"
    first.mkdir(parents=True)
    second.mkdir(parents=True)
    (first / "metadata.txt").write_text("sanitizers=address\n", encoding="utf-8")
    (second / "run.log").write_text("clang++ -fsanitize=undefined fuzz.cc\n", encoding="utf-8")

    assert detect_libfuzzer_sanitizers(tmp_path / "libfuzzer") == ("address", "undefined")


def test_libfuzzer_sanitizers_detected_from_runtime_options(tmp_path):
    harness_dir = tmp_path / "libfuzzer" / "fuzz_packet_parser"
    harness_dir.mkdir(parents=True)
    (harness_dir / "run.log").write_text(
        "ASAN_OPTIONS:     abort_on_error=1:symbolize=1:detect_leaks=0\n"
        "UBSAN_OPTIONS:    print_stacktrace=1:halt_on_error=1\n",
        encoding="utf-8",
    )

    assert detect_libfuzzer_sanitizers(tmp_path / "libfuzzer") == ("address", "undefined")
