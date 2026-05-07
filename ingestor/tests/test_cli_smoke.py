from __future__ import annotations

from ingestor.cli import main


def test_cli_dry_run_smoke(fixtures_dir, capfd):
    args = ["--results-dir", str(fixtures_dir), "--project-name", "test-project", "--dry-run"]
    exit_code = main(args)
    assert exit_code == 0
    output = capfd.readouterr().out
    assert "artifacts_detected" in output
    assert "components_detected" in output
