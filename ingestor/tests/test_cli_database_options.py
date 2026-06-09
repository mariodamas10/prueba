from ingestor.cli import _resolve_dsn, build_parser


def test_database_options_build_encoded_dsn(tmp_path) -> None:
    password_file = tmp_path / "database-password"
    password_file.write_text("p@ss:/word\n", encoding="utf-8")
    args = build_parser().parse_args(
        [
            "--results-dir",
            str(tmp_path),
            "--project-name",
            "project",
            "--db-host",
            "postgres",
            "--db-name",
            "cipherbit",
            "--db-user",
            "cipherbit_ingestor",
            "--db-password-file",
            str(password_file),
        ]
    )

    assert _resolve_dsn(args) == (
        "postgresql://cipherbit_ingestor:p%40ss%3A%2Fword@postgres:5432/cipherbit"
    )
