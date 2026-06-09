# ingestor

DevSecOps results ingestor for air-gapped environments. It parses real tool outputs, normalizes them to the v4.5 relational model, and persists the results in PostgreSQL without storing heavy artifacts in the database.

## Package layout

```
ingestor/
  src/ingestor/
    cli.py
    config.py
    db.py
    filesystem.py
    hashing.py
    models.py
    normalize.py
    orchestrator.py
    parse_context.py
    tool_catalog.py
    bundle_metadata.py
    execution_persistence.py
    parsers/
    loaders/
  tests/
```

## CLI usage

```bash
python -m ingestor.cli \
  --results-dir local-results/results-real \
  --db-host postgres \
  --db-port 5432 \
  --db-name cipherbit \
  --db-user cipherbit_ingestor \
  --db-password-file /run/secrets/ingestor_db_password \
  --project-name "mosquitto-proyecto-base" \
  --repo-url "local-gitlab/mosquitto-proyecto-base" \
  --branch "exp/mosquitto-v2.0.18-lab" \
  --commit-sha "UNKNOWN" \
  --pipeline-id "mosquitto-devsecops-local" \
  --build-number 6 \
  --execution-type "ci_pipeline" \
  --trigger-type "manual"
```

La CLI no acepta DSN ni contrasenas directas. En Jenkins se ejecuta mediante
`scripts/integration/run-devsecops-ingest-container.sh`, que monta artefactos en solo
lectura y concede escritura unicamente a los metadatos de la ejecucion.

Dry-run mode parses and prints a summary without touching PostgreSQL:

```bash
python -m ingestor.cli --results-dir tests/fixtures/results_min --dry-run --project-name demo
```

## Supported files

- CodeQL SARIF: sast/codeql.sarif
- Coverity SAST: sast/coverity-standard.json
- Gitleaks: sast/gitleaks.json
- Coverity compliance: compliance/coverity-cert.json, compliance/coverity-misra.json
- Grype: sca/grype-source.json, sca/grype-manual-manifest.json
- Grype offline firmware reanalysis: sca/grype-emba.json
- OWASP Dependency-Check: sca/owaspdc.json
- CycloneDX SBOM: sca/sbom-source.cyclonedx.json, sca/manual-manifest.cdx.json, emba/SBOM/EMBA_cyclonedx_sbom.json
- CycloneDX VEX: emba/SBOM/EMBA_cyclonedx_vex_sbom.json
- EMBA summary: emba/f50_base_aggregator.csv or emba/f50_base_aggregator.txt
- Checksec: hardening/checksec.json
- libFuzzer: fuzzing/libfuzzer/<harness>/metadata.txt, exit_code.txt, run.log

## File to table mapping

- CodeQL SARIF -> tool_run, artifact, sast_finding, sast_finding_location
- Coverity SAST -> tool_run, artifact, sast_finding, sast_finding_location
- Coverity compliance -> tool_run, artifact, compliance_finding
- Gitleaks -> tool_run, artifact, secret_finding (sin almacenar el valor del secreto)
- CycloneDX SBOM -> tool_run, artifact, product_component, component_source_evidence
- CycloneDX VEX -> tool_run, artifact, product_component, component_source_evidence, vulnerability, sca_finding
- Grype -> tool_run, artifact, vulnerability, sca_finding
- OWASP DC -> tool_run, artifact, vulnerability, sca_finding (if vulnerabilities exist)
- Checksec -> tool_run, artifact (binary), hardening_result
- libFuzzer -> tool_run, artifact (logs), fuzzing_result, fuzzing_crash
- EMBA f50 -> tool_run, artifact, firmware_analysis_result

## EMBA decisions

- EMBA_cyclonedx_vex_sbom.json is the source of firmware vulnerabilities. Components are linked to CVEs via affects/ref and bom-ref.
- EMBA_cyclonedx_sbom.json is used only for inventory evidence. If vulnerabilities are empty, it does not generate sca_finding.
- sca/grype-emba.json is consumed only for `offline_reanalysis`. In CI, firmware CVEs come from EMBA VEX and any Grype result over the EMBA SBOM is ignored.
- f50_base_aggregator contributes summary fields only when present; modules_executed is never invented.

## Extension contract

Adding a new tool should follow the same boundaries:

1. Add a parser under `src/ingestor/parsers/` that returns existing normalized models when possible.
2. Register each logical execution in `tool_catalog.py` with a stable `run_key`, for example `tool/source` or `tool/firmware`.
3. Register the expected artifact path and parser call from `orchestrator.parse_results`.
4. Prefer reusing existing persistence loaders. Add a new loader only when the schema has a distinct result table.
5. Add one parser unit test and one orchestration test proving the artifact is detected, assigned to the right `run_key`, and persisted through the expected normalized model.

The intended dependency direction is:

`cli/config -> orchestrator -> parsers + normalize + loaders -> db`

Parsers should not talk to PostgreSQL, and loaders should not know about Jenkins paths or tool-specific file layouts.

## Why artifacts stay outside the database

The database stores only metadata (path, hash, size) in artifact.storage_uri. Raw SARIF, SBOMs, logs, HTML reports, corpus, and binaries remain on disk or in artifact storage to keep the relational model lean and auditable.

## Known limitations

- Tool versions and command summaries are recorded as unknown unless the pipeline exports them.
- Firmware analysis requires a detectable firmware artifact; if multiple candidates exist, the summary is skipped.
- SCA component roles default to product_dependency unless explicitly marked as fixtures.
