# Manual vendor manifest workflow

This feature adds a project-level manual component catalog for dependencies that
are known by developers but are not reliably detected by Syft, EMBA or other
automated inventory tools.

## Architecture

- `manual_component` stores curated components per project.
- `product_component` remains execution-scoped and is still populated only by
  the ETL from concrete artifacts.
- The API exports active manual components as CycloneDX:
  `GET /api/v1/projects/by-name/{project_name}/manual-components/cyclonedx`.
- Jenkins stores that export as `results/sca/manual-manifest.cdx.json`.
- Grype scans the generated manifest and produces
  `results/sca/grype-manual-manifest.json`.
- The existing ingestor path handles it as `source_type=manual_manifest` and
  `detection_phase=vendoring`, so SCA triage, history and monthly monitoring
  continue to work with stable fingerprints.

## Jenkins integration

In `Jenkinsfile.generalist`, run the export before the existing Grype vendor
scan. The platform script is dependency-free:

```bash
python3 "${PLATFORM_DIR}/scripts/catalog/export-manual-manifest.py" \
  --api-base-url "${DEVSECOPS_API_BASE_URL}" \
  --project-name "${PROJECT_DB_NAME:-${PROJECT_NAME}}" \
  --output results/sca/manual-manifest.cdx.json
```

The current pipeline already scans `results/sca/manual-manifest.cdx.json` when
it exists, so no additional ETL change is required.

For `Jenkinsfile.monitoring.generalist`, the current logic copies each stored
build's `manual-manifest.cdx.json` and re-runs Grype. That means the monthly
job re-evaluates the manual catalog that was active when the build was stored.
The updated monitoring pipeline exports the latest UI catalog into each
`OUT/sca/manual-manifest.cdx.json` when `DEVSECOPS_API_BASE_URL` is configured,
so the monthly job can evaluate the current curated inventory against the newest
Grype database.

## ETL separation

No extra ingestor table is needed for vendor findings:

- `manual-manifest.cdx.json` is inventory evidence and is stored through
  `component_source_evidence.source_type = manual_manifest`.
- `grype-manual-manifest.json` is a Grype result over that curated inventory and
  is stored in `sca_finding`.
- Those findings are distinguishable from Syft/SBOM findings by
  `tool_run.run_key = grype/manual`, `detection_phase = sbom`, and the
  selected source evidence pointing back to `manual_manifest`.

This keeps SCA findings semantically consistent: the scanner still produces the
vulnerability result, while the manual catalog only declares inventory.

## UI semantics

The SBOM page exposes the catalog because it is inventory data, not a SCA
finding. SCA findings are still generated only after Grype evaluates the
exported manifest.
