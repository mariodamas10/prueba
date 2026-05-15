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
- Jenkins stores that export as `results/sca/vendor-manifest.cdx.json`.
- Grype scans the generated manifest and produces
  `results/sca/grype-vendor-manifest.json`.
- The existing ingestor path handles it as `source_type=vendor_manifest` and
  `detection_phase=vendoring`, so SCA triage, history and monthly monitoring
  continue to work with stable fingerprints.

## Jenkins integration

In `Jenkinsfile.generalist`, run the export before the existing Grype vendor
scan. The platform script is dependency-free:

```bash
python3 "${PLATFORM_DIR}/scripts/export-manual-vendor-manifest.py" \
  --api-base-url "${DEVSECOPS_API_BASE_URL}" \
  --project-name "${PROJECT_DB_NAME:-${PROJECT_NAME}}" \
  --output results/sca/vendor-manifest.cdx.json
```

The current pipeline already scans `results/sca/vendor-manifest.cdx.json` when
it exists, so no additional ETL change is required.

For `Jenkinsfile.monitoring.generalist`, the current logic copies each stored
build's `vendor-manifest.cdx.json` and re-runs Grype. That means the monthly
job re-evaluates the manual catalog that was active when the build was stored.
The updated monitoring pipeline exports the latest UI catalog into each
`OUT/sca/vendor-manifest.cdx.json` when `DEVSECOPS_API_BASE_URL` is configured,
so the monthly job can evaluate the current curated inventory against the newest
Grype database.

## ETL separation

No extra ingestor table is needed for vendor findings:

- `vendor-manifest.cdx.json` is inventory evidence and is stored through
  `component_source_evidence.source_type = vendor_manifest`.
- `grype-vendor-manifest.json` is a Grype result over that curated inventory and
  is stored in `sca_finding`.
- Those findings are distinguishable from Syft/SBOM findings by
  `tool_run.run_key = grype/vendor`, `detection_phase = vendoring`, and the
  selected source evidence pointing back to `vendor_manifest`.

This keeps SCA findings semantically consistent: the scanner still produces the
vulnerability result, while the manual catalog only declares inventory.

## UI semantics

The SBOM page exposes the catalog because it is inventory data, not a SCA
finding. SCA findings are still generated only after Grype evaluates the
exported manifest.
