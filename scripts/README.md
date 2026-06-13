# Platform scripts

These scripts are shared operational code. Project repositories should call
them through the stable paths below and keep only project-specific build hooks.

```text
scripts/
├── catalog/
│   └── export-manual-manifest.py
├── ci/
│   ├── generate-etl-metadata.py
│   └── persist-devsecops-artifacts.sh
├── integration/
│   ├── notify-devsecops.py
│   └── run-devsecops-ingest-container.sh
├── frontier/
│   ├── build-nvd-context.py
│   └── build-vuln-bundle.sh
├── offline/
│   ├── cache-docker-images.sh
│   ├── cache-npm-deps.sh
│   ├── cache-pip-deps.sh
│   └── verify-offline.sh
└── monitoring/
    ├── cleanup-monitoring-retention.sh
    ├── collect-devsecops-monitoring-artifacts.sh
    ├── import-vuln-bundle.sh
    └── prepare-devsecops-monitoring-reanalysis.sh
```

`Jenkinsfile.monitoring.generalist` is the only scheduler. Do not add cron
entries or systemd timers for individual monitoring scripts because parallel
imports and reanalysis runs would break execution traceability.

`/opt/devsecops-lab/bin` is not a source-of-truth location. Deploy the platform
repository under `/opt/devsecops-lab/platform/devsecops_platform` and execute
the versioned scripts from there.

`build-vuln-bundle.sh` downloads official NVD JSON 2.0 feeds on the frontier,
verifies every published feed checksum and creates a signed retrieval index.
Before importing, configure `VULN_BUNDLE_SIGNING_FINGERPRINT` on the isolated
host with the exact fingerprint of the trusted frontier signing key. The
importer requires the detached bundle checksum and the internal GPG signature.
