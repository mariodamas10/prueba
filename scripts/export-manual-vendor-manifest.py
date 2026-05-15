#!/usr/bin/env python3
"""Export project manual components as a CycloneDX vendor manifest.

This script is intentionally dependency-free so Jenkins agents can run it with
the standard Python runtime before invoking Grype.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--api-base-url", required=True, help="Base URL, e.g. http://platform:8000/api/v1")
    parser.add_argument("--project-name", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--allow-empty", action="store_true")
    args = parser.parse_args()

    base_url = args.api_base_url.rstrip("/")
    project = quote(args.project_name, safe="")
    url = f"{base_url}/projects/by-name/{project}/manual-components/cyclonedx"
    request = Request(url, headers={"Accept": "application/json"})

    try:
        with urlopen(request, timeout=20) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        if args.allow_empty and exc.code == 404:
            payload = empty_manifest(args.project_name)
        else:
            raise SystemExit(f"Manual component export failed: HTTP {exc.code}") from exc
    except URLError as exc:
        if not args.allow_empty:
            raise SystemExit(f"Manual component export failed: {exc.reason}") from exc
        payload = empty_manifest(args.project_name)

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    print(f"Exported {len(payload.get('components', []))} manual components to {output}")
    return 0


def empty_manifest(project_name: str) -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": {"type": "application", "name": project_name}},
        "components": [],
    }


if __name__ == "__main__":
    raise SystemExit(main())
