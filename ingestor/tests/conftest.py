from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures" / "results_min"


@pytest.fixture()
def fixtures_dir() -> Path:
    return FIXTURES_DIR
