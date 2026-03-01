"""Pytest configuration for CLI tests."""

from __future__ import annotations

import sys
from pathlib import Path


# Allow importing modules from the sibling cli/ directory.
CLI_ROOT = Path(__file__).resolve().parents[1]
if str(CLI_ROOT) not in sys.path:
    sys.path.insert(0, str(CLI_ROOT))

