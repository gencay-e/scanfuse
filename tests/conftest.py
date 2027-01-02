"""
Pytest configuration and shared fixtures.
"""
import os
from pathlib import Path

import pytest

# Console text wraps at the terminal width, so that a long temporary path moves the line break.
os.environ["COLUMNS"] = "1000"


@pytest.fixture
def fixtures_dir() -> Path:
    return Path(__file__).parent / "fixtures"
