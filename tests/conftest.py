"""
Pytest configuration and shared fixtures.
"""
import os
from pathlib import Path

import pytest

# Console text wraps at the terminal width, so that a long temporary path moves the line break.
os.environ["COLUMNS"] = "1000"


def pytest_sessionstart() -> None:
    """Cap the memory of this process if SCANFUSE_TEST_MAX_BYTES is set (Linux, used by mutants.yml)."""
    if limit := os.environ.get("SCANFUSE_TEST_MAX_BYTES"):
        import resource

        resource.setrlimit(resource.RLIMIT_AS, (int(limit), int(limit)))


@pytest.fixture
def fixtures_dir() -> Path:
    return Path(__file__).parent / "fixtures"
