from __future__ import annotations

import os
import shutil

import pytest


@pytest.fixture(scope="session")
def node() -> str:
    """Without node the test is skipped, but fails in CI, where a missing node must
    not silently drop the JavaScript checks.
    """
    found = shutil.which("node")
    if found is None:
        if os.environ.get("CI"):
            pytest.fail("node is required in CI but was not found on PATH")
        pytest.skip("node not installed")
    return found
