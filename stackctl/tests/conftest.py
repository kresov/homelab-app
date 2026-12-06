import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

import app as app_module


@pytest.fixture
def client():
    return app_module.app.test_client()
