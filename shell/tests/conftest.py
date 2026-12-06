import pytest

from homelab_shell import create_app


@pytest.fixture
def client():
    return create_app({"TESTING": True}).test_client()
