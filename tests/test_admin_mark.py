"""Admin routes accept only tokens whose metadata carries the admin mark."""

import os
from unittest.mock import patch

import pytest
from deadrop.api import app
from deadrop.auth_provider import AuthResult
from fastapi.testclient import TestClient


@pytest.mark.parametrize(
    "metadata, status",
    [
        ({"deaddrop_admin": True}, 200),
        ({}, 403),
        (None, 403),
        ({"deaddrop_admin": False}, 403),
        ({"deaddrop_admin": "true"}, 403),
        ({"role": "admin"}, 403),
    ],
)
def test_valid_token_needs_the_admin_mark(metadata, status):
    client = TestClient(app)
    result = AuthResult(valid=True, key_id="key_1", name="k", metadata=metadata)
    with (
        patch.dict(os.environ, {"HEARE_AUTH_URL": "https://auth.example.com"}),
        patch("deadrop.heare_auth.verify_bearer_token", return_value=result),
    ):
        for path in ("/admin/namespaces", "/metrics"):
            assert client.get(path, headers={"Authorization": "Bearer t"}).status_code == status
