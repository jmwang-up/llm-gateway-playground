import pytest

from app.core.auth import APIKeyAuthenticator
from app.core.config import Settings
from app.core.errors import GatewayError
from app.main import create_app


def test_authenticator_returns_named_identity():
    authenticator = APIKeyAuthenticator({"secret-a": "frontend"})

    assert authenticator.authenticate("secret-a").name == "frontend"


@pytest.mark.parametrize("raw_key", [None, "wrong"])
def test_authenticator_rejects_missing_and_invalid_keys(raw_key):
    authenticator = APIKeyAuthenticator({"secret-a": "frontend"})

    with pytest.raises(GatewayError) as error:
        authenticator.authenticate(raw_key)

    assert error.value.code == "invalid_api_key"
    assert error.value.status_code == 401
    assert error.value.retryable is False


def test_openapi_exposes_x_api_key_authorization():
    app = create_app(Settings(client_api_keys="frontend:key-a"))

    schema = app.openapi()

    security_scheme = schema["components"]["securitySchemes"]["APIKeyHeader"]
    assert security_scheme == {
        "type": "apiKey",
        "in": "header",
        "name": "X-API-Key",
    }
    assert {"APIKeyHeader": []} in schema["paths"]["/chat"]["post"]["security"]
