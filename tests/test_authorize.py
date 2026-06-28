"""Tests for @authorize() decorator and identity verification."""

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from fastapi_x402 import (
    IdentityResult,
    IdentityVerifier,
    StructuralVerifier,
    authorize,
    init_x402,
    pay,
)
from fastapi_x402.authorize import (
    _authorized_funcs,
    get_authorize_config,
    requires_authorization,
)
from fastapi_x402.middleware import PaymentMiddleware


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def reset_state():
    """Reset global state between tests."""
    import fastapi_x402.core as core

    core._config = None
    core._payment_required_funcs.clear()
    _authorized_funcs.clear()

    init_x402(
        pay_to="0x1234567890123456789012345678901234567890",
        network="base-sepolia",
        facilitator_url="https://test.facilitator.com",
    )
    yield


@pytest.fixture
def app():
    """Create a test FastAPI app with middleware."""
    app = FastAPI()
    app.add_middleware(PaymentMiddleware)
    return app


@pytest.fixture
def client(app):
    return TestClient(app)


# ---------------------------------------------------------------------------
# Custom verifier for testing
# ---------------------------------------------------------------------------


class RejectAllVerifier(IdentityVerifier):
    """Verifier that always rejects — for testing."""

    async def verify(self, credential: str, request: Request) -> IdentityResult:
        return IdentityResult(valid=False, error="Rejected by policy")


class AcceptAllVerifier(IdentityVerifier):
    """Verifier that always accepts — for testing."""

    async def verify(self, credential: str, request: Request) -> IdentityResult:
        return IdentityResult(valid=True, agent_id=f"agent:{credential}")


class ExplodingVerifier(IdentityVerifier):
    """Verifier that raises an exception — for testing error handling."""

    async def verify(self, credential: str, request: Request) -> IdentityResult:
        raise RuntimeError("verifier internal error")


# ---------------------------------------------------------------------------
# Unit tests: decorator metadata
# ---------------------------------------------------------------------------


def test_authorize_marks_function():
    """@authorize() sets metadata on the decorated function."""

    @authorize()
    def my_func():
        return "ok"

    assert requires_authorization(my_func)
    config = get_authorize_config(my_func)
    assert config is not None
    assert isinstance(config["verifier"], StructuralVerifier)
    assert config["header"] == "X-AGENT-ID"
    assert config["required"] is True


def test_authorize_custom_verifier():
    """@authorize() accepts a custom verifier."""
    v = AcceptAllVerifier()

    @authorize(verifier=v)
    def my_func():
        return "ok"

    config = get_authorize_config(my_func)
    assert config["verifier"] is v


def test_function_without_authorize():
    """Functions without @authorize() are not marked."""

    def plain():
        return "ok"

    assert not requires_authorization(plain)


# ---------------------------------------------------------------------------
# Integration tests: middleware behavior
# ---------------------------------------------------------------------------


def test_missing_header_returns_401(app, client):
    """Missing X-AGENT-ID returns 401 when @authorize() is required."""

    @app.get("/protected")
    @authorize()
    def protected():
        return {"data": "secret"}

    response = client.get("/protected")
    assert response.status_code == 401
    data = response.json()
    assert "Agent identity required" in data["error"]


def test_valid_header_passes(app, client):
    """Valid X-AGENT-ID header passes structural verification."""

    @app.get("/protected")
    @authorize()
    def protected():
        return {"data": "secret"}

    response = client.get("/protected", headers={"X-AGENT-ID": "agent-abc-123"})
    assert response.status_code == 200
    assert response.json() == {"data": "secret"}


def test_empty_header_returns_403(app, client):
    """Empty credential string returns 403 from StructuralVerifier."""

    @app.get("/protected")
    @authorize()
    def protected():
        return {"data": "secret"}

    response = client.get("/protected", headers={"X-AGENT-ID": "   "})
    assert response.status_code == 403
    assert "Identity verification failed" in response.json()["error"]


def test_custom_verifier_reject(app, client):
    """Custom verifier that rejects returns 403."""

    @app.get("/strict")
    @authorize(verifier=RejectAllVerifier())
    def strict():
        return {"data": "secret"}

    response = client.get("/strict", headers={"X-AGENT-ID": "anything"})
    assert response.status_code == 403
    assert "Rejected by policy" in response.json()["detail"]


def test_custom_verifier_accept(app, client):
    """Custom verifier that accepts allows the request through."""

    @app.get("/permissive")
    @authorize(verifier=AcceptAllVerifier())
    def permissive():
        return {"data": "open"}

    response = client.get("/permissive", headers={"X-AGENT-ID": "my-agent"})
    assert response.status_code == 200


def test_optional_authorization(app, client):
    """@authorize(required=False) allows requests without credentials."""

    @app.get("/optional")
    @authorize(required=False)
    def optional():
        return {"data": "anyone"}

    # No header — should still pass
    response = client.get("/optional")
    assert response.status_code == 200


def test_authorize_before_pay(app, client):
    """@authorize() blocks before @pay() is checked (401, not 402)."""

    @app.get("/paid-and-authed")
    @authorize()
    @pay("$0.01")
    def paid_and_authed():
        return {"data": "premium agent content"}

    # No headers at all -> 401 (authorize) not 402 (payment)
    response = client.get("/paid-and-authed")
    assert response.status_code == 401

    # With agent ID but no payment -> 402 (payment required)
    response = client.get(
        "/paid-and-authed", headers={"X-AGENT-ID": "agent-abc-123"}
    )
    assert response.status_code == 402


def test_unprotected_endpoint_unaffected(app, client):
    """Endpoints without decorators are not affected."""

    @app.get("/public")
    def public():
        return {"data": "public"}

    response = client.get("/public")
    assert response.status_code == 200


def test_verifier_exception_returns_403(app, client):
    """A verifier that raises an exception returns 403."""

    @app.get("/boom")
    @authorize(verifier=ExplodingVerifier())
    def boom():
        return {"data": "unreachable"}

    response = client.get("/boom", headers={"X-AGENT-ID": "agent-x"})
    assert response.status_code == 403
    body = response.json()
    assert "Identity verification failed" in body["error"]
    assert "verifier internal error" in body["detail"]


def test_custom_header_name(app, client):
    """Custom header name works."""

    @app.get("/custom")
    @authorize(header="X-MY-AUTH")
    def custom():
        return {"data": "custom"}

    # Wrong header -> 401
    response = client.get("/custom", headers={"X-AGENT-ID": "test"})
    assert response.status_code == 401

    # Correct header -> 200
    response = client.get("/custom", headers={"X-MY-AUTH": "test"})
    assert response.status_code == 200
