"""Agent identity authorization for FastAPI x402.

Provides the @authorize() decorator for verifying agent identity before
payment processing. Works with pluggable identity verifiers.

Usage:
    @authorize()                         # structural check (header present + well-formed)
    @authorize(verifier=my_verifier)     # custom verifier
    @pay("$0.01")
    @app.get("/endpoint")
    def endpoint():
        ...
"""

import asyncio
import functools
from abc import ABC, abstractmethod
from typing import Any, Callable, Dict, Optional

from fastapi import Request


# ---------------------------------------------------------------------------
# Pluggable verifier interface
# ---------------------------------------------------------------------------


class IdentityVerifier(ABC):
    """Abstract base class for agent identity verification.

    Implement this interface to plug in any identity system
    (e.g., ZKP proofs, JWT tokens, API keys, DID documents).
    """

    @abstractmethod
    async def verify(self, credential: str, request: Request) -> "IdentityResult":
        """Verify an agent identity credential.

        Args:
            credential: The raw credential string from the X-AGENT-ID header.
            request: The incoming FastAPI request (for context like path, method).

        Returns:
            IdentityResult with verification outcome.
        """
        ...


class IdentityResult:
    """Result of identity verification."""

    def __init__(
        self,
        valid: bool,
        agent_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
        error: Optional[str] = None,
    ):
        self.valid = valid
        self.agent_id = agent_id
        self.metadata = metadata or {}
        self.error = error

    def __repr__(self) -> str:
        return f"IdentityResult(valid={self.valid}, agent_id={self.agent_id})"


# ---------------------------------------------------------------------------
# Built-in verifiers
# ---------------------------------------------------------------------------


class StructuralVerifier(IdentityVerifier):
    """Default verifier that checks credential structure only.

    Validates that the X-AGENT-ID header is present and non-empty.
    Does NOT perform cryptographic verification — use a real verifier
    (e.g., DID, JWT, etc.) in production.
    """

    async def verify(self, credential: str, request: Request) -> IdentityResult:
        if not credential or not credential.strip():
            return IdentityResult(valid=False, error="Empty credential")
        return IdentityResult(valid=True, agent_id=credential.strip())


# Default header name for agent identity credentials
AGENT_ID_HEADER = "X-AGENT-ID"

# Global registry: function name -> authorize config.
# NOTE: keyed by func.__name__, so two endpoints with the same function name
# (e.g., both called "endpoint") will collide. Use distinct names or rely on
# the per-function attribute (_x402_authorize_config) instead.
_authorized_funcs: Dict[str, Dict[str, Any]] = {}


# ---------------------------------------------------------------------------
# @authorize() decorator
# ---------------------------------------------------------------------------


def authorize(
    verifier: Optional[IdentityVerifier] = None,
    header: str = AGENT_ID_HEADER,
    required: bool = True,
) -> Callable:
    """Decorator to require agent identity verification on an endpoint.

    Works as a companion to @pay() — identity is checked before payment.

    Args:
        verifier: IdentityVerifier implementation. Defaults to StructuralVerifier.
        header: HTTP header containing the agent credential (default: X-AGENT-ID).
        required: If True (default), missing credentials return 401.
                  If False, missing credentials are allowed (identity is optional).

    Example:
        @authorize()
        @pay("$0.01")
        @app.get("/agent-endpoint")
        def agent_endpoint():
            return {"data": "verified agent content"}
    """
    if verifier is None:
        verifier = StructuralVerifier()

    def decorator(func: Callable) -> Callable:
        func_name = func.__name__

        _authorized_funcs[func_name] = {
            "verifier": verifier,
            "header": header,
            "required": required,
        }

        @functools.wraps(func)
        async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
            if asyncio.iscoroutinefunction(func):
                return await func(*args, **kwargs)
            return func(*args, **kwargs)

        @functools.wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            return func(*args, **kwargs)

        wrapper = async_wrapper if asyncio.iscoroutinefunction(func) else sync_wrapper

        # Mark the function as requiring authorization
        wrapper._x402_authorize_required = True  # type: ignore[attr-defined]
        wrapper._x402_authorize_config = {  # type: ignore[attr-defined]
            "verifier": verifier,
            "header": header,
            "required": required,
        }

        return wrapper

    return decorator


# ---------------------------------------------------------------------------
# Lookup helpers (mirror core.py pattern)
# ---------------------------------------------------------------------------


def requires_authorization(func: Callable) -> bool:
    """Check if a function requires agent identity verification."""
    return getattr(func, "_x402_authorize_required", False)


def get_authorize_config(func: Callable) -> Optional[Dict[str, Any]]:
    """Get authorization config from a decorated function."""
    return getattr(func, "_x402_authorize_config", None)


def requires_authorization_by_name(func_name: str) -> bool:
    """Check if a function requires authorization by name."""
    return func_name in _authorized_funcs


def get_authorize_config_by_name(func_name: str) -> Optional[Dict[str, Any]]:
    """Get authorization config by function name."""
    return _authorized_funcs.get(func_name)
