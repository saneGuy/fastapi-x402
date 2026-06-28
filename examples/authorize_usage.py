"""
Agent Identity Verification Example

Shows how @authorize() works as a companion to @pay():
  1. @authorize() verifies the caller's identity (401/403 on failure)
  2. @pay() handles payment (402 on failure)
  3. The endpoint runs only after both checks pass

Identity verification is pluggable. This example shows:
  - StructuralVerifier (default): checks that X-AGENT-ID header is present
  - Custom verifier: any class implementing IdentityVerifier
"""

from fastapi import FastAPI, Request

from fastapi_x402 import (
    IdentityResult,
    IdentityVerifier,
    PaymentMiddleware,
    StructuralVerifier,
    authorize,
    init_x402,
    pay,
)

app = FastAPI(title="Authorized Paid API")

# Initialize x402
init_x402(
    pay_to="0x9ecae3f1abfce10971353FD21bD8B4785473fD18",
    network="base-sepolia",
    facilitator_url="https://x402.org/facilitator",
)

app.add_middleware(PaymentMiddleware)


# ---------------------------------------------------------------------------
# Example 1: Structural verification (default)
# ---------------------------------------------------------------------------

@app.get("/agent/data")
@authorize()                     # Step 1: verify agent identity
@pay("$0.01")                    # Step 2: verify payment
async def agent_data():
    """Only verified, paying agents can access this."""
    return {"data": "premium agent content"}


# ---------------------------------------------------------------------------
# Example 2: Custom verifier (e.g., allowlist)
# ---------------------------------------------------------------------------

class AllowlistVerifier(IdentityVerifier):
    """Accept only agents on an allowlist."""

    def __init__(self, allowed: list[str]):
        self.allowed = set(allowed)

    async def verify(self, credential: str, request: Request) -> IdentityResult:
        if credential in self.allowed:
            return IdentityResult(valid=True, agent_id=credential)
        return IdentityResult(valid=False, error="Agent not on allowlist")


trusted_agents = AllowlistVerifier(["agent-001", "agent-002", "agent-003"])


@app.get("/trusted/data")
@authorize(verifier=trusted_agents)
@pay("$0.05")
async def trusted_data():
    """Only allowlisted agents with valid payment."""
    return {"data": "trusted-only content"}


# ---------------------------------------------------------------------------
# Example 3: Optional identity (discount for identified agents)
# ---------------------------------------------------------------------------

@app.get("/open/data")
@authorize(required=False)       # Identity optional
@pay("$0.01")
async def open_data():
    """Anyone can pay, but identified agents get logged."""
    return {"data": "open content"}


# ---------------------------------------------------------------------------
# Example 4: Plugging in a production verifier
#
# JWT verifier (e.g., Auth0 / Okta):
#   from my_auth import JwtVerifier
#   @authorize(verifier=JwtVerifier(issuer="https://my-idp.example.com"))
#
# DID document verifier:
#   from my_auth import DidVerifier
#   @authorize(verifier=DidVerifier(method="did:web"))
#
# ZKP verifier:
#   from my_auth import ZkpVerifier
#   @authorize(verifier=ZkpVerifier(circuit="identity-v1"))
#
# Any class implementing IdentityVerifier works — just implement verify().
# ---------------------------------------------------------------------------


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8000)
    # Test:
    #   curl http://127.0.0.1:8000/agent/data
    #     -> 401 (missing X-AGENT-ID)
    #   curl -H "X-AGENT-ID: my-agent" http://127.0.0.1:8000/agent/data
    #     -> 402 (needs payment)
