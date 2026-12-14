"""Read-only independent-head verification. This never activates any index."""
from dataclasses import asdict
from typing import Protocol

from .continuity_consol03 import Generation
from .generation_authority_consol04 import OneUseChallenge, check_generation


class HeadTransport(Protocol):
    """Trusted broker may authenticate the head operation, never by this client."""

    def __call__(self, *, tenant: str, challenge: str, deadline: float) -> dict: ...


class GenerationNotVerified(PermissionError):
    """No decision may be made using an unverified or inconsistent remote head."""


def verify_current_generation(
    expected: Generation, pinned_issuer: bytes, fetch_head: HeadTransport, *, ttl: int = 3
) -> Generation:
    """Return the exact expected signed head or refuse, without fallback.

    Each call generates a fresh one-use monotonic challenge. The transport must
    enforce the supplied monotonic deadline and bound decoding before returning.
    This is a point-in-time read, not a lease or authorization to activate; the
    authoritative head can change immediately afterwards.
    """
    try:
        if type(expected) is not Generation or type(pinned_issuer) is not bytes or len(pinned_issuer) != 32:
            raise ValueError
        desired = check_generation(asdict(expected))
        challenge = OneUseChallenge(ttl)
        reply = fetch_head(tenant=expected.tenant, challenge=challenge.nonce, deadline=challenge.deadline)
        verified = challenge.consume(reply, pinned_issuer, expected.tenant)
        if verified["head"] != desired:
            raise ValueError
        return expected
    except Exception:
        # Do not surface signed payloads, underlying paths, or transport details.
        raise GenerationNotVerified("independent generation not verified") from None
