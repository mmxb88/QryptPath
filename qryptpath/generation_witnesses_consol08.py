"""Read-only dual-head agreement. It grants no activation or recovery authority."""
from dataclasses import dataclass
import hmac
import time

from .continuity_consol03 import Generation
from .generation_review_consol07 import (
    GenerationNotVerified, HeadTransport, verify_current_generation,
)


@dataclass(frozen=True)
class PinnedAuthority:
    """An out-of-band configured authority pin, not a claim of independence."""

    issuer_public_key: bytes
    fetch_head: HeadTransport


def verify_two_current_generations(
    expected: Generation, first: PinnedAuthority, second: PinnedAuthority, *, ttl: int = 3,
) -> Generation:
    """Require two distinct signed attestations of the exact expected head.

    This verifies point-in-time agreement within one shared deadline. It is not
    a distributed snapshot, lease, quorum write, or authorization to activate.
    Transports must enforce deadlines, bound response sizes, and authenticate
    endpoints out of band. Distinct keys do not imply administrative separation.
    """
    try:
        if type(ttl) is not int or not 1 <= ttl <= 10:
            raise ValueError
        if any(type(peer) is not PinnedAuthority
               or type(peer.issuer_public_key) is not bytes
               or len(peer.issuer_public_key) != 32
               or not callable(peer.fetch_head) for peer in (first, second)):
            raise ValueError
        if hmac.compare_digest(first.issuer_public_key, second.issuer_public_key):
            raise ValueError
        expires = time.monotonic() + ttl
        for peer in (first, second):
            def bounded(*, tenant, challenge, deadline):
                limit = min(expires, deadline)
                if time.monotonic() >= limit:
                    raise TimeoutError
                reply = peer.fetch_head(tenant=tenant, challenge=challenge, deadline=limit)
                if time.monotonic() >= limit:
                    raise TimeoutError
                return reply
            verify_current_generation(expected, peer.issuer_public_key, bounded, ttl=ttl)
        if time.monotonic() >= expires:
            raise TimeoutError
        return expected
    except Exception:
        raise GenerationNotVerified("independent generation agreement not verified") from None
