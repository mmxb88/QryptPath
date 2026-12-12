"""Pure decision oracle: not an installer, trust verifier, or file operation."""
from dataclasses import dataclass, replace
import re

HEX = re.compile(r"[0-9a-f]{64}\Z")


@dataclass(frozen=True)
class Snapshot:
    # The snapshot must be read again under the same exclusive lease before publication.
    epoch: int
    active_digest: str
    current_rank: int
    security_floor: int
    data_schema: int
    data_boundary_digest: str
    schedule_epoch: int


@dataclass(frozen=True)
class VerifiedRelease:
    digest: str
    rank: int
    schemas: tuple[int, ...]
    trusted_pin: bool
    tree_verified: bool
    distribution_authorized: bool


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    mode: str
    observed: Snapshot | None = None
    proposed: Snapshot | None = None


def hex64(value):
    return type(value) is str and HEX.fullmatch(value) is not None


def number(value):
    return type(value) is int and 0 <= value < (1 << 63) - 1


def plan(mode, observed, target, *, quiescent, isolated_stage):
    def no(reason):
        return Decision(False, reason, mode)
    if mode not in ("repair", "rollback") or type(observed) is not Snapshot or type(target) is not VerifiedRelease:
        return no("INVALID_METADATA")
    numbers = (observed.epoch, observed.current_rank, observed.security_floor,
               observed.data_schema, observed.schedule_epoch, target.rank)
    if not all(map(number, numbers)) or any(not hex64(x) for x in (
            observed.active_digest, observed.data_boundary_digest, target.digest)):
        return no("INVALID_METADATA")
    if type(target.schemas) is not tuple or not target.schemas or not all(map(number, target.schemas)):
        return no("INVALID_METADATA")
    if quiescent is not True or isolated_stage is not True:
        return no("NOT_QUIESCENT_OR_STAGE_UNSAFE")
    if any(x is not True for x in (target.trusted_pin, target.tree_verified, target.distribution_authorized)):
        return no("TARGET_NOT_VERIFIED")
    if observed.current_rank < observed.security_floor or target.rank < observed.security_floor:
        return no("SECURITY_FLOOR")
    if observed.data_schema not in target.schemas:
        return no("DATA_SCHEMA_INCOMPATIBLE")
    if mode == "repair" and (target.rank != observed.current_rank or target.digest != observed.active_digest):
        return no("NOT_EXACT_REPAIR")
    if mode == "rollback" and (target.rank >= observed.current_rank or target.digest == observed.active_digest):
        return no("NOT_OLDER_DISTINCT_RELEASE")
    proposed = replace(observed, epoch=observed.epoch + 1,
                       active_digest=target.digest, current_rank=target.rank)
    return Decision(True, "SWITCH_APPLICATION_ONLY", mode, observed, proposed)


def confirm(plan, reread, *, quiescent, staged_digest, verified_lease, durable_outcome_known):
    """Returns a verdict only. Does not publish, copy or delete anything."""
    if type(plan) is not Decision or plan.allowed is not True:
        return "DENIED"
    if durable_outcome_known is not True:
        return "RECOVER_MANUALLY_DO_NOT_RETRY"
    if verified_lease is not True or quiescent is not True:
        return "LOST_EXCLUSIVITY"
    if reread != plan.observed or staged_digest != plan.proposed.active_digest:
        return "STALE_OR_CHANGED"
    return "READY_TO_SWITCH_APPLICATION_ONLY"
