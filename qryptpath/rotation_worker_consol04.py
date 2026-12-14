"""Desktop-host adapter: the worker owns its Windows SQLCipher connection."""
from dataclasses import dataclass
from queue import SimpleQueue
from threading import Event, Thread

from .desktop_review_04 import Grant
from .desktop_windows_review_05 import WindowsRevocableReview
from .quality_windows_index_05 import WindowsEncryptedQualityIndex
from .windows_rotation_consol04 import stage_windows_generation

@dataclass(frozen=True, repr=False)
class RotationJob:
    events: SimpleQueue
    cancelled: Event
    worker: Thread

    def cancel(self):
        """Request cancellation; never roll back a candidate already published."""
        self.cancelled.set()

def start_rotation(path, wrapped_key, grant, previous, thread_safe_scope, *, consent=False):
    """Start off the caller thread; must receive a live, thread-safe scope source.

    No Tk object, active connection, or unwrapped key crosses the boundary.
    No activation is implied by a completed event.
    """
    if (consent is not True or type(grant) is not Grant or grant.role!="admin"
        or not callable(thread_safe_scope) or thread_safe_scope()!=grant
        or type(wrapped_key) is not bytes or not 1<=len(wrapped_key)<=65536):
        raise PermissionError("explicit admin recovery capability required")
    cancel=Event()
    output=SimpleQueue()

    def live():
        if cancel.is_set() or thread_safe_scope()!=grant:
            raise PermissionError("revoked or cancelled")
        return grant

    def worker():
        published=False
        try:
            live()
            output.put(("progress","opening"))
            with WindowsEncryptedQualityIndex(path,grant.tenant,wrapped_key=wrapped_key,authorized=True) as index:
                review=WindowsRevocableReview(index,live)
                def observe(phase, _candidate):
                    nonlocal published
                    if phase=="before_publication":
                        live()
                        output.put(("progress","verified"))
                    elif phase=="after_publication":
                        published=True
                    else:
                        raise RuntimeError("unrecognized rotation boundary")
                output.put(("progress","preparing"))
                result=stage_windows_generation(review,grant,previous,consent=True,_fault=observe)
                live()
            output.put(("candidate_only",result))
        except PermissionError:
            output.put(("published_but_not_returned" if published else "cancelled_or_revoked",None))
        except Exception:
            # A post-rename error must be reconciled outside this job. No retry.
            output.put(("published_but_not_returned" if published else "failed_or_indeterminate",None))
    t=Thread(target=worker,name="qryptpath-rotation-worker",daemon=False)
    t.start()
    return RotationJob(output,cancel,t)
