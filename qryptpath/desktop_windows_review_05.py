"""Windows lab Desktop review. Identity provider adapter remains a separate admission layer."""
from .desktop_cipher_backend_04 import CipherReviewBackend
from .desktop_review_04 import ReviewModel
from .quality_dashboard_03 import render
from .quality_windows_index_05 import WindowsEncryptedQualityIndex
from .scan_history_ux04 import ScanSummaryReview
from .asset_history_consol04 import AssetHistoryReview

class WindowsRevocableReview(AssetHistoryReview, ScanSummaryReview, CipherReviewBackend):
    """An externally-authenticated scope is checked before and after review operations."""
    def __init__(self, index, current_grant):
        if type(index) is not WindowsEncryptedQualityIndex or not callable(current_grant):
            raise PermissionError("Windows encrypted index and trusted session callback required")
        self.index=index
        self.current_grant=current_grant
        self._revoked=False
        try:
            self._initial=super().scope()
        except Exception:
            self.close()
            raise

    def close(self):
        self._revoked=True
        if self.index.db is not None:
            self.index.close()

    def scope(self):
        try:
            if self._revoked:raise PermissionError("closed review")
            current=super().scope()
            if current!=self._initial:raise PermissionError("session generation changed")
            return current
        except Exception:
            self.close()
            raise PermissionError("encrypted review closed on invalid scope") from None

    def report_preview(self,grant,fingerprint,as_of,*,language,fleet=None,machine=None,service=None):
        self._check(grant)
        view=render(self.decisions(grant,fingerprint,as_of,fleet=fleet,machine=machine,
                                   service=service),language=language)
        self._check(grant)
        return view

def review_model(index,current_grant):
    backend=WindowsRevocableReview(index,current_grant)
    model=ReviewModel(backend,backend.scope)
    return model
