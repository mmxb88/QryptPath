"""Read-only encrypted index view adapter; caller owns real session authentication."""
from .desktop_review_04 import Grant, KINDS, ROLES, SHA
from .quality_cipher_index_04 import EncryptedQualityIndex
from .quality_index_03 import Q,_decoded

class CipherReviewBackend:
    def __init__(self,index,current_grant):
        if type(index) is not EncryptedQualityIndex or not callable(current_grant):
            raise PermissionError("trusted encrypted index required")
        self.index=index
        self.current_grant=current_grant

    def encrypted(self):
        return self.index.db is not None and self.index.cipher_version.startswith("4.")

    def scope(self):
        grant=self.current_grant()
        if (type(grant) is not Grant or grant.tenant!=self.index.tenant
            or grant.role not in ROLES or not grant.revision or not self.encrypted()):
            raise PermissionError("encrypted review is unavailable")
        return grant

    def _check(self,grant):
        if self.scope()!=grant:
            raise PermissionError("session scope changed")

    def search(self,grant,term,kind,after,limit):
        self._check(grant)
        if (type(term) is not str or not 1<=len(term)<=256 or not term.isprintable()
            or kind not in ("", *KINDS) or type(after) is not int or after<0
            or type(limit) is not int or not 1<=limit<=41):
            raise ValueError("bounded exact-ID search required")
        with self.index.db:
            self.index.db.execute("BEGIN")
            if SHA.fullmatch(term):
                found=self.index.related_certificate(term,limit=limit,after=after) if not kind else [
                    _decoded(r) for r in self.index.db.execute(Q+"WHERE fingerprint=? AND kind=? AND oid>? ORDER BY oid LIMIT ?",
                                                               (term,kind,after,limit))]
                # SHA lookup also covers an exact non-certificate identity (e.g. SSH public key).
                if kind and kind not in ("certificate","pki","tls","tls-lab-report"):
                    found=self.index.find(kind,term,limit=limit,after=after)
                elif not kind:
                    found += [_decoded(r) for g in KINDS if g not in ("certificate","pki","tls","tls-lab-report") for r in
                              self.index.db.execute(Q+"WHERE kind=? AND identity=? AND oid>? ORDER BY oid LIMIT ?",
                                                    (g,term,after,limit))]
            else:
                found=[r for k in ((kind,) if kind else KINDS) for r in self.index.find(k,term,after=after,limit=limit)]
            result=sorted(found,key=lambda row:row["oid"])[:limit]
        self._check(grant)
        # UI does not need source manifests, payload, aliases or extra detail.
        return [{k:r[k] for k in ("oid","identity","kind","fingerprint")} for r in result]

    def decisions(self,grant,fingerprint,as_of,*,fleet=None,machine=None,service=None):
        self._check(grant)
        if fleet is None and machine is None and service is None:
            report=self.index.certificate_decisions(fingerprint,as_of=as_of)
        else:
            report=self.index.certificate_decisions(fingerprint,as_of=as_of,fleet=fleet,
                                                    machine=machine,service=service)
        self._check(grant)
        return report

    def verify_digest(self,grant,digest):
        self._check(grant)
        self.index.source_bytes(digest,authorized=True)
        self._check(grant)
        return True
