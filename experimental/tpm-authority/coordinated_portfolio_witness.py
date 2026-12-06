"""R10.5c in-process synthetic single-scope adapter.
No independent transport, UID isolation, or application recovery claim.
Only the coordinated authority may write its checkpoint stores.
"""
from coordinated_freshness import CoordinatedAuthority
from external_freshness import Checkpoint
from pq_freshness import Challenge, respond
from qryptpath.msp_root_replay_witness import ReplayWitness, _receipt

class CoordinatedPortfolioWitness(ReplayWitness):
    def __init__(self, authority, private_path, pinned_public):
        if type(authority) is not CoordinatedAuthority:
            raise ValueError('dedicated coordinated authority required')
        self.authority=authority
        self.scope=authority.store.identity
        self.private_path=private_path
        self.public=pinned_public

    def enroll(self, scope, digest):
        raise PermissionError('explicit offline provisioning only')

    def read(self, scope):
        if scope!=self.scope:
            raise PermissionError('wrong scope')
        observed=self.authority.read_latest(scope)
        challenge=Challenge(self.public,observed)
        reply=respond(self.private_path,self.public,challenge.nonce,scope,self.authority.read_latest)
        verified=challenge.verify(reply)
        return verified.sequence,verified.history_digest

    def advance(self, scope, expected, digest):
        if scope!=self.scope:
            raise PermissionError('wrong scope')
        n,d=_receipt(expected)
        prior=Checkpoint(scope,n,d)
        target=Checkpoint(scope,n+1,digest)
        if self.read(scope)!=expected:
            raise PermissionError('signed predecessor mismatch')
        if self.authority.advance(prior,target)!=target:
            raise PermissionError('uncertain authority commit')
        result=self.read(scope)
        if result!=(target.sequence,target.history_digest):
            raise PermissionError('signed successor mismatch')
        return result
