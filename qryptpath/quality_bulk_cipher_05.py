"""Opt-in lab ingest path; preserve exact SQLCipher and durability configuration."""
from hashlib import sha256
import zlib
from .offline_observation_register import encode
from .quality_index_03 import _entity
from .quality_cipher_index_04 import EncryptedQualityIndex

class BulkEncryptedQualityIndex05(EncryptedQualityIndex):
    """Use bound bulk statements rather than RETURNING/fetchone per observation."""
    def _ingest(self,fleet,machine,raw,rows):
        digest=sha256(raw).hexdigest()
        db=self.db
        if db.execute("SELECT 1 FROM imported WHERE fleet=? AND machine=? AND digest=?",
                      (fleet,machine,digest)).fetchone():
            return 0
        db.execute("INSERT OR IGNORE INTO source VALUES (?,?,?)",(digest,zlib.compress(raw,3),len(raw)))
        db.execute("INSERT INTO imported VALUES (?,?,?)",(fleet,machine,digest))
        values=[]
        for row in rows:
            kind,ident,detail=row["kind"],row["identity"],row["detail"]
            values.append((fleet,machine,kind,ident,_entity(row),
                           ident.rsplit(":",1)[1] if kind=="mapping" else None,encode(detail).decode("ascii")))
        before=db.total_changes
        db.executemany("""INSERT INTO observation(fleet,machine,kind,identity,fingerprint,libname,detail)
            VALUES(?,?,?,?,?,?,?) ON CONFLICT(fleet,machine,kind,identity,detail) DO NOTHING""",values)
        added=db.total_changes-before
        db.executemany("""INSERT OR IGNORE INTO provenance(oid,digest)
            SELECT oid,? FROM observation WHERE fleet=? AND machine=? AND kind=? AND identity=? AND detail=?""",
                       ((digest,f,m,k,i,d) for (f,m,k,i,_,_,d) in values))
        return added
