"""Public runtime group observation contracts and isolated TLS 1.3 acceptance."""
import ssl,socket,threading,unittest
from qryptpath.msp_tls_discovery import negotiated_metadata,observe

class GroupTests(unittest.TestCase):
    def test_old_runtime_unknown(self):
        r=negotiated_metadata(object(),'TLSv1.3')
        self.assertEqual(r,dict(negotiated_key_exchange='not-observed',server_handshake_signature='not-observed',key_exchange_classification='unknown'))
    def test_hybrid_and_classical(self):
        class TLS:
            def group(self):return self.value
            def server_sigalg(self):return 'rsa_pss_rsae_sha256'
        t=TLS()
        for name,category in [('X25519MLKEM768','hybrid-pqc-group-observed'),('X25519','classical-group-observed'),('x25519','classical-group-observed'),('x25519mlkem768','hybrid-pqc-group-observed'),('X25519MLKEM768-future','unknown'),('FutureGroup','unknown')]:
            t.value=name
            r=negotiated_metadata(t,'TLSv1.3')
            self.assertEqual(r['key_exchange_classification'],category)
            self.assertEqual(r['server_handshake_signature'],'rsa_pss_rsae_sha256')
        t.value='x25519mlkem768'
        self.assertEqual(negotiated_metadata(t,'TLSv1.3')['negotiated_key_exchange'],'X25519MLKEM768')
        t.value='x25519'
        self.assertEqual(negotiated_metadata(t,'TLSv1.3')['negotiated_key_exchange'],'X25519')
        t.value='X25519MLKEM768'
        self.assertEqual(negotiated_metadata(t,'TLSv1.2')['key_exchange_classification'],'unknown')
    def test_missing_invalid_and_refused(self):
        class TLS:
            def group(self):return 'X25519\nmalformed'
            def server_sigalg(self):raise NotImplementedError
        self.assertEqual(negotiated_metadata(TLS(),'TLSv1.3'),negotiated_metadata(object(),'TLSv1.3'))

def live(cert,key):
    assert callable(getattr(ssl.SSLSocket,'group',None))
    assert callable(getattr(ssl.SSLSocket,'server_sigalg',None))
    assert callable(getattr(ssl.SSLContext,'set_groups',None))
    for group,classification in [('X25519','classical-group-observed'),('X25519MLKEM768','hybrid-pqc-group-observed')]:
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(cert,key);ctx.set_groups(group)
        # Isolate the initial handshake: no post-handshake session tickets.
        # Windows can reset a socket closed with unread ticket records.
        ctx.num_tickets=0
        result=[]
        with socket.socket() as listener:
            listener.bind(('127.0.0.1',0));listener.listen(1);listener.settimeout(6)
            def serve():
                try:
                    conn,_=listener.accept()
                    with conn:
                        conn.settimeout(5)
                        with ctx.wrap_socket(conn,server_side=True) as tls:
                            result.append((tls.group(),tls.recv(1)))
                except Exception as exc:result.append(type(exc).__name__)
            thread=threading.Thread(target=serve,daemon=True);thread.start()
            try:r=observe('127.0.0.1',listener.getsockname()[1],authorized=True,cafile=cert)
            finally:thread.join(8)
            assert not thread.is_alive() and len(result)==1 and isinstance(result[0],tuple),result
            actual,payload=result[0]
            assert isinstance(actual,str) and actual.lower()==group.lower() and payload==b'',result
            print('TLS_SERVER_GROUP_RAW '+actual,flush=True)
            assert r['protocol']=='TLSv1.3' and r['negotiated_key_exchange']==group,r
            assert r['key_exchange_classification']==classification and r['server_handshake_signature']!='not-observed'
            assert r['pqc_status']=='unknown' and r['certificate_signature_algorithm']=='not-observed' and r['migration_authorized'] is False
            print('TLS_GROUP_OK group='+group+' signature='+r['server_handshake_signature']+' application_payload_bytes=0 pqc_assurance=unknown')
if __name__=='__main__':unittest.main()
