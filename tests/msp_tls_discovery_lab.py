import json
import ssl
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from qryptpath.msp_tls_discovery import validate_endpoint,observe,main

class TLSEndpointTests(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(validate_endpoint('Example.COM',443),('example.com',443))
        self.assertEqual(validate_endpoint('127.0.0.1',8443),('127.0.0.1',8443))
        self.assertEqual(validate_endpoint('::1',443),('::1',443))

    def test_invalid_endpoint(self):
        for host in ('https://example.com','a/b','a b','*.example.com','192.168.0.0/24','a..b','127.1','é.example','-example.com','example.com.',''):
            with self.subTest(host=host),self.assertRaises(ValueError):
                validate_endpoint(host,443)
        for port in (0,65536,True,'443'):
            with self.subTest(port=port),self.assertRaises(ValueError):
                validate_endpoint('example.com',port)

    def test_no_authorization_no_network(self):
        with patch('qryptpath.msp_tls_discovery.socket.create_connection') as connect:
            with self.assertRaises(PermissionError): observe('example.com')
            with self.assertRaises(PermissionError): observe('example.com',authorized=1)
            connect.assert_not_called()

    def test_cli_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'existing.json'
            p.write_text('keep')
            with patch('qryptpath.msp_tls_discovery.observe') as obs:
                self.assertEqual(main(['example.com','--authorized','--output',str(p)]),2)
                obs.assert_not_called()
            self.assertEqual(p.read_text(),'keep')

    def test_failed_connection_no_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'new.json'
            with patch('qryptpath.msp_tls_discovery.socket.create_connection',side_effect=OSError):
                self.assertEqual(main(['example.com','--authorized','--output',str(p)]),2)
            self.assertFalse(p.exists())


class LoopbackTLS:
    def __init__(self,cert,key):
        self.context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version=ssl.TLSVersion.TLSv1_2
        self.context.load_cert_chain(cert,key)
        # The observer sends no application data and closes immediately.
        # Disable TLS 1.3 post-handshake session tickets in this test server
        # to avoid a Windows reset while writing tickets to a closed peer.
        self.context.num_tickets=0
        self.listener=socket.socket()
        self.listener.bind(('127.0.0.1',0))
        self.listener.listen(1)
        self.listener.settimeout(6)
        self.port=self.listener.getsockname()[1]
        self.thread=threading.Thread(target=self.serve,daemon=True)
        self.received=None
        self.handshake_completed=False
        self.error=None

    def serve(self):
        try:
            with self.listener:
                conn,_=self.listener.accept()
                with conn:
                    conn.settimeout(5)
                    with self.context.wrap_socket(conn,server_side=True) as tls:
                        self.handshake_completed=True
                        self.received=tls.recv(1)
        except (OSError,ssl.SSLError) as exc:
            self.error=type(exc).__name__

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self,*args):
        self.thread.join(8)
        self.listener.close()
        if self.thread.is_alive(): raise RuntimeError('loopback server did not stop')


def loopback_acceptance(cert,key):
    with LoopbackTLS(cert,key) as server:
        r=observe('127.0.0.1',server.port,authorized=True,cafile=cert)
    assert server.received==b''
    assert r['handshake_completed'] and r['certificate_hostname_verified']
    assert r['pqc_status']=='unknown' and r['negotiated_key_exchange']=='not-observed'
    assert not r['migration_authorized'] and len(r['certificate_sha256'])==64
    with LoopbackTLS(cert,key) as server:
        try: observe('127.0.0.1',server.port,authorized=True)
        except ssl.SSLCertVerificationError: pass
        else: raise AssertionError('untrusted certificate accepted')
    with LoopbackTLS(cert,key) as server:
        try: observe('localhost',server.port,authorized=True,cafile=cert)
        except ssl.SSLCertVerificationError: pass
        else: raise AssertionError('wrong hostname accepted')
    print('TLS_LOOPBACK_ACCEPTANCE',json.dumps({'protocol':r['protocol'],'cipher':r['cipher_suite'],'pqc':r['pqc_status'],'trusted':True,'untrusted_rejected':True,'hostname_mismatch_rejected':True,'application_payload_bytes':0},sort_keys=True))


if __name__=='__main__': unittest.main()
