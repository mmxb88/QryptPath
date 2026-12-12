"""Loopback-only laboratory HTTP receiver. Not a production webhook endpoint.

Bind only 127.0.0.1, use a dedicated test signing secret, and a database in
a trusted private directory. No public tunnel, TLS termination, or Stripe
delivery is configured. No event grants access; acknowledgement follows
SQLite commit. This sequential local lab is not a DoS-resistant server.
"""
from http.server import HTTPServer, BaseHTTPRequestHandler
import re
import sqlite3
import time
from .entitlements import token
from .webhook_inbox import MAX_BODY, MAX_HEADER, receive

PATH = "/stripe/test/webhook"
LENGTH = re.compile(r"[0-9]{1,6}", re.ASCII)
SOCKET_TIMEOUT = 2
# Official Stripe CLI forwards JSON with an explicit UTF-8 charset.
JSON_TYPES = {"application/json", "application/json; charset=utf-8", "application/json;charset=utf-8"}

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    def setup(self):
        self.request.settimeout(SOCKET_TIMEOUT)
        super().setup()
    def log_message(self, format, *args):
        pass
    def send_error(self, code, message=None, explain=None):
        self.reply(code)
    def reply(self, code):
        self.close_connection = True
        self.send_response_only(code)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
    def do_POST(self):
        if self.path != PATH:
            self.reply(404)
            return
        if (self.headers.get_all("Transfer-Encoding") or
                self.headers.get_all("Content-Encoding") or
                self.headers.get_all("Expect")):
            self.reply(400)
            return
        lengths = self.headers.get_all("Content-Length", [])
        signatures = self.headers.get_all("Stripe-Signature", [])
        types = self.headers.get_all("Content-Type", [])
        if (len(lengths)!=1 or not LENGTH.fullmatch(lengths[0]) or
                len(signatures)!=1 or not 1<=len(signatures[0])<=MAX_HEADER or
                len(types)!=1 or types[0].strip().lower() not in JSON_TYPES):
            self.reply(400)
            return
        size=int(lengths[0])
        if not 1<=size<=MAX_BODY:
            self.reply(413)
            return
        try:
            raw=self.rfile.read(size)
        except OSError:
            self.reply(408)
            return
        if len(raw)!=size:
            self.reply(400)
            return
        try:
            receive(self.server.database,raw,signatures[0],self.server.secret,
                    account=self.server.account,now=int(self.server.clock()))
        except ValueError:
            self.reply(400)
            return
        except (sqlite3.Error,OSError):
            self.reply(503)
            return
        self.reply(200)

class LocalServer(HTTPServer):
    allow_reuse_address = False
    request_queue_size = 4
    def handle_error(self, request, client_address):
        # Do not dump raw HTTP data or exception messages to logs.
        pass

def create_server(database, *, secret, account, port=0, clock=time.time):
    """Construct but do not start a loopback server; caller owns lifecycle."""
    if (type(secret) is not bytes or not 16<=len(secret)<=256 or
            not token(account) or not account.startswith("acct_") or
            type(port) is not int or not 0<=port<=65535 or not callable(clock)):
        raise ValueError("invalid local receiver configuration")
    server=LocalServer(("127.0.0.1",port),Handler)
    server.database=database
    server.secret=secret
    server.account=account
    server.clock=clock
    return server
