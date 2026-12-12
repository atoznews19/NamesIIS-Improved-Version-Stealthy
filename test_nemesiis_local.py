#!/usr/bin/env python3
"""Local sanity checks for PoC-NemesIIS.py (no external target).

Runs entirely against a throwaway local server that deliberately ignores
`Connection: close`. Use it to verify the client-side behavior of the PoC:
response framing and dechunking, TLS verification flags, URL segment
encoding, marker generation, the inline-quote guard, and the bind-shell
script structure.

Usage:
    python3 test_nemesiis_local.py

Requirements: Python 3.8+, openssl on PATH (for the throwaway self-signed
TLS test). PoC-NemesIIS.py must sit in the same directory as this file.
Exit code 0 means all checks passed.
"""

import importlib.util
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

POC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "PoC-NemesIIS.py")

spec = importlib.util.spec_from_file_location("poc_nemesiis", POC)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

failures = []


def check(name, condition, detail=""):
    print("[%s] %s %s" % ("PASS" if condition else "FAIL", name, detail))
    if not condition:
        failures.append(name)


# ---------------------------------------------------------------- unit checks

n1, n2 = mod.nonce(), mod.nonce()
check("nonce(): 8 lowercase hex chars", len(n1) == 8 and all(c in "0123456789abcdef" for c in n1), n1)
check("nonce(): unpredictable", n1 != n2)

t = mod.token(12)
check("token(): ascii letters only", len(t) == 12 and t.isalpha(), t)

check("encode_segment: URL-special characters percent-encoded",
      mod.encode_segment("a b?c&d=e%f+g;h#i") == "a%20b%3Fc%26d%3De%25f%2Bg%3Bh%23i",
      mod.encode_segment("a b?c&d=e%f+g;h#i"))
check("encode_segment: backslash untouched, slash still %2F (unchanged behavior)",
      mod.encode_segment("x/y\\z") == "x%2Fy\\z", mod.encode_segment("x/y\\z"))
check("encode_segment: VB delimiters encoded as before",
      mod.encode_segment(mod.LQ + mod.RQ + mod.LS) == "%E2%80%9C%E2%80%9D%E2%80%A8")

try:
    mod.vb_payload("inline", command='echo "x"')
    check("vb_payload: inline quotes raise ValueError", False)
except ValueError as error:
    check("vb_payload: inline quotes raise ValueError", True, str(error))

check("dechunk: valid framing", mod.dechunk(b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n") == b"Wikipedia")
check("dechunk: empty terminal chunk", mod.dechunk(b"0\r\n\r\n") == b"")
for raw, why in ((b"ZZ\r\nbroken\r\n0\r\n\r\n", "invalid chunk size"),
                 (b"5\r\nab", "truncated chunk body")):
    try:
        mod.dechunk(raw)
        check("dechunk raises ParseError on %s" % why, False)
    except mod.ParseError as error:
        check("dechunk raises ParseError on %s" % why, True, str(error))

check("BIND_SCRIPT: polls the listener (expiry can fire)",
      "if(-not $l.Pending()){ Start-Sleep -Milliseconds 500; continue }" in mod.BIND_SCRIPT)
check("BIND_SCRIPT: 32-hex output marker regex",
      "[0-9a-f]{32}" in mod.BIND_SCRIPT and "[0-9a-f]{8}" not in mod.BIND_SCRIPT)
check("BIND_SCRIPT: 60-minute expiry kept", "AddMinutes(60)" in mod.BIND_SCRIPT)

check("csharp_parent_count: formula unchanged (comment-only fix)",
      mod.csharp_parent_count(mod.CSHARP_KNOWN_PAGES["wsdl64"], 8) == 8 + 6 + 2)
check("attempt: explicit winsxs/command parameters",
      mod.attempt.__code__.co_argcount == 10)

# ---------------------------------------------------- local throwaway server


class LocalServer:
    """Serves canned responses and keeps connections open (ignores close)."""

    RESPONSES = {
        "/cl": (b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n"
                b"hello-content-length"),
        "/chunked": (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                     b"5\r\nhello\r\n6\r\n chunk\r\n0\r\n\r\n"),
        "/bad": (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                 b"ZZ\r\nbroken\r\n0\r\n\r\n"),
    }

    def __init__(self, tls_certkey=None):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.tls = None
        if tls_certkey:
            self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.tls.load_cert_chain(*tls_certkey)
        self.stop_flag = False
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _handle(self, conn):
        try:
            if self.tls:
                conn = self.tls.wrap_socket(conn, server_side=True)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(65536)
                if not chunk:
                    return
                data += chunk
            path = data.split(b" ", 2)[1].decode("latin-1")
            conn.sendall(self.RESPONSES.get(path.split("?")[0],
                                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"))
            time.sleep(3)   # deliberately ignore Connection: close
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _loop(self):
        while not self.stop_flag:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def stop(self):
        self.stop_flag = True
        self.sock.close()


server = LocalServer()
host_header = "127.0.0.1:%d" % server.port

# content-length framing: must return before the 3 s server hold
sink = []
start = time.time()
data = mod.send_request("http", "127.0.0.1", server.port, host_header, "/cl",
                        [], 10.0, False, request_sink=sink)
elapsed = time.time() - start
status, headers, body = mod.parse_response(data)
check("content-length: prompt return despite kept-alive server", elapsed < 2.0,
      "%.2fs" % elapsed)
check("content-length: status/body parsed exactly",
      status == 200 and body == b"hello-content-length" and headers.get("content-length") == "20")
check("request_sink: raw request captured with identity encoding",
      sink and sink[0].startswith(b"GET /cl HTTP/1.1\r\n") and b"Accept-Encoding: identity\r\n" in sink[0])

# chunked framing: must stop at the terminal chunk
start = time.time()
data = mod.send_request("http", "127.0.0.1", server.port, host_header, "/chunked",
                        [], 10.0, False)
elapsed = time.time() - start
status, headers, body = mod.parse_response(data)
check("chunked: prompt return and correct dechunk",
      elapsed < 2.0 and status == 200 and body == b"hello chunk", "%.2fs %r" % (elapsed, body))

# malformed chunked: parse_response must not raise and must not fake a sentinel
data = mod.send_request("http", "127.0.0.1", server.port, host_header, "/bad",
                        [], 10.0, False)
status, headers, body = mod.parse_response(data)
check("malformed chunked: reported, empty body, no false sentinel",
      status == 200 and body == b"")

server.stop()

# TLS: self-signed cert; verify=False must connect (flag order), verify=True
# must reject the untrusted certificate.
workdir = tempfile.mkdtemp(prefix="nemesiis-tls-")
try:
    cert = os.path.join(workdir, "cert.pem")
    key = os.path.join(workdir, "key.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", key, "-out", cert, "-days", "2",
                    "-subj", "/CN=127.0.0.1"], check=True, capture_output=True)
    tls_server = LocalServer(tls_certkey=(cert, key))

    data = mod.send_request("https", "127.0.0.1", tls_server.port,
                            "127.0.0.1:%d" % tls_server.port, "/cl", [], 10.0, False)
    status, headers, body = mod.parse_response(data)
    check("https verify=False: connect and parse (check_hostname disabled first)",
          status == 200 and body == b"hello-content-length")

    try:
        mod.send_request("https", "127.0.0.1", tls_server.port,
                         "127.0.0.1:%d" % tls_server.port, "/cl", [], 10.0, True)
        check("https verify=True: untrusted certificate rejected", False)
    except ssl.SSLCertVerificationError:
        check("https verify=True: untrusted certificate rejected", True)

    tls_server.stop()
finally:
    shutil.rmtree(workdir, ignore_errors=True)

print()
if failures:
    print("RESULT: %d check(s) FAILED: %s" % (len(failures), ", ".join(failures)))
    sys.exit(1)
print("RESULT: all checks passed")
