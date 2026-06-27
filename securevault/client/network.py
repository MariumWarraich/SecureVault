"""
network.py — TLS client with certificate pinning.
Class: Conn  (use as context manager)
Methods: send(dict), recv() -> dict, send_raw(bytes), recv_raw(int) -> bytes
"""
import ssl, socket, struct, json, os

SERVER_HOST = "127.0.0.1"
SERVER_PORT = 9443
CERT        = os.path.join(os.path.dirname(__file__), "..", "certs", "server.crt")

def _make_ctx():
    cert = os.path.abspath(CERT)
    if not os.path.exists(cert):
        raise FileNotFoundError(
            f"Certificate not found: {cert}\n"
            "Run:  python server/generate_certs.py  first."
        )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version   = ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(cert)   # pin to our cert only
    ctx.verify_mode    = ssl.CERT_REQUIRED
    ctx.check_hostname = False
    return ctx

class Conn:
    def __init__(self):
        self._s = None

    def connect(self):
        ctx     = _make_ctx()
        raw     = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw.settimeout(30)
        self._s = ctx.wrap_socket(raw, server_hostname="localhost")
        self._s.connect((SERVER_HOST, SERVER_PORT))
        return self

    def close(self):
        if self._s:
            try: self._s.close()
            except: pass
            self._s = None

    def send(self, d: dict):
        raw = json.dumps(d).encode()
        self._s.sendall(struct.pack(">I", len(raw)) + raw)

    def recv(self):
        hdr = self._all(4)
        if not hdr: return None
        raw = self._all(struct.unpack(">I", hdr)[0])
        return json.loads(raw.decode()) if raw else None

    def send_raw(self, data: bytes):
        self._s.sendall(data)

    def recv_raw(self, n: int) -> bytes:
        return self._all(n)

    def _all(self, n):
        buf = b""
        while len(buf) < n:
            c = self._s.recv(n - len(buf))
            if not c: return None
            buf += c
        return buf

    def __enter__(self):
        return self.connect()

    def __exit__(self, *_):
        self.close()
