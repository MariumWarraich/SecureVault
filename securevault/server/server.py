"""
SecureVault — Server
Security: TLS 1.2+  |  PBKDF2-SHA256 (390k iters)  |  Brute-force lockout
          Encrypted-only storage  |  Audit log  |  3-factor password reset
"""
import ssl, socket, threading, sqlite3, os, json
import hmac, base64, secrets, struct, logging
from datetime import datetime, timedelta
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend

BASE    = os.path.dirname(os.path.abspath(__file__))
ROOT    = os.path.dirname(BASE)
DB_PATH = os.path.join(ROOT, "vault.db")
UP_DIR  = os.path.join(ROOT, "uploads")
CERT    = os.path.join(ROOT, "certs", "server.crt")
SKEY    = os.path.join(ROOT, "certs", "server.key")
os.makedirs(UP_DIR, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.FileHandler(os.path.join(ROOT, "server.log")),
              logging.StreamHandler()]
)
log = logging.getLogger(__name__)
HOST, PORT = "127.0.0.1", 9443

# ── Database ──────────────────────────────────────────────────────────────────
def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id               INTEGER PRIMARY KEY AUTOINCREMENT,
            username         TEXT UNIQUE NOT NULL,
            password_hash    TEXT NOT NULL,
            salt             TEXT NOT NULL,
            email            TEXT NOT NULL,
            security_q       TEXT NOT NULL,
            security_a_hash  TEXT NOT NULL,
            security_a_salt  TEXT NOT NULL,
            created_at       TEXT DEFAULT CURRENT_TIMESTAMP,
            last_login       TEXT,
            failed_attempts  INTEGER DEFAULT 0,
            locked_until     TEXT
        );
        CREATE TABLE IF NOT EXISTS files (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            owner       TEXT NOT NULL,
            filename    TEXT NOT NULL,
            stored_name TEXT NOT NULL,
            file_size   INTEGER DEFAULT 0,
            uploaded_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(owner) REFERENCES users(username)
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            username TEXT NOT NULL,
            expires_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT, action TEXT, detail TEXT,
            ip_address TEXT, timestamp TEXT DEFAULT CURRENT_TIMESTAMP, status TEXT
        );
        CREATE TABLE IF NOT EXISTS reset_tokens (
            token TEXT PRIMARY KEY,
            username TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            used INTEGER DEFAULT 0
        );
    """)
    conn.commit()
    conn.close()
    log.info("DB ready: %s", DB_PATH)

# ── Crypto ────────────────────────────────────────────────────────────────────
def pbkdf2_hash(value, salt=None):
    if salt is None:
        salt = os.urandom(32)
    kdf = PBKDF2HMAC(hashes.SHA256(), 32, salt, 390_000, default_backend())
    h   = base64.b64encode(kdf.derive(value.encode("utf-8"))).decode()
    return h, base64.b64encode(salt).decode()

def verify_hash(value, stored_hash, stored_salt):
    salt = base64.b64decode(stored_salt)
    h, _ = pbkdf2_hash(value, salt)
    return hmac.compare_digest(h, stored_hash)

# ── Sessions ──────────────────────────────────────────────────────────────────
def create_session(username):
    token   = secrets.token_hex(32)
    expires = (datetime.now() + timedelta(hours=2)).isoformat()
    db = sqlite3.connect(DB_PATH)
    db.execute("INSERT INTO sessions VALUES(?,?,?)", (token, username, expires))
    db.commit()
    db.close()
    return token

def validate_session(token):
    if not token:
        return None
    db  = sqlite3.connect(DB_PATH)
    row = db.execute(
        "SELECT username,expires_at FROM sessions WHERE token=?", (token,)
    ).fetchone()
    db.close()
    if not row:
        return None
    if datetime.fromisoformat(row[1]) < datetime.now():
        return None
    return row[0]

# ── Audit ─────────────────────────────────────────────────────────────────────
def audit(user, action, detail, ip, status):
    db = sqlite3.connect(DB_PATH)
    db.execute(
        "INSERT INTO audit_log(username,action,detail,ip_address,status) VALUES(?,?,?,?,?)",
        (user, action, detail, ip, status)
    )
    db.commit()
    db.close()

# ── Wire protocol ─────────────────────────────────────────────────────────────
def send_msg(conn, d):
    raw = json.dumps(d).encode()
    conn.sendall(struct.pack(">I", len(raw)) + raw)

def recv_msg(conn):
    hdr = _all(conn, 4)
    if not hdr:
        return None
    raw = _all(conn, struct.unpack(">I", hdr)[0])
    return json.loads(raw.decode()) if raw else None

def _all(conn, n):
    buf = b""
    while len(buf) < n:
        c = conn.recv(n - len(buf))
        if not c:
            return None
        buf += c
    return buf

# ── Handlers ──────────────────────────────────────────────────────────────────
def do_register(conn, msg, addr):
    u  = msg.get("username",   "").strip()
    pw = msg.get("password",   "")
    em = msg.get("email",      "").strip().lower()
    sq = msg.get("security_q", "").strip()
    sa = msg.get("security_a", "").strip().lower()

    if not all([u, pw, em, sq, sa]):
        return send_msg(conn, {"status": "error", "msg": "All fields are required."})
    if len(pw) < 8:
        return send_msg(conn, {"status": "error", "msg": "Password must be at least 8 characters."})

    ph, ps   = pbkdf2_hash(pw)
    sah, sas = pbkdf2_hash(sa)
    try:
        db = sqlite3.connect(DB_PATH)
        db.execute(
            "INSERT INTO users(username,password_hash,salt,email,"
            "security_q,security_a_hash,security_a_salt) VALUES(?,?,?,?,?,?,?)",
            (u, ph, ps, em, sq, sah, sas)
        )
        db.commit()
        db.close()
        audit(u, "REGISTER", "", addr[0], "OK")
        log.info("Registered: %s", u)
        send_msg(conn, {"status": "ok", "msg": "Account created!"})
    except sqlite3.IntegrityError:
        send_msg(conn, {"status": "error", "msg": "Username already exists."})

def do_login(conn, msg, addr):
    u  = msg.get("username", "").strip()
    pw = msg.get("password", "")
    db  = sqlite3.connect(DB_PATH)
    row = db.execute(
        "SELECT password_hash,salt,failed_attempts,locked_until FROM users WHERE username=?", (u,)
    ).fetchone()
    db.close()
    if not row:
        return send_msg(conn, {"status": "error", "msg": "Invalid username or password."})
    ph, salt, fails, locked = row
    if locked and datetime.now() < datetime.fromisoformat(locked):
        secs = int((datetime.fromisoformat(locked) - datetime.now()).total_seconds())
        return send_msg(conn, {"status": "error", "msg": f"Account locked. Try in {secs}s."})
    if not verify_hash(pw, ph, salt):
        nf = fails + 1
        lt = (datetime.now() + timedelta(minutes=15)).isoformat() if nf >= 5 else None
        if nf >= 5:
            log.warning("LOCKED: %s", u)
        db = sqlite3.connect(DB_PATH)
        db.execute("UPDATE users SET failed_attempts=?,locked_until=? WHERE username=?", (nf, lt, u))
        db.commit()
        db.close()
        audit(u, "LOGIN", "", addr[0], "FAIL")
        return send_msg(conn, {"status": "error", "msg": "Invalid username or password."})
    db = sqlite3.connect(DB_PATH)
    db.execute(
        "UPDATE users SET failed_attempts=0,locked_until=NULL,last_login=? WHERE username=?",
        (datetime.now().isoformat(), u)
    )
    db.commit()
    db.close()
    token = create_session(u)
    audit(u, "LOGIN", "", addr[0], "OK")
    log.info("Login OK: %s from %s", u, addr[0])
    send_msg(conn, {"status": "ok", "token": token})

def do_get_security_q(conn, msg, addr):
    u   = msg.get("username", "").strip()
    db  = sqlite3.connect(DB_PATH)
    row = db.execute("SELECT security_q FROM users WHERE username=?", (u,)).fetchone()
    db.close()
    q = row[0] if row else "What city were you born in?"
    send_msg(conn, {"status": "ok", "security_q": q})

def do_forgot_verify(conn, msg, addr):
    u  = msg.get("username",   "").strip()
    em = msg.get("email",      "").strip().lower()
    sa = msg.get("security_a", "").strip().lower()
    if not all([u, em, sa]):
        return send_msg(conn, {"status": "error", "msg": "All fields are required."})
    db  = sqlite3.connect(DB_PATH)
    row = db.execute(
        "SELECT email,security_a_hash,security_a_salt FROM users WHERE username=?", (u,)
    ).fetchone()
    db.close()
    verified = False
    if row:
        stored_em, sah, sas = row
        em_ok = hmac.compare_digest(stored_em, em)
        sa_ok = verify_hash(sa, sah, sas)
        verified = em_ok and sa_ok
    if not verified:
        audit(u, "RESET_VERIFY", "", addr[0], "FAIL")
        return send_msg(conn, {"status": "error",
                               "msg": "The details you entered do not match our records."})
    token   = secrets.token_hex(32)
    expires = (datetime.now() + timedelta(minutes=10)).isoformat()
    db = sqlite3.connect(DB_PATH)
    db.execute("INSERT OR REPLACE INTO reset_tokens VALUES(?,?,?,0)", (token, u, expires))
    db.commit()
    db.close()
    audit(u, "RESET_VERIFY", "", addr[0], "OK")
    log.info("Reset token issued: %s", u)
    send_msg(conn, {"status": "ok", "reset_token": token})

def do_reset_password(conn, msg, addr):
    token  = msg.get("reset_token", "")
    new_pw = msg.get("new_password", "")
    if len(new_pw) < 8:
        return send_msg(conn, {"status": "error", "msg": "Password must be at least 8 characters."})
    db  = sqlite3.connect(DB_PATH)
    row = db.execute(
        "SELECT username,expires_at,used FROM reset_tokens WHERE token=?", (token,)
    ).fetchone()
    db.close()
    if not row or row[2] or datetime.fromisoformat(row[1]) < datetime.now():
        return send_msg(conn, {"status": "error", "msg": "Invalid or expired reset token."})
    username = row[0]
    ph, salt = pbkdf2_hash(new_pw)
    db = sqlite3.connect(DB_PATH)
    db.execute(
        "UPDATE users SET password_hash=?,salt=?,failed_attempts=0,locked_until=NULL WHERE username=?",
        (ph, salt, username)
    )
    db.execute("UPDATE reset_tokens SET used=1 WHERE token=?", (token,))
    db.commit()
    db.close()
    audit(username, "RESET_PW", "", addr[0], "OK")
    send_msg(conn, {"status": "ok", "msg": "Password reset successfully!"})

def do_upload(conn, msg, addr):
    username = validate_session(msg.get("token"))
    filename = msg.get("filename", "")
    filesize = msg.get("filesize", 0)
    if not username:
        return send_msg(conn, {"status": "error", "msg": "Session expired."})
    send_msg(conn, {"status": "ready"})
    enc = _all(conn, filesize)
    if not enc or len(enc) != filesize:
        audit(username, "UPLOAD", filename, addr[0], "FAIL")
        return send_msg(conn, {"status": "error", "msg": "Transfer incomplete."})
    stored = f"{username}_{secrets.token_hex(6)}_{filename}"
    with open(os.path.join(UP_DIR, stored), "wb") as f:
        f.write(enc)
    db = sqlite3.connect(DB_PATH)
    db.execute(
        "INSERT INTO files(owner,filename,stored_name,file_size) VALUES(?,?,?,?)",
        (username, filename, stored, filesize)
    )
    db.commit()
    db.close()
    audit(username, "UPLOAD", filename, addr[0], "OK")
    send_msg(conn, {"status": "ok", "msg": f"'{filename}' uploaded securely."})

def do_list(conn, msg, addr):
    username = validate_session(msg.get("token"))
    if not username:
        return send_msg(conn, {"status": "error", "msg": "Session expired."})
    db   = sqlite3.connect(DB_PATH)
    rows = db.execute(
        "SELECT id,filename,file_size,uploaded_at FROM files WHERE owner=? ORDER BY uploaded_at DESC",
        (username,)
    ).fetchall()
    db.close()
    send_msg(conn, {"status": "ok", "files": [
        {"id": r[0], "filename": r[1], "size": r[2], "uploaded": r[3]} for r in rows
    ]})

def do_download(conn, msg, addr):
    username = validate_session(msg.get("token"))
    file_id  = msg.get("file_id")
    if not username:
        return send_msg(conn, {"status": "error", "msg": "Session expired."})
    db  = sqlite3.connect(DB_PATH)
    row = db.execute(
        "SELECT filename,stored_name FROM files WHERE id=? AND owner=?",
        (file_id, username)
    ).fetchone()
    db.close()
    if not row:
        audit(username, "DOWNLOAD", str(file_id), addr[0], "DENIED")
        return send_msg(conn, {"status": "error", "msg": "File not found or access denied."})
    filename, stored = row
    with open(os.path.join(UP_DIR, stored), "rb") as f:
        enc = f.read()
    send_msg(conn, {"status": "ok", "filename": filename, "filesize": len(enc)})
    ack = recv_msg(conn)
    if ack and ack.get("status") == "ready":
        conn.sendall(enc)
    audit(username, "DOWNLOAD", filename, addr[0], "OK")

COMMANDS = {
    "register":       do_register,
    "login":          do_login,
    "get_security_q": do_get_security_q,
    "forgot_verify":  do_forgot_verify,
    "reset_password": do_reset_password,
    "upload":         do_upload,
    "list":           do_list,
    "download":       do_download,
}

def handle_client(conn, addr):
    log.info("Connected: %s:%s", *addr)
    try:
        while True:
            msg = recv_msg(conn)
            if not msg:
                break
            fn = COMMANDS.get(msg.get("cmd", ""))
            if fn:
                fn(conn, msg, addr)
            else:
                send_msg(conn, {"status": "error", "msg": "Unknown command."})
    except (ConnectionResetError, BrokenPipeError, ssl.SSLError):
        pass
    except Exception as e:
        log.error("Error %s: %s", addr, e)
    finally:
        conn.close()
        log.info("Disconnected: %s:%s", *addr)

def main():
    init_db()
    if not os.path.exists(CERT):
        log.error("Cert missing! Run: python server/generate_certs.py")
        return
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT, SKEY)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!eNULL")
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((HOST, PORT))
    sock.listen(20)
    log.info("SecureVault Server — %s:%d (TLS 1.2+)", HOST, PORT)
    try:
        while True:
            raw, addr = sock.accept()
            try:
                tls = ctx.wrap_socket(raw, server_side=True)
                threading.Thread(target=handle_client, args=(tls, addr), daemon=True).start()
            except ssl.SSLError as e:
                log.warning("TLS fail %s: %s", addr, e)
    except KeyboardInterrupt:
        log.info("Stopped.")
    finally:
        sock.close()

if __name__ == "__main__":
    main()
