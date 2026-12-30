"""Game key system core: DB, Ed25519 signing, token logic."""
import base64, json, os, secrets, sqlite3, time
from nacl.signing import SigningKey, VerifyKey

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("GK_DATA_DIR", os.path.join(BASE_DIR, ".data"))
os.makedirs(DATA_DIR, exist_ok=True)
DB_PATH = os.path.join(DATA_DIR, "keys.db")
PRODUCT_ID = os.environ.get("GK_PRODUCT_ID", "mygame.ios")
TOKEN_TTL = int(os.environ.get("GK_TOKEN_TTL", str(3 * 24 * 3600)))
ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

def b64u(data): return base64.urlsafe_b64encode(data).rstrip(b"=").decode()
def b64u_dec(text): return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = db()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS keys(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key TEXT UNIQUE NOT NULL,
            plan TEXT NOT NULL DEFAULT 'standard',
            max_devices INTEGER NOT NULL DEFAULT 1,
            enabled INTEGER NOT NULL DEFAULT 1,
            expires_at INTEGER,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS bindings(
            key_id INTEGER NOT NULL, device TEXT NOT NULL,
            bound_at INTEGER NOT NULL, last_seen INTEGER,
            PRIMARY KEY (key_id, device)
        );
    """)
    conn.commit(); conn.close()

def signing_key():
    seed = os.environ.get("GK_SIGNING_SEED", "")
    if not seed:
        raise RuntimeError("GK_SIGNING_SEED is not configured")
    return SigningKey(b64u_dec(seed))

def public_key_b64u():
    return b64u(bytes(signing_key().verify_key))

def normalize_key(key):
    return "".join(ch for ch in key.upper() if ch.isalnum())

def display_key(raw):
    return "-".join(raw[i:i + 5] for i in range(0, len(raw), 5))

def generate_keys(count, plan="standard", max_devices=1, days=None):
    conn = db(); now = int(time.time())
    expires_at = now + days * 86400 if days else None
    made = []
    for _ in range(count):
        raw = "".join(secrets.choice(ALPHABET) for _ in range(20))
        conn.execute("INSERT INTO keys(key, plan, max_devices, expires_at, created_at) VALUES (?,?,?,?,?)",
                     (raw, plan, max_devices, expires_at, now))
        made.append(raw)
    conn.commit(); conn.close(); return made

def sign_token(kid, device, plan, expires_at=None):
    now = int(time.time())
    payload = {"p": PRODUCT_ID, "kid": kid, "d": device, "plan": plan,
               "iat": now, "exp": min(now + TOKEN_TTL, expires_at) if expires_at else now + TOKEN_TTL}
    body = b64u(json.dumps(payload, separators=(",", ":")).encode())
    msg = ("gk1." + body).encode()
    sig = signing_key().sign(msg).signature
    return "gk1.%s.%s" % (body, b64u(sig))

def verify_token(token):
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != "gk1": return None
    try:
        msg = (parts[0] + "." + parts[1]).encode()
        VerifyKey(bytes(signing_key().verify_key)).verify(msg, b64u_dec(parts[2]))
        payload = json.loads(b64u_dec(parts[1]).decode())
        if not isinstance(payload, dict) or not isinstance(payload.get("exp"), int) or payload["exp"] <= int(time.time()): return None
    except Exception:
        return None
    return payload if payload.get("p") == PRODUCT_ID else None

def activate(key, device):
    key_n = normalize_key(key); device = device.strip().upper()
    if len(key_n) < 10 or not device: return 400, {"error": "invalid_request"}
    conn = db()
    conn.execute("BEGIN IMMEDIATE")
    row = conn.execute("SELECT * FROM keys WHERE key=?", (key_n,)).fetchone()
    if not row: conn.close(); return 404, {"error": "invalid_key"}
    if not row["enabled"]: conn.close(); return 403, {"error": "disabled"}
    now = int(time.time())
    if row["expires_at"] and row["expires_at"] <= now:
        conn.close(); return 403, {"error": "key_expired"}
    devices = {b["device"] for b in conn.execute("SELECT device FROM bindings WHERE key_id=?", (row["id"],))}
    if device not in devices:
        if len(devices) >= row["max_devices"]:
            conn.close(); return 403, {"error": "device_limit"}
        conn.execute("INSERT INTO bindings(key_id,device,bound_at,last_seen) VALUES (?,?,?,?)",
                     (row["id"], device, now, now))
    else:
        conn.execute("UPDATE bindings SET last_seen=? WHERE key_id=? AND device=?", (now, row["id"], device))
    conn.commit()
    tok = sign_token(row["id"], device, row["plan"], row["expires_at"])
    conn.close(); return 200, {"token": tok}

def validate(token, device):
    device = device.strip().upper()
    payload = verify_token(token)
    if not payload or payload.get("d") != device: return 401, {"error": "bad_token"}
    conn = db()
    row = conn.execute("SELECT * FROM keys WHERE id=?", (payload.get("kid"),)).fetchone()
    if not row or not row["enabled"]: conn.close(); return 401, {"error": "revoked"}
    now = int(time.time())
    if row["expires_at"] and row["expires_at"] <= now:
        conn.close(); return 401, {"error": "key_expired"}
    if not conn.execute("SELECT 1 FROM bindings WHERE key_id=? AND device=?", (row["id"], device)).fetchone():
        conn.close(); return 401, {"error": "unbound"}
    conn.execute("UPDATE bindings SET last_seen=? WHERE key_id=? AND device=?", (now, row["id"], device))
    conn.commit()
    tok = sign_token(row["id"], device, row["plan"], row["expires_at"])
    conn.close(); return 200, {"token": tok}
