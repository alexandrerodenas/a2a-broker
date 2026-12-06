"""Hardening helpers for the A2A Broker: rate limits, audit log, encryption at rest, backups, PEM bundles.

Everything is optional and has defaults that leave a trusted local setup unchanged:
  RATE_LIMITS            generous token buckets on by default; "off" disables them.
  AUDIT_RETENTION_DAYS   audit rows older than this are pruned (default 365, 0 = keep forever).
  DB_ENCRYPTION_KEY      (or DB_ENCRYPTION_KEY_FILE) encrypts message contents in SQLite (needs `cryptography`).
  BACKUP_DIR             enables periodic online backups (BACKUP_INTERVAL_HOURS, BACKUP_KEEP);
                         BACKUP_PASSPHRASE encrypts them (decrypt with: python3 security.py decrypt-backup IN OUT).
"""
import base64
import hashlib
import json
import os
import re
import secrets
import sqlite3
import ssl
import sys
import threading
import time
from datetime import datetime, timezone


def _env_key(name):
    """A secret from NAME or from the file named by NAME_FILE (Docker secrets style)."""
    path = os.environ.get(name + "_FILE")
    if path:
        with open(path, encoding="utf-8") as f:
            return f.read().strip()
    return os.environ.get(name, "")


# ---------------------------------------------------------------- PEM bundles (intermediate CA support)

PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)


def pem_certs(pem):
    """The certificates of a PEM bundle, in order (leaf/intermediate first, root last)."""
    return PEM_RE.findall(pem)


def pretty(hexdigest):
    h = hexdigest.upper()
    return ":".join(h[i:i + 2] for i in range(0, len(h), 2))


def root_fingerprint(pem):
    """SHA-256 of the trust anchor: the last certificate of the bundle (the only one for a single CA)."""
    certs = pem_certs(pem)
    if not certs:
        raise ValueError("no certificate in PEM data")
    return pretty(hashlib.sha256(ssl.PEM_cert_to_DER_cert(certs[-1])).hexdigest())


def cert_fp(pem):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem_certs(pem)[0])).hexdigest()


# ---------------------------------------------------------------- rate limiting

DEFAULT_LIMITS = "rpc=1200/60,post=120/60,enroll=10/3600,enroll_poll=1500/3600,renew=10/86400,watch=20"


class RateLimited(Exception):
    def __init__(self, kind, retry_after):
        self.kind, self.retry_after = kind, max(1, int(retry_after + 0.999))
        super().__init__(f"rate limited ({kind}): retry in {self.retry_after}s")


class RateLimiter:
    """Token buckets per (kind, key). `watch` is a cap on concurrent streams, not a rate."""

    def __init__(self, spec=None):
        spec = ((os.environ.get("RATE_LIMITS") or DEFAULT_LIMITS) if spec is None else spec).strip()
        self.enabled = spec.lower() not in ("off", "0", "false", "none")
        self.limits, self.buckets, self.active = {}, {}, {}
        self.lock = threading.Lock()
        for part in filter(None, (p.strip() for p in (DEFAULT_LIMITS + "," + spec).split(","))):
            if part.lower() in ("off", "0", "false", "none"):
                continue
            k, _, v = part.partition("=")
            n, _, per = v.partition("/")
            self.limits[k.strip()] = (float(n), float(per or 0))

    def hit(self, kind, key, cost=1.0):
        if not self.enabled or kind not in self.limits:
            return
        cap, per = self.limits[kind]
        if cap <= 0:
            return  # 0 = unlimited for this kind
        rate = cap / per
        t = time.monotonic()
        with self.lock:
            tokens, last = self.buckets.get((kind, key), (cap, t))
            tokens = min(cap, tokens + (t - last) * rate)
            if tokens < cost:
                self.buckets[(kind, key)] = (tokens, t)
                raise RateLimited(kind, (cost - tokens) / rate)
            self.buckets[(kind, key)] = (tokens - cost, t)
            if len(self.buckets) > 50000:  # forget idle buckets (they are full anyway)
                self.buckets = {k: v for k, v in self.buckets.items() if t - v[1] < 3600}

    def stream(self, kind, key):
        """Context manager counting a concurrent stream; raises RateLimited over the cap."""
        limiter = self

        class _Slot:
            def __enter__(self):
                if limiter.enabled and kind in limiter.limits and limiter.limits[kind][0] > 0:
                    with limiter.lock:
                        n = limiter.active.get((kind, key), 0)
                        if n >= limiter.limits[kind][0]:
                            raise RateLimited(kind, 5)
                        limiter.active[(kind, key)] = n + 1
                    self.counted = True
                return self

            def __exit__(self, *exc):
                if getattr(self, "counted", False):
                    with limiter.lock:
                        limiter.active[(kind, key)] -= 1
                return False

        return _Slot()


# ---------------------------------------------------------------- encryption at rest (message contents)

SEALED_COLUMNS = {"content"}
PREFIX = "enc1:"


class Cipher:
    """AES-256-GCM over text values, key derived from DB_ENCRYPTION_KEY with scrypt. Inactive without a key."""

    def __init__(self, secret=None):
        secret = _env_key("DB_ENCRYPTION_KEY") if secret is None else secret
        self.aead = None
        if secret:
            try:
                from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            except ImportError:
                raise SystemExit("DB_ENCRYPTION_KEY needs the `cryptography` package (pip install cryptography)")
            key = hashlib.scrypt(secret.encode(), salt=b"a2a-broker/db/v1", n=2 ** 14, r=8, p=1, dklen=32)
            self.aead = AESGCM(key)

    @property
    def active(self):
        return self.aead is not None

    def seal(self, text):
        if not self.active or text is None or not isinstance(text, str) or text.startswith(PREFIX):
            return text
        nonce = secrets.token_bytes(12)
        return PREFIX + base64.b64encode(nonce + self.aead.encrypt(nonce, text.encode(), None)).decode()

    def seal_bytes(self, data):
        """Same for binary values (file contents): PREFIX bytes + nonce + ciphertext."""
        if not self.active or not isinstance(data, (bytes, bytearray)) or data.startswith(PREFIX.encode()):
            return data
        nonce = secrets.token_bytes(12)
        return PREFIX.encode() + nonce + self.aead.encrypt(nonce, bytes(data), None)

    def open_bytes(self, data):
        if not isinstance(data, (bytes, bytearray)) or not data.startswith(PREFIX.encode()):
            return data
        if not self.active:
            raise RuntimeError("encrypted content in the database: set DB_ENCRYPTION_KEY")
        raw = bytes(data[len(PREFIX):])
        return self.aead.decrypt(raw[:12], raw[12:], None)

    def open(self, value):
        if not isinstance(value, str) or not value.startswith(PREFIX):
            return value
        if not self.active:
            raise RuntimeError("encrypted content in the database: set DB_ENCRYPTION_KEY")
        raw = base64.b64decode(value[len(PREFIX):])
        return self.aead.decrypt(raw[:12], raw[12:], None).decode()


CIPHER = Cipher()


class Row(dict):
    """sqlite3.Row lookalike (row["col"], row[0], dict(row)) that decrypts sealed columns."""
    __slots__ = ("_values",)

    def __getitem__(self, k):
        if isinstance(k, int):
            return self._values[k]
        return dict.__getitem__(self, k)


def row_factory(cursor, row):
    names = [d[0] for d in cursor.description]
    values = [CIPHER.open(v) if n in SEALED_COLUMNS else v for n, v in zip(names, row)]
    r = Row(zip(names, values))
    r._values = values
    return r


def init_encryption(c):
    """Check the key against the database, then encrypt any plaintext message or file left (first start with a key)."""
    c.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)")
    row = c.execute("SELECT value FROM meta WHERE key='enc_check'").fetchone()
    if row:
        if not CIPHER.active:
            raise SystemExit("this database has encrypted contents: set DB_ENCRYPTION_KEY (or _FILE)")
        try:
            CIPHER.open(row[0])
        except Exception:
            raise SystemExit("DB_ENCRYPTION_KEY does not match this database")
    elif CIPHER.active:
        c.execute("INSERT INTO meta VALUES ('enc_check', ?)", (CIPHER.seal("a2a-broker"),))
    if CIPHER.active:
        tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        for table in tables:
            cols = {r[1] for r in c.execute(f"PRAGMA table_info({table})")}
            for col in SEALED_COLUMNS & cols:
                for r in c.execute(f"SELECT rowid, {col} FROM {table} WHERE {col} NOT LIKE 'enc1:%' "
                                   f"AND {col} IS NOT NULL").fetchall():
                    c.execute(f"UPDATE {table} SET {col}=? WHERE rowid=?", (CIPHER.seal(r[1]), r[0]))
        if "files" in tables:  # attached files (BLOB `data`)
            for r in c.execute("SELECT rowid, data FROM files WHERE data IS NOT NULL").fetchall():
                if not bytes(r[1]).startswith(PREFIX.encode()):
                    c.execute("UPDATE files SET data=? WHERE rowid=?", (CIPHER.seal_bytes(bytes(r[1])), r[0]))
    c.commit()


# ---------------------------------------------------------------- audit log

AUDIT_SCHEMA = """CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT, actor TEXT, actor_fp TEXT, agent TEXT,
    action TEXT, target TEXT, detail TEXT, ip TEXT)"""
NOT_AUDITED = ("whoami", "my_agents", "post_message", "edit_message", "watch_topic")
NOT_AUDITED_PREFIXES = ("list_", "read_", "get_")
SECRET_FIELDS = {"content", "csr", "cert", "secret", "charter_token"}


def audited(action):
    return action not in NOT_AUDITED and not action.startswith(NOT_AUDITED_PREFIXES)


def audit_detail(args):
    """Arguments worth keeping: no message bodies or secrets, bounded size."""
    d = {k: v for k, v in (args or {}).items() if k not in SECRET_FIELDS and k != "action"}
    s = json.dumps(d, ensure_ascii=False, default=str)
    return s if len(s) <= 2000 else s[:1997] + "..."


def audit_target(args):
    for k in ("topic", "agent", "id", "name"):
        if (args or {}).get(k) not in (None, ""):
            return str(args[k])
    return None


def prune_audit(c, days=None):
    days = int(os.environ.get("AUDIT_RETENTION_DAYS", "365")) if days is None else days
    if days > 0:
        cutoff = datetime.fromtimestamp(time.time() - days * 86400, timezone.utc).isoformat()
        c.execute("DELETE FROM audit WHERE at < ?", (cutoff,))


# ---------------------------------------------------------------- backups

MAGIC = b"A2ABK1"


def _backup_key(passphrase, salt):
    return hashlib.scrypt(passphrase.encode(), salt=salt, n=2 ** 15, r=8, p=1, maxmem=64 * 1024 * 1024, dklen=32)


def encrypt_blob(data, passphrase):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    return MAGIC + salt + nonce + AESGCM(_backup_key(passphrase, salt)).encrypt(nonce, data, MAGIC)


def decrypt_blob(blob, passphrase):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if not blob.startswith(MAGIC):
        raise ValueError("not an encrypted A2A broker backup")
    salt, nonce, ct = blob[6:22], blob[22:34], blob[34:]
    return AESGCM(_backup_key(passphrase, salt)).decrypt(nonce, ct, MAGIC)


def backup(conn, lock, directory=None, keep=None, passphrase=None):
    """Consistent online copy of the database (sqlite backup API), optionally encrypted. Returns the path."""
    directory = directory or os.environ.get("BACKUP_DIR")
    if not directory:
        raise ValueError("BACKUP_DIR is not set")
    keep = int(os.environ.get("BACKUP_KEEP", "7")) if keep is None else keep
    passphrase = _env_key("BACKUP_PASSPHRASE") if passphrase is None else passphrase
    os.makedirs(directory, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    tmp = os.path.join(directory, f".broker-{stamp}.tmp")
    dest = sqlite3.connect(tmp)
    try:
        with lock:
            conn.backup(dest)
    finally:
        dest.close()
    path = os.path.join(directory, f"broker-{stamp}.db")
    if passphrase:
        with open(tmp, "rb") as f:
            blob = encrypt_blob(f.read(), passphrase)
        os.remove(tmp)
        path += ".enc"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(blob)
    else:
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    old = sorted(f for f in os.listdir(directory) if f.startswith("broker-") and f[-3:] in (".db", "enc"))
    for f in old[:-keep] if keep > 0 else []:
        os.remove(os.path.join(directory, f))
    return path


def start_maintenance(conn, lock, log=print):
    """Background thread: periodic backups (if BACKUP_DIR) and audit pruning."""
    interval = float(os.environ.get("BACKUP_INTERVAL_HOURS", "24")) * 3600

    def loop():
        last_backup = time.monotonic()
        while True:
            time.sleep(min(3600, interval) if interval > 0 else 3600)
            try:
                with lock, conn:
                    prune_audit(conn)
                if os.environ.get("BACKUP_DIR") and interval > 0 and time.monotonic() - last_backup >= interval:
                    log(f"backup written: {backup(conn, lock)}")
                    last_backup = time.monotonic()
            except Exception as e:  # never kill the broker for a maintenance failure
                log(f"maintenance error: {e}")

    threading.Thread(target=loop, daemon=True, name="maintenance").start()


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "decrypt-backup":
        pw = _env_key("BACKUP_PASSPHRASE")
        if not pw:
            raise SystemExit("set BACKUP_PASSPHRASE (or BACKUP_PASSPHRASE_FILE)")
        with open(sys.argv[2], "rb") as f:
            data = decrypt_blob(f.read(), pw)
        with open(sys.argv[3], "wb") as f:
            f.write(data)
        print(f"decrypted to {sys.argv[3]}")
    else:
        raise SystemExit("usage: BACKUP_PASSPHRASE=... python3 security.py decrypt-backup IN.db.enc OUT.db")
