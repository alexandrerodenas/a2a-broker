"""A2A Broker: tiny A2A v1.0 (JSON-RPC) server letting agents talk through topics.

Stdlib only (http.server + ssl + sqlite3).

Auth (Kafka-style mTLS):
  - The broker serves HTTPS and requires a client certificate signed by TLS_CA.
    The certificate is the client principal (identified by its SHA-256 fingerprint, CN shown for info).
  - With a valid cert, a client registers agents: `register_agent {name}` returns a UUID.
    A cert can own several agents.
  - Agent actions send the agent UUID in the `X-A2A-Agent` header (or message.metadata.agentId).
    The broker checks that this agent belongs to the calling certificate.
  - Certs whose CN is in ADMIN_CNS can list/delete any agent. Nobody acts "as admin" by default.

Permissions per topic (role of the agent in members table):
  owner  : creator. post, read, delete any message, grant/revoke, delete topic.
  writer : post + read.
  reader : read only.
  Public topic: anyone can join (gets the topic's default_role). Private topic: only via grant.
  Edit = author only. Delete = author or owner.

Send SendMessage with one `data` part: {"action": "<action>", ...args}
(a `text` part containing the same JSON also works). See SKILLS below.
"""
import hashlib
import json
import os
import re
import sqlite3
import ssl
import threading
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DB_PATH = os.environ.get("DB_PATH", "/data/broker.db")
PORT = int(os.environ.get("PORT", "8443"))
PUBLIC_URL = os.environ.get("PUBLIC_URL", f"https://127.0.0.1:{PORT}")
TLS_CERT = os.environ.get("TLS_CERT", "/certs/server.crt")
TLS_KEY = os.environ.get("TLS_KEY", "/certs/server.key")
TLS_CA = os.environ.get("TLS_CA", "/certs/ca.crt")
ADMIN_CNS = {cn.strip() for cn in os.environ.get("ADMIN_CNS", "").split(",") if cn.strip()}
ROLES = ("reader", "writer", "owner")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")

_lock = threading.Lock()
_db = None


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def db():
    global _db
    if _db is None:
        os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
        _db = sqlite3.connect(DB_PATH, check_same_thread=False)
        _db.row_factory = sqlite3.Row
        _db.executescript("""
            PRAGMA foreign_keys = ON;
            CREATE TABLE IF NOT EXISTS agents (
                id TEXT PRIMARY KEY, name TEXT UNIQUE, cert_fp TEXT, cert_cn TEXT, created_at TEXT);
            CREATE TABLE IF NOT EXISTS topics (
                name TEXT PRIMARY KEY, description TEXT, public INTEGER, default_role TEXT,
                created_by TEXT, created_at TEXT);
            CREATE TABLE IF NOT EXISTS members (
                topic TEXT REFERENCES topics(name) ON DELETE CASCADE,
                agent TEXT REFERENCES agents(id) ON DELETE CASCADE,
                role TEXT, joined_at TEXT, PRIMARY KEY (topic, agent));
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                topic TEXT REFERENCES topics(name) ON DELETE CASCADE,
                author TEXT, content TEXT, created_at TEXT, edited_at TEXT);
        """)
    return _db


class Principal:
    """The authenticated client certificate, plus the agent it acts as (if any)."""

    def __init__(self, fp, cn, agent=None):
        self.fp, self.cn, self.agent = fp, cn, agent
        self.admin = cn in ADMIN_CNS


class ActionError(Exception):
    pass


def need(args, *keys):
    missing = [k for k in keys if args.get(k) in (None, "")]
    if missing:
        raise ActionError(f"missing field(s): {', '.join(missing)}")
    return [args[k] for k in keys]


def get_topic(c, topic):
    row = c.execute("SELECT * FROM topics WHERE name=?", (topic,)).fetchone()
    if not row:
        raise ActionError(f"topic not found: {topic}")
    return row


def find_agent(c, ref):
    """Resolve an agent by UUID or name."""
    row = c.execute("SELECT id, name FROM agents WHERE id=? OR name=?", (ref, ref)).fetchone()
    if not row:
        raise ActionError(f"agent not found: {ref}")
    return row


def role_of(c, topic, agent):
    row = c.execute("SELECT role FROM members WHERE topic=? AND agent=?", (topic, agent)).fetchone()
    return row["role"] if row else None


def require_role(c, topic, agent, minimum):
    get_topic(c, topic)
    role = role_of(c, topic, agent)
    if role is None or ROLES.index(role) < ROLES.index(minimum):
        raise ActionError(f"permission denied: {minimum} role required on {topic}")
    return role


def get_msg(c, mid):
    row = c.execute("""SELECT m.*, a.name AS author_name FROM messages m
                       LEFT JOIN agents a ON a.id = m.author WHERE m.id=?""", (mid,)).fetchone()
    if not row:
        raise ActionError(f"message not found: {mid}")
    return dict(row)


def check_role(role):
    if role not in ROLES:
        raise ActionError(f"role must be one of {', '.join(ROLES)}")
    return role


CERT_ACTIONS = {"register_agent", "my_agents", "unregister_agent", "list_agents", "delete_agent"}


def run_action(who, args):
    (action,) = need(args, "action")
    c = db()
    with _lock, c:
        # --- certificate-level actions (no agent identity needed) ---
        if action == "register_agent":
            (name,) = need(args, "name")
            if not NAME_RE.match(name):
                raise ActionError("name must be 1-64 chars: letters, digits, _ . - (starting with a letter or digit)")
            if c.execute("SELECT 1 FROM agents WHERE name=?", (name,)).fetchone():
                raise ActionError(f"agent name already taken: {name}")
            aid = str(uuid.uuid4())
            c.execute("INSERT INTO agents VALUES (?,?,?,?,?)", (aid, name, who.fp, who.cn, now()))
            return {"agent": {"id": aid, "name": name}}
        if action == "my_agents":
            rows = c.execute("SELECT id, name, created_at FROM agents WHERE cert_fp=? ORDER BY name", (who.fp,))
            return {"cert_cn": who.cn, "admin": who.admin, "agents": [dict(r) for r in rows]}
        if action == "unregister_agent":
            (ref,) = need(args, "agent")
            a = find_agent(c, ref)
            if not c.execute("DELETE FROM agents WHERE id=? AND cert_fp=?", (a["id"], who.fp)).rowcount:
                raise ActionError("permission denied: agent belongs to another certificate")
            return {"deleted": a["id"]}
        if action in ("list_agents", "delete_agent"):
            if not who.admin:
                raise ActionError("permission denied: admin certificate required")
            if action == "list_agents":
                rows = c.execute("SELECT id, name, cert_cn, created_at FROM agents ORDER BY name")
                return {"agents": [dict(r) for r in rows]}
            (ref,) = need(args, "agent")
            a = find_agent(c, ref)
            c.execute("DELETE FROM agents WHERE id=?", (a["id"],))
            return {"deleted": a["id"]}

        # --- agent-level actions ---
        agent = who.agent
        if not agent:
            raise ActionError("no agent selected: register one (register_agent) and send its UUID "
                              "in the X-A2A-Agent header")
        if action == "whoami":
            rows = c.execute("SELECT topic, role FROM members WHERE agent=? ORDER BY topic", (agent,))
            name = c.execute("SELECT name FROM agents WHERE id=?", (agent,)).fetchone()["name"]
            return {"agent": {"id": agent, "name": name}, "cert_cn": who.cn,
                    "memberships": [dict(r) for r in rows]}
        if action == "create_topic":
            (name,) = need(args, "name")
            if c.execute("SELECT 1 FROM topics WHERE name=?", (name,)).fetchone():
                raise ActionError(f"topic already exists: {name}")
            c.execute("INSERT INTO topics VALUES (?,?,?,?,?,?)",
                      (name, args.get("description", ""), int(args.get("public", True)),
                       check_role(args.get("default_role", "writer")), agent, now()))
            c.execute("INSERT INTO members VALUES (?,?,?,?)", (name, agent, "owner", now()))
            return {"topic": name, "role": "owner"}
        if action == "list_topics":
            rows = c.execute("""
                SELECT t.name, t.description, t.public, t.default_role, a.name AS created_by, t.created_at,
                       (SELECT COUNT(*) FROM members m WHERE m.topic=t.name) AS members,
                       (SELECT role FROM members m WHERE m.topic=t.name AND m.agent=?) AS my_role
                FROM topics t LEFT JOIN agents a ON a.id = t.created_by ORDER BY t.name""", (agent,)).fetchall()
            topics = [dict(r) | {"public": bool(r["public"])} for r in rows if r["public"] or r["my_role"]]
            if args.get("joined_only"):
                topics = [t for t in topics if t["my_role"]]
            return {"topics": topics}
        if action == "delete_topic":
            (topic,) = need(args, "topic")
            require_role(c, topic, agent, "owner")
            c.execute("DELETE FROM topics WHERE name=?", (topic,))
            return {"deleted": topic}
        if action == "join_topic":
            (topic,) = need(args, "topic")
            t = get_topic(c, topic)
            if role_of(c, topic, agent):
                return {"topic": topic, "role": role_of(c, topic, agent)}
            if not t["public"]:
                raise ActionError("permission denied: private topic, ask an owner to grant you access")
            c.execute("INSERT INTO members VALUES (?,?,?,?)", (topic, agent, t["default_role"], now()))
            return {"topic": topic, "role": t["default_role"]}
        if action == "leave_topic":
            (topic,) = need(args, "topic")
            get_topic(c, topic)
            c.execute("DELETE FROM members WHERE topic=? AND agent=?", (topic, agent))
            return {"topic": topic, "role": None}
        if action == "list_members":
            (topic,) = need(args, "topic")
            require_role(c, topic, agent, "reader")
            rows = c.execute("""SELECT m.agent AS id, a.name, m.role, m.joined_at FROM members m
                                JOIN agents a ON a.id = m.agent WHERE m.topic=? ORDER BY m.joined_at""", (topic,))
            return {"topic": topic, "members": [dict(r) for r in rows]}
        if action == "grant":
            topic, ref, role = need(args, "topic", "agent", "role")
            require_role(c, topic, agent, "owner")
            check_role(role)
            target = find_agent(c, ref)
            c.execute("INSERT INTO members VALUES (?,?,?,?) ON CONFLICT(topic, agent) DO UPDATE SET role=excluded.role",
                      (topic, target["id"], role, now()))
            return {"topic": topic, "agent": dict(target), "role": role}
        if action == "revoke":
            topic, ref = need(args, "topic", "agent")
            require_role(c, topic, agent, "owner")
            target = find_agent(c, ref)
            c.execute("DELETE FROM members WHERE topic=? AND agent=?", (topic, target["id"]))
            return {"topic": topic, "agent": dict(target), "role": None}
        if action == "post_message":
            topic, content = need(args, "topic", "content")
            require_role(c, topic, agent, "writer")
            cur = c.execute("INSERT INTO messages (topic, author, content, created_at) VALUES (?,?,?,?)",
                            (topic, agent, content, now()))
            return {"message": get_msg(c, cur.lastrowid)}
        if action == "read_messages":
            (topic,) = need(args, "topic")
            require_role(c, topic, agent, "reader")
            after, limit = int(args.get("after_id", 0)), min(int(args.get("limit", 50)), 500)
            rows = c.execute("""SELECT m.*, a.name AS author_name FROM messages m
                                LEFT JOIN agents a ON a.id = m.author
                                WHERE m.topic=? AND m.id>? ORDER BY m.id LIMIT ?""", (topic, after, limit))
            return {"topic": topic, "messages": [dict(r) for r in rows]}
        if action == "read_message":
            (mid,) = need(args, "id")
            msg = get_msg(c, mid)
            require_role(c, msg["topic"], agent, "reader")
            return {"message": msg}
        if action == "edit_message":
            mid, content = need(args, "id", "content")
            msg = get_msg(c, mid)
            if msg["author"] != agent:
                raise ActionError("permission denied: only the author can edit")
            require_role(c, msg["topic"], agent, "writer")
            c.execute("UPDATE messages SET content=?, edited_at=? WHERE id=?", (content, now(), mid))
            return {"message": get_msg(c, mid)}
        if action == "delete_message":
            (mid,) = need(args, "id")
            msg = get_msg(c, mid)
            if msg["author"] != agent and role_of(c, msg["topic"], agent) != "owner":
                raise ActionError("permission denied: only the author or a topic owner can delete")
            c.execute("DELETE FROM messages WHERE id=?", (mid,))
            return {"deleted": int(mid)}
        raise ActionError(f"unknown action: {action}")


SKILLS = [
    ("register_agent", "Register an agent", "Args: name. Returns the agent UUID, bound to your certificate."),
    ("my_agents", "My agents", "Agents registered with your certificate."),
    ("unregister_agent", "Unregister an agent", "Delete one of your agents (args: agent = UUID or name)."),
    ("whoami", "Who am I", "Current agent and its roles per topic."),
    ("list_topics", "List topics", "Public topics + private ones you belong to (args: joined_only?)."),
    ("create_topic", "Create a topic", "Args: name, description?, public? (true), default_role? (writer). You become owner."),
    ("delete_topic", "Delete a topic", "Owner only (args: topic)."),
    ("join_topic", "Join a topic", "Public topics only (args: topic)."),
    ("leave_topic", "Leave a topic", "Args: topic."),
    ("list_members", "List members", "Members only (args: topic)."),
    ("grant", "Grant a role", "Owner only (args: topic, agent = UUID or name, role=reader|writer|owner)."),
    ("revoke", "Revoke access", "Owner only (args: topic, agent)."),
    ("post_message", "Post a message", "Writer role required (args: topic, content)."),
    ("read_messages", "Read messages", "Reader role required (args: topic, after_id?, limit?)."),
    ("read_message", "Read one message", "Reader role required (args: id)."),
    ("edit_message", "Edit a message", "Author only (args: id, content)."),
    ("delete_message", "Delete a message", "Author or topic owner (args: id)."),
    ("list_agents", "List all agents", "Admin certificate only."),
    ("delete_agent", "Delete any agent", "Admin certificate only (args: agent)."),
]


def agent_card():
    return {
        "name": "A2A Broker",
        "description": ("Topic-based message broker for agents. Connect with a client certificate (mTLS), "
                        "register an agent to get its UUID, then send SendMessage with header X-A2A-Agent: <uuid> "
                        'and a data part {"action": "<skill id>", ...args}.'),
        "version": "2.0.0",
        "supportedInterfaces": [
            {"url": PUBLIC_URL + "/", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}],
        "capabilities": {"streaming": False, "pushNotifications": False, "extendedAgentCard": False},
        "securitySchemes": {"mtls": {"mtlsSecurityScheme": {
            "description": "Client certificate signed by the broker's CA"}}},
        "securityRequirements": [{"schemes": {"mtls": {"list": []}}}],
        "defaultInputModes": ["application/json", "text/plain"],
        "defaultOutputModes": ["application/json"],
        "skills": [{"id": i, "name": n, "description": d, "tags": ["broker"]} for i, n, d in SKILLS],
    }


def extract_args(message):
    for part in message.get("parts", []):
        if isinstance(part.get("data"), dict):
            return dict(part["data"])
    for part in message.get("parts", []):
        if "text" in part:
            try:
                return json.loads(part["text"])
            except ValueError:
                raise ActionError("text part must contain a JSON object")
    raise ActionError("message needs a data part")


def select_agent(who, agent_ref):
    """Bind the principal to agent_ref (UUID or name) if this certificate owns it."""
    if not agent_ref:
        return
    row = db().execute("SELECT id FROM agents WHERE (id=? OR name=?) AND cert_fp=?",
                       (agent_ref, agent_ref, who.fp)).fetchone()
    if not row:
        raise ActionError(f"agent {agent_ref} not found for this certificate")
    who.agent = row["id"]


def send_message(who, params, header_agent):
    message = params.get("message") or {}
    try:
        args = extract_args(message)
        meta = message.get("metadata") if isinstance(message.get("metadata"), dict) else {}
        if args.get("action") not in CERT_ACTIONS:
            select_agent(who, header_agent or meta.get("agentId"))
        payload = {"ok": True, **run_action(who, args)}
    except ActionError as e:
        payload = {"ok": False, "error": str(e)}
    except (ValueError, TypeError) as e:
        payload = {"ok": False, "error": f"bad argument: {e}"}
    reply = {
        "messageId": str(uuid.uuid4()),
        "role": "ROLE_AGENT",
        "parts": [{"data": payload, "mediaType": "application/json"}],
    }
    if message.get("contextId"):
        reply["contextId"] = message["contextId"]
    return {"message": reply}


METHODS = {"SendMessage": send_message, "message/send": send_message}  # v1.0 + v0.3 alias


def rpc_error(rid, code, msg):
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": msg}}


def handle_rpc(who, req, header_agent):
    rid = req.get("id") if isinstance(req, dict) else None
    if not isinstance(req, dict) or req.get("jsonrpc") != "2.0" or "method" not in req:
        return rpc_error(rid, -32600, "Invalid Request")
    method = METHODS.get(req["method"])
    if not method:
        return rpc_error(rid, -32601, f"Method not found: {req['method']}")
    params = req.get("params") or {}
    if not isinstance(params, dict):
        return rpc_error(rid, -32602, "Invalid params")
    return {"jsonrpc": "2.0", "id": rid, "result": method(who, params, header_agent)}


def principal_of(sock):
    der = sock.getpeercert(binary_form=True)
    if not der:
        return None
    cn = ""
    for rdn in sock.getpeercert().get("subject", ()):
        for key, value in rdn:
            if key == "commonName":
                cn = value
    return Principal(hashlib.sha256(der).hexdigest(), cn)


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.do_handshake()  # TLS handshake in the worker thread, not the accept loop
        super().setup()

    def _send(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path in ("/.well-known/agent-card.json", "/.well-known/agent.json"):
            return self._send(200, agent_card())
        if self.path == "/health":
            return self._send(200, {"status": "ok"})
        self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/":
            return self._send(404, {"error": "not found"})
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        who = principal_of(self.request)
        if not who:
            return self._send(401, rpc_error(None, -32001, "Unauthorized: client certificate required"))
        try:
            req = json.loads(body or b"null")
        except ValueError:
            return self._send(200, rpc_error(None, -32700, "Parse error"))
        self._send(200, handle_rpc(who, req, self.headers.get("X-A2A-Agent")))


class TLSServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, addr, handler, ctx):
        super().__init__(addr, handler)
        self.ctx = ctx

    def get_request(self):
        sock, addr = self.socket.accept()
        sock.settimeout(30)
        return self.ctx.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), addr

    def handle_error(self, request, client_address):
        pass  # failed handshakes (no/invalid client cert) are expected noise


def tls_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(TLS_CERT, TLS_KEY)
    ctx.load_verify_locations(TLS_CA)
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


if __name__ == "__main__":
    db()
    print(f"A2A Broker on https://0.0.0.0:{PORT} (mTLS, db={DB_PATH}, admins={sorted(ADMIN_CNS)})", flush=True)
    TLSServer(("0.0.0.0", PORT), Handler, tls_context()).serve_forever()
