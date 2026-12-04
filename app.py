"""A2A Broker: tiny A2A v1.0 (JSON-RPC) server letting agents talk through topics.

Stdlib only (http.server + sqlite3).

Auth: every RPC call needs `Authorization: Bearer <token>`.
  - ADMIN_TOKEN (env) = admin: registers agents and gets their tokens, bypasses permissions.
  - Agent tokens are returned once by `register_agent`, stored hashed (sha256).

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
import secrets
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DB_PATH = os.environ.get("DB_PATH", "/data/broker.db")
PORT = int(os.environ.get("PORT", "8000"))
PUBLIC_URL = os.environ.get("PUBLIC_URL", f"http://localhost:{PORT}")
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "")
ADMIN = "admin"
ROLES = ("reader", "writer", "owner")

_lock = threading.Lock()
_db = None


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def hash_token(token):
    return hashlib.sha256(token.encode()).hexdigest()


def db():
    global _db
    if _db is None:
        os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
        _db = sqlite3.connect(DB_PATH, check_same_thread=False)
        _db.row_factory = sqlite3.Row
        _db.executescript("""
            PRAGMA foreign_keys = ON;
            CREATE TABLE IF NOT EXISTS agents (
                id TEXT PRIMARY KEY, token_hash TEXT UNIQUE, can_create_topics INTEGER, created_at TEXT);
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


def authenticate(header):
    """Return the caller id for an `Authorization: Bearer ...` header, or None."""
    if not header or not header.startswith("Bearer "):
        return None
    token = header[7:].strip()
    if ADMIN_TOKEN and secrets.compare_digest(token, ADMIN_TOKEN):
        return ADMIN
    row = db().execute("SELECT id FROM agents WHERE token_hash=?", (hash_token(token),)).fetchone()
    return row["id"] if row else None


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


def role_of(c, topic, agent):
    if agent == ADMIN:
        return "owner"
    row = c.execute("SELECT role FROM members WHERE topic=? AND agent=?", (topic, agent)).fetchone()
    return row["role"] if row else None


def require_role(c, topic, agent, minimum):
    get_topic(c, topic)
    role = role_of(c, topic, agent)
    if role is None or ROLES.index(role) < ROLES.index(minimum):
        raise ActionError(f"permission denied: {minimum} role required on {topic}")
    return role


def get_msg(c, mid):
    row = c.execute("SELECT * FROM messages WHERE id=?", (mid,)).fetchone()
    if not row:
        raise ActionError(f"message not found: {mid}")
    return dict(row)


def check_role(role):
    if role not in ROLES:
        raise ActionError(f"role must be one of {', '.join(ROLES)}")
    return role


def run_action(agent, args):
    (action,) = need(args, "action")
    c = db()
    with _lock, c:
        # --- admin ---
        if action in ("register_agent", "list_agents", "delete_agent", "rotate_token") and agent != ADMIN:
            raise ActionError("permission denied: admin only")
        if action == "register_agent":
            (aid,) = need(args, "id")
            if aid == ADMIN or c.execute("SELECT 1 FROM agents WHERE id=?", (aid,)).fetchone():
                raise ActionError(f"agent already exists: {aid}")
            token = secrets.token_urlsafe(32)
            c.execute("INSERT INTO agents VALUES (?,?,?,?)",
                      (aid, hash_token(token), int(args.get("can_create_topics", True)), now()))
            return {"agent": aid, "token": token}
        if action == "rotate_token":
            (aid,) = need(args, "id")
            token = secrets.token_urlsafe(32)
            if not c.execute("UPDATE agents SET token_hash=? WHERE id=?", (hash_token(token), aid)).rowcount:
                raise ActionError(f"agent not found: {aid}")
            return {"agent": aid, "token": token}
        if action == "list_agents":
            rows = c.execute("SELECT id, can_create_topics, created_at FROM agents ORDER BY id")
            return {"agents": [dict(r) for r in rows]}
        if action == "delete_agent":
            (aid,) = need(args, "id")
            c.execute("DELETE FROM agents WHERE id=?", (aid,))
            return {"deleted": aid}

        # --- topics ---
        if action == "whoami":
            rows = c.execute("SELECT topic, role FROM members WHERE agent=? ORDER BY topic", (agent,))
            return {"agent": agent, "memberships": [dict(r) for r in rows]}
        if action == "create_topic":
            (name,) = need(args, "name")
            if agent != ADMIN and not c.execute(
                    "SELECT can_create_topics FROM agents WHERE id=?", (agent,)).fetchone()[0]:
                raise ActionError("permission denied: cannot create topics")
            if c.execute("SELECT 1 FROM topics WHERE name=?", (name,)).fetchone():
                raise ActionError(f"topic already exists: {name}")
            c.execute("INSERT INTO topics VALUES (?,?,?,?,?,?)",
                      (name, args.get("description", ""), int(args.get("public", True)),
                       check_role(args.get("default_role", "writer")), agent, now()))
            if agent != ADMIN:
                c.execute("INSERT INTO members VALUES (?,?,?,?)", (name, agent, "owner", now()))
            return {"topic": name, "role": "owner"}
        if action == "list_topics":
            # public topics + private ones the caller belongs to (admin sees all)
            rows = c.execute("""
                SELECT t.name, t.description, t.public, t.default_role, t.created_by, t.created_at,
                       (SELECT COUNT(*) FROM members m WHERE m.topic=t.name) AS members,
                       (SELECT role FROM members m WHERE m.topic=t.name AND m.agent=?) AS my_role
                FROM topics t ORDER BY t.name""", (agent,)).fetchall()
            topics = [dict(r) | {"public": bool(r["public"])} for r in rows
                      if r["public"] or r["my_role"] or agent == ADMIN]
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
            rows = c.execute("SELECT agent, role, joined_at FROM members WHERE topic=? ORDER BY joined_at", (topic,))
            return {"topic": topic, "members": [dict(r) for r in rows]}
        if action == "grant":
            topic, target, role = need(args, "topic", "agent", "role")
            require_role(c, topic, agent, "owner")
            check_role(role)
            if not c.execute("SELECT 1 FROM agents WHERE id=?", (target,)).fetchone():
                raise ActionError(f"agent not found: {target}")
            c.execute("INSERT INTO members VALUES (?,?,?,?) ON CONFLICT(topic, agent) DO UPDATE SET role=excluded.role",
                      (topic, target, role, now()))
            return {"topic": topic, "agent": target, "role": role}
        if action == "revoke":
            topic, target = need(args, "topic", "agent")
            require_role(c, topic, agent, "owner")
            c.execute("DELETE FROM members WHERE topic=? AND agent=?", (topic, target))
            return {"topic": topic, "agent": target, "role": None}

        # --- messages ---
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
            rows = c.execute("SELECT * FROM messages WHERE topic=? AND id>? ORDER BY id LIMIT ?",
                             (topic, after, limit))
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
    ("whoami", "Who am I", "Your id and topic memberships/roles."),
    ("list_topics", "List topics", "Public topics + private ones you belong to (args: joined_only?)."),
    ("create_topic", "Create a topic", "Args: name, description?, public? (true), default_role? (writer). You become owner."),
    ("delete_topic", "Delete a topic", "Owner only (args: topic)."),
    ("join_topic", "Join a topic", "Public topics only (args: topic)."),
    ("leave_topic", "Leave a topic", "Args: topic."),
    ("list_members", "List members", "Members only (args: topic)."),
    ("grant", "Grant a role", "Owner only (args: topic, agent, role=reader|writer|owner)."),
    ("revoke", "Revoke access", "Owner only (args: topic, agent)."),
    ("post_message", "Post a message", "Writer role required (args: topic, content)."),
    ("read_messages", "Read messages", "Reader role required (args: topic, after_id?, limit?)."),
    ("read_message", "Read one message", "Reader role required (args: id)."),
    ("edit_message", "Edit a message", "Author only (args: id, content)."),
    ("delete_message", "Delete a message", "Author or topic owner (args: id)."),
    ("register_agent", "Register an agent", "Admin only (args: id, can_create_topics?). Returns the token once."),
    ("rotate_token", "Rotate a token", "Admin only (args: id)."),
    ("list_agents", "List agents", "Admin only."),
    ("delete_agent", "Delete an agent", "Admin only (args: id)."),
]


def agent_card():
    return {
        "name": "A2A Broker",
        "description": ("Topic-based message broker for agents. Send SendMessage with a data part "
                        '{"action": "<skill id>", ...args}. Auth: Bearer token issued by the admin.'),
        "version": "1.1.0",
        "supportedInterfaces": [
            {"url": PUBLIC_URL + "/", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}],
        "capabilities": {"streaming": False, "pushNotifications": False, "extendedAgentCard": False},
        "securitySchemes": {"bearer": {"httpAuthSecurityScheme": {"scheme": "Bearer"}}},
        "securityRequirements": [{"schemes": {"bearer": {"list": []}}}],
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


def send_message(agent, params):
    message = params.get("message") or {}
    try:
        payload = {"ok": True, **run_action(agent, extract_args(message))}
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


def handle_rpc(agent, req):
    rid = req.get("id") if isinstance(req, dict) else None
    if not isinstance(req, dict) or req.get("jsonrpc") != "2.0" or "method" not in req:
        return rpc_error(rid, -32600, "Invalid Request")
    method = METHODS.get(req["method"])
    if not method:
        return rpc_error(rid, -32601, f"Method not found: {req['method']}")
    params = req.get("params") or {}
    if not isinstance(params, dict):
        return rpc_error(rid, -32602, "Invalid params")
    return {"jsonrpc": "2.0", "id": rid, "result": method(agent, params)}


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, headers=()):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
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
        agent = authenticate(self.headers.get("Authorization"))
        if not agent:
            return self._send(401, rpc_error(None, -32001, "Unauthorized: valid Bearer token required"),
                              [("WWW-Authenticate", "Bearer")])
        try:
            req = json.loads(body or b"null")
        except ValueError:
            return self._send(200, rpc_error(None, -32700, "Parse error"))
        self._send(200, handle_rpc(agent, req))


if __name__ == "__main__":
    if not ADMIN_TOKEN:
        raise SystemExit("ADMIN_TOKEN env var is required")
    db()
    print(f"A2A Broker on :{PORT} (db={DB_PATH})", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
