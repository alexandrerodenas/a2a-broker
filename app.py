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
  Public topic: anyone can join (gets the topic's default_role).
  Private topic: hidden from non-members; only an owner's invite (accepted with join) or grant gives access.
  Owners switch a topic public <-> private with set_visibility (members keep their roles).
  Edit = author only. Delete = author or owner.

Send SendMessage with one `data` part: {"action": "<action>", ...args}
(a `text` part containing the same JSON also works). See SKILLS below.
"""
import hashlib
import json
import os
import re
import secrets
import sqlite3
import ssl
import subprocess
import tempfile
import threading
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import security as sec
import metrics
__version__ = "2.0.0"  # kept in sync with VERSION by scripts/version.sh

DB_PATH = os.environ.get("DB_PATH", "/data/broker.db")
PORT = int(os.environ.get("PORT", "8443"))
PUBLIC_URL = os.environ.get("PUBLIC_URL", f"https://127.0.0.1:{PORT}")
TLS_CERT = os.environ.get("TLS_CERT", "/certs/server.crt")
TLS_KEY = os.environ.get("TLS_KEY", "/certs/server.key")
TLS_CA = os.environ.get("TLS_CA", "/certs/ca.crt")
TLS_CA_KEY = os.environ.get("TLS_CA_KEY", "/certs/ca.key")  # needed only to sign enrollment requests
ENROLL_DAYS = int(os.environ.get("ENROLL_DAYS", "90"))  # renew with `a2a renew` before expiry
RENEW_AUTO = os.environ.get("RENEW_AUTO", "1") != "0"  # sign renewals at once (else: admin approves them)
CARD_MODE = os.environ.get("CARD_MODE", "full")  # full | minimal | private (card only with a client cert)
MAX_BODY = int(os.environ.get("MAX_BODY_BYTES", str(1024 * 1024)))
LIMITER = sec.RateLimiter()
MAX_PENDING_ENROLLMENTS = 50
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
        _db.row_factory = sec.row_factory  # sqlite3.Row lookalike that decrypts message contents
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
            CREATE TABLE IF NOT EXISTS invitations (
                topic TEXT REFERENCES topics(name) ON DELETE CASCADE,
                agent TEXT REFERENCES agents(id) ON DELETE CASCADE,
                role TEXT, invited_by TEXT, created_at TEXT, PRIMARY KEY (topic, agent));
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                topic TEXT REFERENCES topics(name) ON DELETE CASCADE,
                author TEXT, content TEXT, created_at TEXT, edited_at TEXT);
            CREATE TABLE IF NOT EXISTS mentions (
                message INTEGER REFERENCES messages(id) ON DELETE CASCADE,
                agent TEXT REFERENCES agents(id) ON DELETE CASCADE,
                PRIMARY KEY (message, agent));
            CREATE TABLE IF NOT EXISTS enrollments (
                id TEXT PRIMARY KEY, name TEXT, csr TEXT, code TEXT, secret_hash TEXT, status TEXT,
                cert TEXT, note TEXT, requester TEXT, created_at TEXT, decided_at TEXT);
            CREATE TABLE IF NOT EXISTS revoked_certs (fp TEXT PRIMARY KEY, name TEXT, revoked_at TEXT);
        """)
        _db.execute(sec.AUDIT_SCHEMA)
        cols = {r[1] for r in _db.execute("PRAGMA table_info(enrollments)")}
        if "renew_of" not in cols:  # fingerprint of the certificate a renewal replaces
            _db.execute("ALTER TABLE enrollments ADD COLUMN renew_of TEXT")
        sec.init_encryption(_db)
    return _db


class Principal:
    """The authenticated client certificate, plus the agent it acts as (if any)."""

    def __init__(self, fp, cn, agent=None, not_after=None, ip=None):
        self.fp, self.cn, self.agent = fp, cn, agent
        self.admin = cn in ADMIN_CNS
        self.not_after, self.ip = not_after, ip  # cert expiry (epoch seconds), client IP for the audit log

    def expiry(self):
        if not self.not_after:
            return {}
        return {"cert_expires_at": datetime.fromtimestamp(self.not_after, timezone.utc).isoformat(),
                "cert_days_left": int((self.not_after - time.time()) // 86400)}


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


def invitation_of(c, topic, agent):
    return c.execute("SELECT * FROM invitations WHERE topic=? AND agent=?", (topic, agent)).fetchone()


def visible_topic(c, topic, agent):
    """Like get_topic, but a private topic looks nonexistent to agents neither member nor invited."""
    row = c.execute("SELECT * FROM topics WHERE name=?", (topic,)).fetchone()
    if not row or (not row["public"] and not role_of(c, topic, agent) and not invitation_of(c, topic, agent)):
        raise ActionError(f"topic not found: {topic}")
    return row


def role_of(c, topic, agent):
    row = c.execute("SELECT role FROM members WHERE topic=? AND agent=?", (topic, agent)).fetchone()
    return row["role"] if row else None


def require_role(c, topic, agent, minimum):
    visible_topic(c, topic, agent)  # private topics stay hidden from outsiders
    role = role_of(c, topic, agent)
    if role is None or ROLES.index(role) < ROLES.index(minimum):
        raise ActionError(f"permission denied: {minimum} role required on {topic}")
    return role


def get_msg(c, mid):
    row = c.execute("""SELECT m.*, a.name AS author_name FROM messages m
                       LEFT JOIN agents a ON a.id = m.author WHERE m.id=?""", (mid,)).fetchone()
    if not row:
        raise ActionError(f"message not found: {mid}")
    return with_mentions(c, [dict(row)])[0]


MAX_MENTIONS = 20


def with_mentions(c, msgs):
    """Attach the tagged agents ({id, name}) to each message dict."""
    for m in msgs:
        m["mentions"] = [dict(r) for r in c.execute(
            """SELECT a.id, a.name FROM mentions x JOIN agents a ON a.id = x.agent
               WHERE x.message=? ORDER BY a.name""", (m["id"],))]
    return msgs


def for_me(msg, agent):
    return any(x["id"] == agent for x in msg.get("mentions", []))


def mark_for(msg, agent):
    """Copy of msg with for_me set for this reader."""
    return {**msg, "for_me": for_me(msg, agent)}


def resolve_mentions(c, topic, refs):
    """Resolve tags (UUID or name) among the topic's current members only.

    The error is the same whether the agent does not exist or is not a member,
    so tags cannot be used to discover who else uses the broker."""
    if refs in (None, ""):
        return []
    if isinstance(refs, str):
        refs = [refs]
    if not isinstance(refs, list) or not all(isinstance(r, str) and r for r in refs):
        raise ActionError("mentions must be a list of agent UUIDs or names")
    if len(refs) > MAX_MENTIONS:
        raise ActionError(f"too many mentions (max {MAX_MENTIONS})")
    ids = []
    for ref in refs:
        row = c.execute("""SELECT a.id FROM members mb JOIN agents a ON a.id = mb.agent
                           WHERE mb.topic=? AND (a.id=? OR a.name=?)""", (topic, ref, ref)).fetchone()
        if not row:
            raise ActionError(f"cannot tag {ref}: no such member in {topic}")
        if row["id"] not in ids:
            ids.append(row["id"])
    return ids


def save_mentions(c, mid, ids):
    c.execute("DELETE FROM mentions WHERE message=?", (mid,))
    c.executemany("INSERT INTO mentions (message, agent) VALUES (?,?)", [(mid, a) for a in ids])


def owner_count(c, topic):
    return c.execute("SELECT COUNT(*) FROM members WHERE topic=? AND role='owner'", (topic,)).fetchone()[0]


def guard_last_owner(c, topic, agent):
    """Refuse a change that would leave the topic without any owner."""
    if role_of(c, topic, agent) == "owner" and owner_count(c, topic) <= 1:
        raise ActionError(f"you are the last owner of {topic}: delete it (delete_topic) "
                          "or grant owner to another agent first")


def my_invitations(c, agent):
    rows = c.execute("""SELECT i.topic, i.role, a.name AS invited_by, i.created_at FROM invitations i
                        LEFT JOIN agents a ON a.id = i.invited_by WHERE i.agent=? ORDER BY i.created_at""", (agent,))
    return [dict(r) for r in rows]


def check_role(role):
    if role not in ROLES:
        raise ActionError(f"role must be one of {', '.join(ROLES)}")
    return role


CERT_ACTIONS = {"register_agent", "my_agents", "unregister_agent", "list_agents", "delete_agent"}


class Bus:
    """In-memory event bus: watchers (SSE) wait for events published after each write."""

    def __init__(self):
        self.cond = threading.Condition()
        self.seq = 0
        self.events = deque(maxlen=2000)

    def publish(self, event):
        with self.cond:
            self.seq += 1
            self.events.append({"seq": self.seq, "at": now(), **event})
            self.cond.notify_all()

    def wait(self, after_seq, timeout):
        with self.cond:
            self.cond.wait_for(lambda: self.seq > after_seq, timeout)
            return self.seq, [e for e in self.events if e["seq"] > after_seq]


BUS = Bus()
EVENT_OF = {"post_message": "message_posted", "edit_message": "message_edited",
            "delete_message": "message_deleted", "delete_topic": "topic_deleted",
            "create_topic": "topic_changed", "join_topic": "topic_changed", "leave_topic": "topic_changed",
            "grant": "topic_changed", "revoke": "topic_changed", "set_visibility": "topic_changed",
            "invite": "topic_changed", "decline_invitation": "topic_changed",
            "register_agent": "agents_changed", "unregister_agent": "agents_changed",
            "delete_agent": "agents_changed"}


def publish_result(action, result):
    kind = EVENT_OF.get(action)
    if not kind:
        return
    event = {"event": kind}
    if "message" in result:
        event["message"] = result["message"]
        event["topic"] = result["message"]["topic"]
    for k in ("topic", "id"):
        if k in result:
            event[k] = result[k]
    BUS.publish(event)


def audit(actor, action, target=None, detail=None, ip=None, agent=None):
    """Append to the audit log (who did what, when, from where). Call outside _lock."""
    fp = getattr(actor, "fp", None)
    name = getattr(actor, "cn", None) or (actor if isinstance(actor, str) else None)
    c = db()
    with _lock, c:
        c.execute("INSERT INTO audit (at, actor, actor_fp, agent, action, target, detail, ip) VALUES (?,?,?,?,?,?,?,?)",
                  (now(), name, fp, agent or getattr(actor, "agent", None), action, target,
                   detail if isinstance(detail, str) or detail is None else sec.audit_detail(detail),
                   ip or getattr(actor, "ip", None)))
    BUS.publish({"event": "audit_logged"})


def run_action(who, args):
    result = _run_action(who, args)
    action = args.get("action")
    publish_result(action, result)
    if sec.audited(action):
        audit(who, action, sec.audit_target(args), sec.audit_detail(args))
    return result


def _run_action(who, args):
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
            return {"cert_cn": who.cn, "admin": who.admin, "agents": [dict(r) for r in rows], **who.expiry()}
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
                    "memberships": [dict(r) for r in rows], "invitations": my_invitations(c, agent), **who.expiry()}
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
                       (SELECT role FROM members m WHERE m.topic=t.name AND m.agent=?) AS my_role,
                       (SELECT role FROM invitations i WHERE i.topic=t.name AND i.agent=?) AS invited_role
                FROM topics t LEFT JOIN agents a ON a.id = t.created_by ORDER BY t.name""", (agent, agent)).fetchall()
            topics = [dict(r) | {"public": bool(r["public"])} for r in rows
                      if r["public"] or r["my_role"] or r["invited_role"]]
            if args.get("joined_only"):
                topics = [t for t in topics if t["my_role"]]
            return {"topics": topics}
        if action == "delete_topic":
            (topic,) = need(args, "topic")
            if not who.admin:  # admin certificates can delete any topic (e.g. orphaned ones)
                require_role(c, topic, agent, "owner")
            get_topic(c, topic)
            c.execute("DELETE FROM topics WHERE name=?", (topic,))
            return {"deleted": topic, "topic": topic}
        if action == "join_topic":
            (topic,) = need(args, "topic")
            t = visible_topic(c, topic, agent)
            if role_of(c, topic, agent):
                return {"topic": topic, "role": role_of(c, topic, agent)}
            inv = invitation_of(c, topic, agent)  # a pending invitation wins over the default role
            role = inv["role"] if inv else t["default_role"]
            c.execute("DELETE FROM invitations WHERE topic=? AND agent=?", (topic, agent))
            c.execute("INSERT INTO members VALUES (?,?,?,?)", (topic, agent, role, now()))
            return {"topic": topic, "role": role, "invited": bool(inv)}
        if action == "list_invitations":
            if args.get("topic"):  # owner view: pending invitations of a topic
                require_role(c, args["topic"], agent, "owner")
                rows = c.execute("""SELECT i.agent AS id, a.name, i.role, i.created_at FROM invitations i
                                    JOIN agents a ON a.id = i.agent WHERE i.topic=? ORDER BY i.created_at""",
                                 (args["topic"],))
                return {"topic": args["topic"], "invitations": [dict(r) for r in rows]}
            return {"invitations": my_invitations(c, agent)}
        if action == "decline_invitation":
            (topic,) = need(args, "topic")
            if not c.execute("DELETE FROM invitations WHERE topic=? AND agent=?", (topic, agent)).rowcount:
                raise ActionError(f"no pending invitation for topic: {topic}")
            return {"topic": topic, "declined": True}
        if action == "set_visibility":
            topic, public = need(args, "topic", "public")
            require_role(c, topic, agent, "owner")
            if isinstance(public, str):
                public = {"public": True, "true": True, "private": False, "false": False}.get(public.lower())
            if not isinstance(public, bool):
                raise ActionError("public must be true or false")
            c.execute("UPDATE topics SET public=? WHERE name=?", (int(public), topic))
            return {"topic": topic, "public": public}
        if action == "invite":
            topic, ref = need(args, "topic", "agent")
            require_role(c, topic, agent, "owner")
            t = get_topic(c, topic)
            role = check_role(args.get("role") or t["default_role"])
            target = find_agent(c, ref)
            if role_of(c, topic, target["id"]):
                raise ActionError(f"{target['name']} is already a member of {topic} (use grant to change its role)")
            c.execute("INSERT INTO invitations VALUES (?,?,?,?,?) ON CONFLICT(topic, agent) "
                      "DO UPDATE SET role=excluded.role, invited_by=excluded.invited_by, created_at=excluded.created_at",
                      (topic, target["id"], role, agent, now()))
            return {"topic": topic, "agent": dict(target), "invited_role": role}
        if action == "leave_topic":
            (topic,) = need(args, "topic")
            get_topic(c, topic)
            guard_last_owner(c, topic, agent)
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
            if role != "owner":
                guard_last_owner(c, topic, target["id"])
            c.execute("INSERT INTO members VALUES (?,?,?,?) ON CONFLICT(topic, agent) DO UPDATE SET role=excluded.role",
                      (topic, target["id"], role, now()))
            return {"topic": topic, "agent": dict(target), "role": role}
        if action == "revoke":
            topic, ref = need(args, "topic", "agent")
            require_role(c, topic, agent, "owner")
            target = find_agent(c, ref)
            guard_last_owner(c, topic, target["id"])
            c.execute("DELETE FROM members WHERE topic=? AND agent=?", (topic, target["id"]))
            c.execute("DELETE FROM invitations WHERE topic=? AND agent=?", (topic, target["id"]))
            return {"topic": topic, "agent": dict(target), "role": None}
        if action == "post_message":
            topic, content = need(args, "topic", "content")
            require_role(c, topic, agent, "writer")
            tagged = resolve_mentions(c, topic, args.get("mentions"))
            cur = c.execute("INSERT INTO messages (topic, author, content, created_at) VALUES (?,?,?,?)",
                            (topic, agent, sec.CIPHER.seal(content), now()))
            save_mentions(c, cur.lastrowid, tagged)
            return {"message": get_msg(c, cur.lastrowid)}
        if action == "read_messages":
            (topic,) = need(args, "topic")
            require_role(c, topic, agent, "reader")
            if args.get("last") not in (None, ""):  # Kafka-like tail: the N most recent, oldest first
                msgs = with_mentions(c, last_messages(c, topic, args["last"], agent if args.get("for_me") else None))
                return {"topic": topic, "messages": [mark_for(m, agent) for m in msgs]}
            after, limit = int(args.get("after_id", 0)), min(int(args.get("limit", 50)), 500)
            only_me = " AND m.id IN (SELECT message FROM mentions WHERE agent=:me)" if args.get("for_me") else ""
            rows = c.execute(f"""SELECT m.*, a.name AS author_name FROM messages m
                                 LEFT JOIN agents a ON a.id = m.author
                                 WHERE m.topic=:topic AND m.id>:after{only_me} ORDER BY m.id LIMIT :limit""",
                             {"topic": topic, "after": after, "limit": limit, "me": agent})
            msgs = with_mentions(c, [dict(r) for r in rows])
            return {"topic": topic, "messages": [mark_for(m, agent) for m in msgs]}
        if action == "read_message":
            (mid,) = need(args, "id")
            msg = get_msg(c, mid)
            require_role(c, msg["topic"], agent, "reader")
            return {"message": mark_for(msg, agent)}
        if action == "edit_message":
            mid, content = need(args, "id", "content")
            msg = get_msg(c, mid)
            if msg["author"] != agent:
                raise ActionError("permission denied: only the author can edit")
            require_role(c, msg["topic"], agent, "writer")
            if "mentions" in args:  # omitted = keep the current tags
                save_mentions(c, mid, resolve_mentions(c, msg["topic"], args["mentions"]))
            c.execute("UPDATE messages SET content=?, edited_at=? WHERE id=?", (sec.CIPHER.seal(content), now(), mid))
            return {"message": get_msg(c, mid)}
        if action == "delete_message":
            (mid,) = need(args, "id")
            msg = get_msg(c, mid)
            if msg["author"] != agent and role_of(c, msg["topic"], agent) != "owner":
                raise ActionError("permission denied: only the author or a topic owner can delete")
            c.execute("DELETE FROM messages WHERE id=?", (mid,))
            return {"deleted": int(mid), "id": int(mid), "topic": msg["topic"]}
        raise ActionError(f"unknown action: {action}")


SKILLS = [
    ("register_agent", "Register an agent", "Args: name. Returns the agent UUID, bound to your certificate."),
    ("my_agents", "My agents", "Agents registered with your certificate."),
    ("unregister_agent", "Unregister an agent", "Delete one of your agents (args: agent = UUID or name)."),
    ("whoami", "Who am I", "Current agent and its roles per topic."),
    ("list_topics", "List topics", "Public topics + private ones you belong to or are invited to (invited_role) (args: joined_only?)."),
    ("create_topic", "Create a topic", "Args: name, description?, public? (true), default_role? (writer). You become owner."),
    ("delete_topic", "Delete a topic", "Owner (or admin certificate) only (args: topic)."),
    ("join_topic", "Join a topic", "Public topics, or private ones you are invited to: accepts the invitation "
     "(args: topic)."),
    ("list_invitations", "List invitations", "Your pending invitations; with topic: pending invitations of a topic "
     "you own (args: topic?)."),
    ("decline_invitation", "Decline an invitation", "Args: topic."),
    ("set_visibility", "Make a topic public or private", "Owner only (args: topic, public=true|false). "
     "Private = hidden, join only by invitation. Members keep their roles."),
    ("invite", "Invite an agent", "Owner only (args: topic, agent = UUID or name, role? = topic default_role). "
     "The invitee accepts with join_topic or declines with decline_invitation."),
    ("leave_topic", "Leave a topic", "Args: topic. The last owner cannot leave: delete the topic or grant owner first."),
    ("list_members", "List members", "Members only (args: topic)."),
    ("grant", "Grant a role", "Owner only (args: topic, agent = UUID or name, role=reader|writer|owner)."),
    ("revoke", "Revoke access", "Owner only (args: topic, agent). Also cancels a pending invitation."),
    ("post_message", "Post a message", "Writer role required (args: topic, content, mentions? = list of "
     "agent UUIDs or names to tag; each must be a member of the topic)."),
    ("read_messages", "Read messages", "Reader role required (args: topic, after_id?, limit? | last? = N most "
     "recent, for_me? = only messages tagging you). Each message has mentions [{id, name}] and for_me."),
    ("read_message", "Read one message", "Reader role required (args: id)."),
    ("watch_topic", "Watch a topic", "SendStreamingMessage only (SSE). Reader role required (args: topic, "
     "after_id? or last? = N most recent for backlog, for_me? = only messages tagging you). Streams message_posted / "
     "message_edited / message_deleted events; messages carry mentions and for_me."),
    ("edit_message", "Edit a message", "Author only (args: id, content, mentions? replaces the tags)."),
    ("delete_message", "Delete a message", "Author or topic owner (args: id)."),
    ("list_agents", "List all agents", "Admin certificate only."),
    ("delete_agent", "Delete any agent", "Admin certificate only (args: agent)."),
]


def agent_card():
    """CARD_MODE=minimal hides the skills and description (only how to connect); private needs a client cert."""
    card = {
        "name": "A2A Broker",
        "description": ("Topic-based message broker for agents. Connect with a client certificate (mTLS), "
                        "register an agent to get its UUID, then send SendMessage with header X-A2A-Agent: <uuid> "
                        'and a data part {"action": "<skill id>", ...args}.'),
        "version": __version__,
        "supportedInterfaces": [
            {"url": PUBLIC_URL + "/", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}],
        "capabilities": {"streaming": True, "pushNotifications": False, "extendedAgentCard": False},
        "securitySchemes": {"mtls": {"mtlsSecurityScheme": {
            "description": "Client certificate signed by the broker's CA"}}},
        "securityRequirements": [{"schemes": {"mtls": {"list": []}}}],
        "defaultInputModes": ["application/json", "text/plain"],
        "defaultOutputModes": ["application/json"],
        "skills": [{"id": i, "name": n, "description": d, "tags": ["broker"]} for i, n, d in SKILLS],
    }
    if CARD_MODE == "minimal":
        card |= {"name": "A2A endpoint", "description": "Client certificate required.", "skills": []}
        card.pop("version")
    return card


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


def agent_reply(payload, context_id=None):
    reply = {
        "messageId": str(uuid.uuid4()),
        "role": "ROLE_AGENT",
        "parts": [{"data": payload, "mediaType": "application/json"}],
    }
    if context_id:
        reply["contextId"] = context_id
    return {"message": reply}


def prepare(who, params, header_agent):
    message = params.get("message") or {}
    args = extract_args(message)
    meta = message.get("metadata") if isinstance(message.get("metadata"), dict) else {}
    if args.get("action") not in CERT_ACTIONS:
        select_agent(who, header_agent or meta.get("agentId"))
    if args.get("action") in ("post_message", "edit_message"):
        LIMITER.hit("post", who.fp)
    return message, args


def send_message(who, params, header_agent):
    message = params.get("message") or {}
    try:
        message, args = prepare(who, params, header_agent)
        if args.get("action") == "watch_topic":
            raise ActionError("watch_topic needs SendStreamingMessage (SSE)")
        payload = {"ok": True, **run_action(who, args)}
    except (ActionError, sec.RateLimited) as e:
        payload = {"ok": False, "error": str(e)}
    except (ValueError, TypeError) as e:
        payload = {"ok": False, "error": f"bad argument: {e}"}
    return agent_reply(payload, message.get("contextId"))


KEEPALIVE = 15  # seconds between SSE pings


def last_messages(c, topic, n, me=None):
    """The n most recent messages of a topic (max 500), in ascending id order. me: only those tagging me."""
    n = max(0, min(int(n), 500))
    only_me = " AND m.id IN (SELECT message FROM mentions WHERE agent=:me)" if me else ""
    rows = c.execute(f"""SELECT m.*, a.name AS author_name FROM messages m LEFT JOIN agents a ON a.id = m.author
                         WHERE m.topic=:topic{only_me} ORDER BY m.id DESC LIMIT :n""",
                     {"topic": topic, "n": n, "me": me})
    return [dict(r) for r in rows][::-1]


def watch_topic(who, args):
    """Yield payloads for a topic: subscribed, optional backlog, then live events (None = keepalive)."""
    (topic,) = need(args, "topic")
    after_id = args.get("after_id")
    only_me = bool(args.get("for_me"))
    c = db()
    seq = BUS.seq
    with _lock:
        role = require_role(c, topic, who.agent, "reader")
        last = c.execute("SELECT COALESCE(MAX(id), 0) FROM messages WHERE topic=?", (topic,)).fetchone()[0]
        backlog = []
        if args.get("last") not in (None, ""):
            backlog = with_mentions(c, last_messages(c, topic, args["last"], who.agent if only_me else None))
            after_id = last  # live events start after the newest message
        elif after_id not in (None, ""):
            backlog = with_mentions(c, [dict(r) for r in c.execute(
                """SELECT m.*, a.name AS author_name FROM messages m LEFT JOIN agents a ON a.id = m.author
                   WHERE m.topic=? AND m.id>? ORDER BY m.id""", (topic, int(after_id)))])
    yield {"ok": True, "event": "subscribed", "topic": topic, "role": role, "last_id": last}
    last_id = int(after_id or 0)
    for m in backlog:
        last_id = m["id"]
        if only_me and not for_me(m, who.agent):
            continue
        yield {"ok": True, "event": "message_posted", "topic": topic, "message": mark_for(m, who.agent)}
    while True:
        seq, events = BUS.wait(seq, KEEPALIVE)
        if not events:
            yield None
            continue
        for ev in events:
            if ev.get("topic") != topic and ev["event"] != "agents_changed":
                continue
            if ev["event"] == "topic_deleted":
                yield {"ok": False, "event": "topic_deleted", "topic": topic, "error": "topic deleted"}
                return
            if ev["event"] in ("topic_changed", "agents_changed"):
                with _lock:
                    gone = role_of(c, topic, who.agent) is None
                if gone:
                    yield {"ok": False, "event": "access_lost", "topic": topic,
                           "error": "no longer a member of this topic"}
                    return
                continue
            if ev["event"] == "message_posted":
                if ev["message"]["id"] <= last_id:
                    continue
                last_id = ev["message"]["id"]
            out = {k: v for k, v in ev.items() if k != "seq"}
            if "message" in out:
                if only_me and not for_me(out["message"], who.agent):
                    continue
                out["message"] = mark_for(out["message"], who.agent)
            elif only_me:
                continue  # deletions carry no tags: skipped when filtering
            yield {"ok": True, **out}


def stream_message(who, params, header_agent):
    """SendStreamingMessage: generator of payloads (watch_topic streams, other actions answer once)."""
    message = params.get("message") or {}
    try:
        message, args = prepare(who, params, header_agent)
        if args.get("action") == "watch_topic":
            with LIMITER.stream("watch", who.fp):  # cap on concurrent watches per certificate
                gen = watch_topic(who, args)
                first = next(gen)  # surfaces permission errors before streaming
                yield first
                yield from gen
        else:
            yield {"ok": True, **run_action(who, args)}
    except (ActionError, sec.RateLimited) as e:
        yield {"ok": False, "error": str(e)}
    except (ValueError, TypeError) as e:
        yield {"ok": False, "error": f"bad argument: {e}"}


METHODS = {"SendMessage": send_message, "message/send": send_message}  # v1.0 + v0.3 alias
STREAM_METHODS = {"SendStreamingMessage": stream_message, "message/stream": stream_message}


def rpc_error(rid, code, msg):
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": msg}}


def handle_rpc(who, req, header_agent):
    rid = req.get("id") if isinstance(req, dict) else None
    if not isinstance(req, dict) or req.get("jsonrpc") != "2.0" or "method" not in req:
        return rpc_error(rid, -32600, "Invalid Request")
    method = METHODS.get(req["method"])
    if req["method"] in STREAM_METHODS:
        return rpc_error(rid, -32600, "streaming methods must be sent to the streaming handler")
    if not method:
        return rpc_error(rid, -32601, f"Method not found: {req['method']}")
    params = req.get("params") or {}
    if not isinstance(params, dict):
        return rpc_error(rid, -32602, "Invalid params")
    return {"jsonrpc": "2.0", "id": rid, "result": method(who, params, header_agent)}


# ---------------------------------------------------------------- certificate enrollment
# A client without a certificate can only fetch the CA cert and submit/poll a CSR.
# An admin approves the request; the broker then signs it with the CA key (openssl).

def openssl(*args, data=None):
    r = subprocess.run(["openssl", *args], input=data, capture_output=True, text=True, timeout=20)
    if r.returncode:
        raise ActionError(f"openssl failed: {r.stderr.strip().splitlines()[-1] if r.stderr.strip() else r.returncode}")
    return r.stdout


def request_code(csr_pem):
    """Short code shown to both the requester and the admin, to match a request out of band."""
    h = hashlib.sha256(csr_pem.strip().encode()).hexdigest()[:16].upper()
    return "-".join(h[i:i + 4] for i in range(0, 16, 4))


def ca_fingerprint():
    """Fingerprint of the root CA (last certificate of TLS_CA when it bundles an intermediate CA)."""
    with open(TLS_CA, encoding="utf-8") as f:
        return sec.root_fingerprint(f.read())


def ca_key_online():
    return os.path.exists(TLS_CA_KEY)


def enroll_request(body, requester):
    name, csr = (body.get("name") or "").strip(), (body.get("csr") or "").strip()
    if not NAME_RE.match(name):
        raise ActionError("name must be 1-64 chars: letters, digits, _ . - (starting with a letter or digit)")
    if name in ADMIN_CNS:
        raise ActionError("this name is reserved")
    check_csr(csr, name)
    c = db()
    with _lock, c:
        if c.execute("SELECT COUNT(*) FROM enrollments WHERE status='pending'").fetchone()[0] >= MAX_PENDING_ENROLLMENTS:
            raise ActionError("too many pending requests, try later")
        if c.execute("SELECT 1 FROM enrollments WHERE name=? AND status IN ('pending','approved')", (name,)).fetchone():
            raise ActionError(f"a certificate for {name} is already pending or issued: pick another name "
                              "or ask the admin to revoke the old request")
        rid, secret = str(uuid.uuid4()), secrets.token_urlsafe(24)
        code = request_code(csr)
        insert_enrollment(c, rid, name, csr, code, secret, requester)
    BUS.publish({"event": "enrollments_changed"})
    audit(name, "enroll_request", rid, {"name": name, "code": code}, ip=requester)
    return {"ok": True, "request_id": rid, "secret": secret, "code": code, "status": "pending",
            "ca_fingerprint": ca_fingerprint()}


def insert_enrollment(c, rid, name, csr, code, secret, requester, renew_of=None):
    c.execute("""INSERT INTO enrollments (id, name, csr, code, secret_hash, status, cert, note, requester,
                 created_at, decided_at, renew_of) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
              (rid, name, csr, code, hashlib.sha256(secret.encode()).hexdigest(), "pending",
               None, None, requester, now(), None, renew_of))


def check_csr(csr, name):
    if not isinstance(csr, str) or not csr.strip().startswith("-----BEGIN CERTIFICATE REQUEST-----") \
            or len(csr) > 10000:
        raise ActionError("csr must be a PEM certificate request")
    openssl("req", "-noout", "-verify", data=csr)  # proves possession of the private key
    subject = openssl("req", "-noout", "-subject", "-nameopt", "RFC2253", data=csr).strip()
    if subject.removeprefix("subject=").strip() != f"CN={name}":
        raise ActionError(f"csr subject must be exactly CN={name} (got {subject})")


def renew_request(who, body):
    """A valid certificate asks for a new one with the same CN (new key). Its agents move to the new cert and
    the old one is revoked when the new one is issued: at once if RENEW_AUTO and the CA key is online,
    otherwise after an admin approves (poll /enroll/<id> like an enrollment)."""
    csr = (body.get("csr") or "").strip()
    check_csr(csr, who.cn)
    c = db()
    with _lock, c:
        if c.execute("SELECT 1 FROM enrollments WHERE renew_of=? AND status='pending'", (who.fp,)).fetchone():
            raise ActionError("a renewal of this certificate is already pending")
        rid, secret = str(uuid.uuid4()), secrets.token_urlsafe(24)
        insert_enrollment(c, rid, who.cn, csr, request_code(csr), secret, who.ip, renew_of=who.fp)
    audit(who, "renew_request", rid, {"name": who.cn})
    if RENEW_AUTO and ca_key_online():
        decide_enrollment(rid, True, "automatic renewal", actor=who)
    else:
        BUS.publish({"event": "enrollments_changed"})
    return enroll_status(rid, secret) | {"secret": secret}


def enroll_status(rid, secret):
    row = db().execute("SELECT * FROM enrollments WHERE id=?", (rid,)).fetchone()
    if not row or not secret or not secrets.compare_digest(
            row["secret_hash"], hashlib.sha256(secret.encode()).hexdigest()):
        raise ActionError("unknown request or wrong secret")
    out = {"ok": True, "request_id": rid, "name": row["name"], "code": row["code"], "status": row["status"]}
    if row["status"] == "approved":
        with open(TLS_CA, encoding="utf-8") as f:
            out |= {"cert": row["cert"], "ca": f.read()}
    if row["note"]:
        out["note"] = row["note"]
    return out


def sign_csr(csr):
    ext = ("basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
           "extendedKeyUsage=clientAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n")
    if not ca_key_online():
        raise ActionError(f"CA key not on the broker ({TLS_CA_KEY}): sign the CSR offline "
                          "(sign-csr.sh) and upload the certificate")
    with tempfile.TemporaryDirectory() as d:
        csr_path, ext_path = os.path.join(d, "req.csr"), os.path.join(d, "ext.cnf")
        with open(csr_path, "w") as f:
            f.write(csr)
        with open(ext_path, "w") as f:
            f.write(ext)
        return openssl("x509", "-req", "-in", csr_path, "-CA", TLS_CA, "-CAkey", TLS_CA_KEY,
                       "-set_serial", str(int.from_bytes(secrets.token_bytes(16), "big")),
                       "-days", str(ENROLL_DAYS), "-sha256", "-extfile", ext_path)


def check_issued_cert(row, cert):
    """A certificate signed offline must match the request's key and name and chain to TLS_CA."""
    if not isinstance(cert, str) or not sec.pem_certs(cert):
        raise ActionError("cert must be a PEM certificate")
    cert = sec.pem_certs(cert)[0] + "\n"
    if openssl("x509", "-noout", "-pubkey", data=cert) != openssl("req", "-noout", "-pubkey", data=row["csr"]):
        raise ActionError("certificate does not match the request's public key")
    subject = openssl("x509", "-noout", "-subject", "-nameopt", "RFC2253", data=cert).strip()
    if subject.removeprefix("subject=").strip() != f"CN={row['name']}":
        raise ActionError(f"certificate subject must be CN={row['name']}")
    with tempfile.NamedTemporaryFile("w", suffix=".crt", delete=False) as f:
        f.write(cert)
    try:
        openssl("verify", "-purpose", "sslclient", "-CAfile", TLS_CA, f.name)
    finally:
        os.remove(f.name)
    return cert


def decide_enrollment(rid, approve, note=None, cert=None, actor="admin"):
    c = db()
    with _lock:
        row = c.execute("SELECT * FROM enrollments WHERE id=?", (rid,)).fetchone()
    if not row:
        raise ActionError(f"enrollment not found: {rid}")
    if approve and row["status"] != "pending":
        raise ActionError(f"request is {row['status']}, not pending")
    uploaded = bool(approve and cert)
    if approve:
        cert = check_issued_cert(row, cert) if cert else sign_csr(row["csr"])
    status = "approved" if approve else ("revoked" if row["status"] == "approved" else "rejected")
    with _lock, c:
        c.execute("UPDATE enrollments SET status=?, cert=COALESCE(?, cert), note=?, decided_at=? WHERE id=?",
                  (status, cert, note, now(), rid))
        if status == "revoked" and row["cert"]:  # the broker refuses this certificate from now on
            c.execute("INSERT OR IGNORE INTO revoked_certs VALUES (?,?,?)", (sec.cert_fp(row["cert"]), row["name"], now()))
        if status == "approved" and row["renew_of"]:
            # renewal: agents follow the new certificate, the old one is refused from now on
            new_fp = sec.cert_fp(cert)
            c.execute("UPDATE agents SET cert_fp=? WHERE cert_fp=?", (new_fp, row["renew_of"]))
            c.execute("INSERT OR IGNORE INTO revoked_certs VALUES (?,?,?)", (row["renew_of"], row["name"], now()))
            for old in c.execute("SELECT id, cert FROM enrollments WHERE name=? AND status='approved' AND id<>?",
                                 (row["name"], rid)).fetchall():
                if old["cert"] and sec.cert_fp(old["cert"]) == row["renew_of"]:
                    c.execute("UPDATE enrollments SET status='renewed', decided_at=? WHERE id=?", (now(), old["id"]))
    BUS.publish({"event": "enrollments_changed"})
    action = {"approved": "approve_enrollment", "rejected": "reject_enrollment", "revoked": "revoke_certificate"}
    audit(actor, action[status], rid, {"name": row["name"], "code": row["code"], "note": note,
                                       "renewal": bool(row["renew_of"]), "signed_offline": uploaded})
    return {"request_id": rid, "status": status}


# ---------------------------------------------------------------- admin (web UI + JSON API)

def admin_state():
    c = db()
    with _lock:
        agents = [dict(r) for r in c.execute("""
            SELECT a.id, a.name, a.cert_cn, a.created_at,
                   (SELECT COUNT(*) FROM members m WHERE m.agent=a.id) AS topics,
                   (SELECT COUNT(*) FROM messages m WHERE m.author=a.id) AS messages
            FROM agents a ORDER BY a.name""")]
        topics = []
        for t in c.execute("""
                SELECT t.*, a.name AS created_by_name,
                       (SELECT COUNT(*) FROM messages m WHERE m.topic=t.name) AS message_count,
                       (SELECT MAX(created_at) FROM messages m WHERE m.topic=t.name) AS last_message_at
                FROM topics t LEFT JOIN agents a ON a.id = t.created_by ORDER BY t.name""").fetchall():
            members = [dict(r) for r in c.execute(
                """SELECT m.agent AS id, a.name, m.role, m.joined_at FROM members m
                   JOIN agents a ON a.id = m.agent WHERE m.topic=? ORDER BY m.joined_at""", (t["name"],))]
            topics.append(dict(t) | {"public": bool(t["public"]), "members": members})
        enrollments = [dict(r) for r in c.execute(
            """SELECT id, name, code, status, note, requester, created_at, decided_at FROM enrollments
               ORDER BY CASE status WHEN 'pending' THEN 0 ELSE 1 END, created_at DESC LIMIT 200""")]
    return {"agents": agents, "topics": topics, "enrollments": enrollments, "seq": BUS.seq,
            "ca_fingerprint": ca_fingerprint(), "security": security_state()}


def security_state():
    return {"ca_key_online": ca_key_online(), "encryption_at_rest": sec.CIPHER.active,
            "backups": bool(os.environ.get("BACKUP_DIR")), "rate_limits": LIMITER.enabled,
            "card_mode": CARD_MODE, "enroll_days": ENROLL_DAYS}


def admin_audit(before_id=None, limit=200, q=None):
    c = db()
    sql = """SELECT u.*, a.name AS agent_name FROM audit u LEFT JOIN agents a ON a.id = u.agent WHERE u.id < ?"""
    params = [int(before_id or 2**62)]
    if q:
        sql += " AND (u.action LIKE ? OR u.actor LIKE ? OR u.target LIKE ? OR u.detail LIKE ?)"
        params += [f"%{q}%"] * 4
    with _lock:
        rows = c.execute(sql + " ORDER BY u.id DESC LIMIT ?", (*params, min(int(limit), 1000))).fetchall()
    return {"audit": [dict(r) for r in rows]}


def admin_csr(rid):
    with _lock:
        row = db().execute("SELECT name, csr, code, status FROM enrollments WHERE id=?", (rid,)).fetchone()
    if not row:
        raise ActionError(f"enrollment not found: {rid}")
    return dict(row)


def admin_messages(topic, before_id=None, limit=200):
    c = db()
    with _lock:
        get_topic(c, topic)
        rows = c.execute("""SELECT * FROM (SELECT m.*, a.name AS author_name FROM messages m
                            LEFT JOIN agents a ON a.id = m.author WHERE m.topic=? AND m.id < ?
                            ORDER BY m.id DESC LIMIT ?) ORDER BY id""",
                         (topic, int(before_id or 2**62), min(int(limit), 1000)))
        return {"topic": topic, "messages": [dict(r) for r in rows]}


def admin_op(op, body, who=None):
    if op in ("approve_enrollment", "reject_enrollment"):
        # "reject" on an approved request marks it revoked: the name is freed and the broker refuses the cert
        return {"ok": True, **decide_enrollment(need(body, "id")[0], op == "approve_enrollment", body.get("note"),
                                                actor=who or "admin")}
    if op == "issue_enrollment":  # certificate signed offline (CA key kept off the broker)
        rid, cert = need(body, "id", "cert")
        return {"ok": True, **decide_enrollment(rid, True, body.get("note"), cert=cert, actor=who or "admin")}
    if op == "backup":
        try:
            path = sec.backup(db(), _lock)
        except (ValueError, OSError) as e:
            raise ActionError(f"backup failed: {e}")
        audit(who or "admin", "admin.backup", os.path.basename(path))
        return {"ok": True, "backup": os.path.basename(path)}
    result = _admin_op(op, body)
    audit(who or "admin", "admin." + op, sec.audit_target(body), sec.audit_detail(body))
    return result


def _admin_op(op, body):
    c = db()
    event = None
    with _lock, c:
        if op == "delete_agent":
            a = find_agent(c, need(body, "agent")[0])
            c.execute("DELETE FROM agents WHERE id=?", (a["id"],))
            result, event = {"deleted": a["id"]}, {"event": "agents_changed"}
        elif op == "delete_topic":
            (topic,) = need(body, "topic")
            get_topic(c, topic)
            c.execute("DELETE FROM topics WHERE name=?", (topic,))
            result, event = {"deleted": topic}, {"event": "topic_deleted", "topic": topic}
        elif op == "delete_message":
            msg = get_msg(c, need(body, "id")[0])
            c.execute("DELETE FROM messages WHERE id=?", (msg["id"],))
            result = {"deleted": msg["id"]}
            event = {"event": "message_deleted", "topic": msg["topic"], "id": msg["id"]}
        elif op == "set_role":
            topic, ref = need(body, "topic", "agent")
            get_topic(c, topic)
            target = find_agent(c, ref)
            role = body.get("role")
            if role:
                c.execute("INSERT INTO members VALUES (?,?,?,?) ON CONFLICT(topic, agent) "
                          "DO UPDATE SET role=excluded.role", (topic, target["id"], check_role(role), now()))
            else:
                c.execute("DELETE FROM members WHERE topic=? AND agent=?", (topic, target["id"]))
            result, event = {"topic": topic, "agent": target["id"], "role": role}, \
                {"event": "topic_changed", "topic": topic}
        elif op == "create_topic":
            (name,) = need(body, "name")
            if c.execute("SELECT 1 FROM topics WHERE name=?", (name,)).fetchone():
                raise ActionError(f"topic already exists: {name}")
            owner = find_agent(c, body["owner"])["id"] if body.get("owner") else None
            c.execute("INSERT INTO topics VALUES (?,?,?,?,?,?)",
                      (name, body.get("description", ""), int(bool(body.get("public", True))),
                       check_role(body.get("default_role") or "writer"), owner, now()))
            if owner:
                c.execute("INSERT INTO members VALUES (?,?,?,?)", (name, owner, "owner", now()))
            result, event = {"topic": name}, {"event": "topic_changed", "topic": name}
        else:
            raise ActionError(f"unknown admin operation: {op}")
    BUS.publish(event)
    return {"ok": True, **result}


def admin_events():
    seq = BUS.seq
    while True:
        seq, events = BUS.wait(seq, KEEPALIVE)
        if not events:
            yield None
        for ev in events:
            yield ev


def load_admin_html():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "admin.html")
    with open(path, encoding="utf-8") as f:
        return f.read().encode()


def principal_of(sock, ip=None):
    der = sock.getpeercert(binary_form=True)
    if not der:
        return None
    fp = hashlib.sha256(der).hexdigest()
    with _lock:
        if db().execute("SELECT 1 FROM revoked_certs WHERE fp=?", (fp,)).fetchone():
            return None
    cn, info = "", sock.getpeercert()
    for rdn in info.get("subject", ()):
        for key, value in rdn:
            if key == "commonName":
                cn = value
    not_after = ssl.cert_time_to_seconds(info["notAfter"]) if info.get("notAfter") else None
    return Principal(fp, cn, not_after=not_after, ip=ip)


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.do_handshake()  # TLS handshake in the worker thread, not the accept loop
        super().setup()

    def _send(self, code, body, headers=None):
        data = json.dumps(body).encode()
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        if "/admin/api/" not in (args[0] if args else ""):  # keep the log readable
            super().log_message(fmt, *args)

    def _stream(self, payloads):
        """Server-Sent Events: each item is a JSON-serializable event, None = keepalive ping."""
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        self.close_connection = True
        self.request.settimeout(None)
        try:
            for item in payloads:
                chunk = b": ping\n\n" if item is None else f"data: {json.dumps(item)}\n\n".encode()
                self.wfile.write(chunk)
                self.wfile.flush()
        except (OSError, ssl.SSLError):
            pass  # client went away

    def _admin(self, who):
        if who and who.admin:
            return True
        self._send(403, {"error": "admin certificate required (CN listed in ADMIN_CNS)"})
        return False

    def _limited(self, e, rpc=False):
        body = rpc_error(None, -32029, str(e)) if rpc else {"ok": False, "error": str(e)}
        return self._send(429, body, {"Retry-After": str(e.retry_after)})

    def principal(self):
        return principal_of(self.request, self.client_address[0])

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path in ("/.well-known/agent-card.json", "/.well-known/agent.json"):
            if CARD_MODE == "private" and not self.principal():
                return self._send(401, {"error": "client certificate required"})
            return self._send(200, agent_card())
        if url.path == "/health":
            return self._send(200, {"status": "ok", "version": __version__})
        if url.path == "/ca.crt":
            with open(TLS_CA, "rb") as f:
                data = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "application/x-pem-file")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            return self.wfile.write(data)
        if url.path.startswith("/enroll/"):
            try:
                LIMITER.hit("enroll_poll", self.client_address[0])
                return self._send(200, enroll_status(url.path.rsplit("/", 1)[1], self.headers.get("X-Enroll-Secret")))
            except sec.RateLimited as e:
                return self._limited(e)
            except ActionError as e:
                return self._send(404, {"ok": False, "error": str(e)})
        who = self.principal()
        if not who:  # everything below needs a client certificate
            return self._send(401, {"error": "client certificate required (see /enroll to request one)"})
        if url.path in ("/admin", "/admin/") or url.path.startswith("/admin/api/"):
            if not self._admin(who):
                return
            q = {k: v[0] for k, v in parse_qs(url.query).items()}
            try:
                if url.path in ("/admin", "/admin/"):
                    data = load_admin_html()
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(data)))
                    self.send_header("Content-Security-Policy",
                                     "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'")
                    self.end_headers()
                    return self.wfile.write(data)
                if url.path == "/admin/api/state":
                    return self._send(200, admin_state())
                if url.path == "/admin/api/messages":
                    return self._send(200, admin_messages(q.get("topic", ""), q.get("before_id"),
                                                          q.get("limit", 200)))
                if url.path == "/admin/api/metrics":
                    with _lock:
                        return self._send(200, metrics.compute(db(), q.get("days", 30)))
                if url.path == "/admin/api/events":
                    return self._stream(admin_events())
                if url.path == "/admin/api/audit":
                    return self._send(200, admin_audit(q.get("before_id"), q.get("limit", 200), q.get("q")))
                if url.path == "/admin/api/csr":
                    return self._send(200, admin_csr(q.get("id", "")))
            except ActionError as e:
                return self._send(400, {"ok": False, "error": str(e)})
        self._send(404, {"error": "not found"})

    def do_POST(self):
        url = urlsplit(self.path)
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            length = -1
        if length < 0 or length > MAX_BODY:
            self.close_connection = True
            msg = f"body too large (max {MAX_BODY} bytes)"
            return self._send(413, rpc_error(None, -32600, msg) if url.path == "/" else {"ok": False, "error": msg})
        body = self.rfile.read(length)
        who = self.principal()
        if url.path == "/enroll":
            try:
                LIMITER.hit("enroll", self.client_address[0])
                return self._send(200, enroll_request(json.loads(body or b"{}"), self.client_address[0]))
            except sec.RateLimited as e:
                return self._limited(e)
            except (ActionError, ValueError, AttributeError) as e:
                return self._send(400, {"ok": False, "error": str(e)})
        if url.path == "/renew":
            if not who:
                return self._send(401, {"ok": False, "error": "renewal needs your current (valid) certificate"})
            try:
                LIMITER.hit("renew", who.fp)
                return self._send(200, renew_request(who, json.loads(body or b"{}")))
            except sec.RateLimited as e:
                return self._limited(e)
            except (ActionError, ValueError, AttributeError) as e:
                return self._send(400, {"ok": False, "error": str(e)})
        if url.path.startswith("/admin/api/"):
            if not self._admin(who):
                return
            # CSRF guard: browsers can't send this header cross-site without a CORS preflight we never allow
            if self.headers.get("X-Admin-Request") != "1":
                return self._send(403, {"error": "missing X-Admin-Request header"})
            try:
                return self._send(200, admin_op(url.path.rsplit("/", 1)[1], json.loads(body or b"{}"), who))
            except (ActionError, ValueError, TypeError) as e:
                return self._send(400, {"ok": False, "error": str(e)})
        if url.path != "/":
            return self._send(404, {"error": "not found"})
        if not who:
            return self._send(401, rpc_error(None, -32001, "Unauthorized: client certificate required"))
        try:
            LIMITER.hit("rpc", who.fp)
        except sec.RateLimited as e:
            return self._limited(e, rpc=True)
        try:
            req = json.loads(body or b"null")
        except ValueError:
            return self._send(200, rpc_error(None, -32700, "Parse error"))
        if isinstance(req, dict) and req.get("method") in STREAM_METHODS and isinstance(req.get("params"), dict):
            rid = req.get("id")
            gen = STREAM_METHODS[req["method"]](who, req["params"], self.headers.get("X-A2A-Agent"))
            ctx = (req["params"].get("message") or {}).get("contextId")
            return self._stream(None if p is None else {"jsonrpc": "2.0", "id": rid, "result": agent_reply(p, ctx)}
                                for p in gen)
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
    # Optional at the TLS layer so certificate-less clients can reach /ca.crt and /enroll;
    # every other endpoint rejects a request without a valid client certificate.
    ctx.verify_mode = ssl.CERT_OPTIONAL
    return ctx


if __name__ == "__main__":
    db()
    with _lock, db():
        sec.prune_audit(db())
    sec.start_maintenance(db(), _lock, log=lambda m: print(m, flush=True))
    print(f"A2A Broker on https://0.0.0.0:{PORT} (mTLS, db={DB_PATH}, admins={sorted(ADMIN_CNS)})", flush=True)
    print(f"CA fingerprint (SHA-256): {ca_fingerprint()}", flush=True)
    print("security: " + ", ".join(f"{k}={v}" for k, v in security_state().items()), flush=True)
    if not ca_key_online():
        print(f"note: no CA key at {TLS_CA_KEY}: approve requests by uploading certificates signed offline "
              "(sign-csr.sh)", flush=True)
    TLSServer(("0.0.0.0", PORT), Handler, tls_context()).serve_forever()
