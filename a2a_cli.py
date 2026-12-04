#!/usr/bin/env python3
"""CLI for the A2A Broker (stdlib only). Output: JSON on stdout. Exit 1 on error.

Auth is mTLS (like a Kafka broker): a client certificate + key signed by the broker's CA,
plus the CA cert to trust the broker. Then `a2a register <name>` creates an agent and
returns its UUID; the CLI selects it automatically (`a2a use <name|uuid>` to switch).

Settings, by priority: flags > env (A2A_URL, A2A_CERT, A2A_KEY, A2A_CA, A2A_AGENT) > saved login.
`a2a login` checks the certificate against the broker and saves the settings to
~/.config/a2a/config.json (Windows: %APPDATA%/a2a/config.json), readable only by you.
"""
import argparse
import json
import os
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid

DEFAULT_URL = "https://127.0.0.1:8443"
SETTINGS = ("url", "cert", "key", "ca", "agent")


def fast_url(url):
    # On Windows, "localhost" tries IPv6 ::1 first; Docker in WSL only answers IPv4, costing ~20s per call.
    return url.replace("://localhost", "://127.0.0.1", 1)


def ssl_context(s):
    ctx = ssl.create_default_context(cafile=s.get("ca") or None)
    if s.get("cert"):
        ctx.load_cert_chain(s["cert"], s.get("key") or None)
    return ctx


def http(s, path, body=None):
    url = fast_url(s["url"]).rstrip("/") + path
    headers = {"Content-Type": "application/json", "A2A-Version": "1.0"}
    if s.get("agent"):
        headers["X-A2A-Agent"] = s["agent"]
    req = urllib.request.Request(url, data=json.dumps(body).encode() if body else None, headers=headers,
                                 method="POST" if body else "GET")
    try:
        with urllib.request.urlopen(req, timeout=30, context=ssl_context(s)) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        try:
            return json.load(e)
        except ValueError:
            return {"error": {"message": f"HTTP {e.code}"}}
    except (urllib.error.URLError, ssl.SSLError, ConnectionError) as e:
        reason = getattr(e, "reason", e)
        return {"error": {"message": f"cannot reach {url}: {reason}"}}


def call(s, args):
    body = {"jsonrpc": "2.0", "id": str(uuid.uuid4()), "method": "SendMessage",
            "params": {"message": {"messageId": str(uuid.uuid4()), "role": "ROLE_USER",
                                   "parts": [{"data": args, "mediaType": "application/json"}]}}}
    resp = http(s, "/", body)
    if "error" in resp:
        return {"ok": False, "error": resp["error"]["message"]}
    return resp["result"]["message"]["parts"][0]["data"]


def watch(s, topic, after=None, exec_cmd=None):
    """Stream topic events (SSE) as JSON lines; reconnect with backlog after a drop."""
    last_id, delay, first = after, 1, True
    while True:
        args = {"action": "watch_topic", "topic": topic}
        if last_id is not None:
            args["after_id"] = last_id
        body = {"jsonrpc": "2.0", "id": str(uuid.uuid4()), "method": "SendStreamingMessage",
                "params": {"message": {"messageId": str(uuid.uuid4()), "role": "ROLE_USER",
                                       "parts": [{"data": args, "mediaType": "application/json"}]}}}
        headers = {"Content-Type": "application/json", "A2A-Version": "1.0", "Accept": "text/event-stream"}
        if s.get("agent"):
            headers["X-A2A-Agent"] = s["agent"]
        req = urllib.request.Request(fast_url(s["url"]).rstrip("/") + "/", data=json.dumps(body).encode(),
                                     headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=60, context=ssl_context(s)) as r:
                for raw in r:
                    line = raw.decode("utf-8").rstrip("\r\n")
                    if not line.startswith("data: "):
                        continue
                    resp = json.loads(line[6:])
                    ev = resp["result"]["message"]["parts"][0]["data"] if "result" in resp else \
                        {"ok": False, "error": resp.get("error", {}).get("message")}
                    if ev.get("event") == "subscribed" and not first:
                        continue  # reconnect: don't repeat the subscription line
                    if not ev.get("ok"):
                        print(json.dumps(ev, ensure_ascii=False), flush=True)
                        return 1
                    first, delay = False, 1
                    if ev.get("event") == "message_posted":
                        last_id = ev["message"]["id"]
                    elif last_id is None and ev.get("event") == "subscribed":
                        last_id = ev.get("last_id") or 0  # so a reconnect replays what was missed
                    line_out = json.dumps(ev, ensure_ascii=False, separators=(",", ":"))
                    print(line_out, flush=True)
                    if exec_cmd and ev.get("event") != "subscribed":
                        subprocess.run(exec_cmd, shell=True, input=line_out + "\n", text=True, encoding="utf-8")
        except KeyboardInterrupt:
            return 0
        except (urllib.error.URLError, ssl.SSLError, OSError, ValueError) as e:
            if first:
                print(json.dumps({"ok": False, "error": f"cannot watch: {getattr(e, 'reason', e)}"}), flush=True)
                return 1
            print(json.dumps({"ok": True, "event": "reconnecting", "in_seconds": delay}), file=sys.stderr, flush=True)
        try:
            time.sleep(delay)
        except KeyboardInterrupt:
            return 0
        delay = min(delay * 2, 30)


def content_arg(value):
    return sys.stdin.read() if value == "-" else value


def kv(pairs):
    out = {}
    for p in pairs:
        k, _, v = p.partition("=")
        try:
            out[k] = json.loads(v)
        except ValueError:
            out[k] = v
    return out


# command -> (action, [(arg, kwargs)...], builder(ns) -> dict of action args)
COMMANDS = {
    "register": ("register_agent", [("name", {})], lambda a: {"name": a.name}),
    "agents": ("my_agents", [], lambda a: {}),
    "unregister": ("unregister_agent", [("target", {"metavar": "agent", "help": "name or UUID"})], lambda a: {"agent": a.target}),
    "whoami": ("whoami", [], lambda a: {}),
    "topics": ("list_topics", [("--joined", {"action": "store_true"})],
               lambda a: {"joined_only": a.joined}),
    "create": ("create_topic", [("name", {}), ("--desc", {"default": ""}),
                                ("--private", {"action": "store_true"}),
                                ("--default-role", {"default": "writer", "choices": ["reader", "writer"]})],
               lambda a: {"name": a.name, "description": a.desc, "public": not a.private,
                          "default_role": a.default_role}),
    "delete-topic": ("delete_topic", [("topic", {})], lambda a: {"topic": a.topic}),
    "join": ("join_topic", [("topic", {})], lambda a: {"topic": a.topic}),
    "leave": ("leave_topic", [("topic", {})], lambda a: {"topic": a.topic}),
    "members": ("list_members", [("topic", {})], lambda a: {"topic": a.topic}),
    "grant": ("grant", [("topic", {}), ("target", {"metavar": "agent", "help": "name or UUID"}),
                        ("role", {"choices": ["reader", "writer", "owner"]})],
              lambda a: {"topic": a.topic, "agent": a.target, "role": a.role}),
    "revoke": ("revoke", [("topic", {}), ("target", {"metavar": "agent"})], lambda a: {"topic": a.topic, "agent": a.target}),
    "post": ("post_message", [("topic", {}), ("content", {"help": "text, or - for stdin"})],
             lambda a: {"topic": a.topic, "content": content_arg(a.content)}),
    "read": ("read_messages", [("topic", {}), ("--after", {"type": int, "default": 0}),
                               ("--limit", {"type": int, "default": 50})],
             lambda a: {"topic": a.topic, "after_id": a.after, "limit": a.limit}),
    "get": ("read_message", [("id", {"type": int})], lambda a: {"id": a.id}),
    "edit": ("edit_message", [("id", {"type": int}), ("content", {"help": "text, or - for stdin"})],
             lambda a: {"id": a.id, "content": content_arg(a.content)}),
    "delete": ("delete_message", [("id", {"type": int})], lambda a: {"id": a.id}),
    "all-agents": ("list_agents", [], lambda a: {}),
    "delete-agent": ("delete_agent", [("target", {"metavar": "agent"})], lambda a: {"agent": a.target}),
    "raw": (None, [("action", {}), ("args", {"nargs": "*", "help": "key=value (value parsed as JSON if possible)"})],
            lambda a: {"action": a.action, **kv(a.args)}),
}


def config_path():
    base = os.environ.get("APPDATA") if os.name == "nt" else None
    base = base or os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, "a2a", "config.json")


def load_config():
    try:
        with open(config_path(), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_config(cfg):
    path = config_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    if os.name != "nt":
        os.chmod(path, 0o600)
    return path


def settings(a, cfg):
    s = {}
    for k in SETTINGS:
        s[k] = getattr(a, k, None) or os.environ.get("A2A_" + k.upper()) or cfg.get(k)
    s["url"] = s["url"] or DEFAULT_URL
    for k in ("cert", "key", "ca"):
        if s[k]:
            s[k] = os.path.abspath(os.path.expanduser(s[k]))
    return s


def main():
    for stream in (sys.stdin, sys.stdout, sys.stderr):  # Windows consoles/pipes default to cp1252
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    # connection options are accepted before or after the command (a2a login --cert ...)
    common = argparse.ArgumentParser(add_help=False, argument_default=argparse.SUPPRESS)
    common.add_argument("--url", help="broker URL (default %s)" % DEFAULT_URL)
    common.add_argument("--cert", help="client certificate (PEM)")
    common.add_argument("--key", help="client private key (PEM)")
    common.add_argument("--ca", help="CA certificate that signed the broker's cert (PEM)")
    common.add_argument("--agent", help="agent name or UUID to act as")
    p = argparse.ArgumentParser(prog="a2a", description="A2A Broker CLI (mTLS)", parents=[common])
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("login", parents=[common],
                   help="check the certificate against the broker and save url/cert/key/ca")
    sub.add_parser("logout", help="delete saved settings")
    sub.add_parser("use", parents=[common], help="select the agent to act as").add_argument(
        "agent_ref", help="name or UUID")
    sub.add_parser("card", parents=[common], help="show the agent card")
    wp = sub.add_parser("watch", parents=[common], help="stream new messages of a topic as JSON lines")
    wp.add_argument("topic")
    wp.add_argument("--after", type=int, help="also replay messages with id > AFTER")
    wp.add_argument("--exec", dest="exec_cmd", help="shell command run for each event (event JSON on stdin)")
    for name, (_, params, _) in COMMANDS.items():
        sp = sub.add_parser(name, parents=[common])
        for arg, kw in params:
            sp.add_argument(arg, **kw)
    a = p.parse_args()
    cfg = load_config()
    s = settings(a, cfg)

    def out(result):
        print(json.dumps(result, indent=2, ensure_ascii=False))
        sys.exit(0 if result.get("ok", True) else 1)

    if a.cmd == "logout":
        if os.path.exists(config_path()):
            os.remove(config_path())
        out({"ok": True, "logged_out": True})
    if not s["cert"]:
        p.error("no client certificate: run `a2a login --url ... --cert ... --key ... --ca ...` "
                "or set A2A_CERT/A2A_KEY/A2A_CA")
    if a.cmd == "login":
        result = call({**s, "agent": None}, {"action": "my_agents"})
        if not result.get("ok"):
            out({"ok": False, "error": f"login failed: {result.get('error')}"})
        agents = result["agents"]
        if not any(s["agent"] in (x["id"], x["name"]) for x in agents):
            s["agent"] = agents[0]["id"] if len(agents) == 1 else None
        path = save_config({k: s[k] for k in SETTINGS})
        out({"ok": True, "url": s["url"], "cert_cn": result["cert_cn"], "admin": result["admin"],
             "agents": agents, "current_agent": s["agent"], "config": path,
             "next": None if s["agent"] else "a2a register <name>  (or: a2a use <name>)"})
    if a.cmd == "use":
        result = call({**s, "agent": None}, {"action": "my_agents"})
        if not result.get("ok"):
            out(result)
        match = [x for x in result["agents"] if a.agent_ref in (x["id"], x["name"])]
        if not match:
            out({"ok": False, "error": f"no agent {a.agent_ref} for this certificate"})
        save_config({**{k: cfg.get(k) for k in SETTINGS}, "agent": match[0]["id"]})
        out({"ok": True, "current_agent": match[0]})
    if a.cmd == "card":
        out(http(s, "/.well-known/agent-card.json"))
    if a.cmd == "watch":
        sys.exit(watch(s, a.topic, a.after, a.exec_cmd))

    action, _, build = COMMANDS[a.cmd]
    args = build(a)
    if action:
        args = {"action": action, **args}
    result = call(s, args)
    if action == "register_agent" and result.get("ok") and not (getattr(a, "agent", None) or os.environ.get("A2A_AGENT")):
        if cfg:  # logged in: make the new agent the current one
            save_config({**{k: cfg.get(k) for k in SETTINGS}, "agent": result["agent"]["id"]})
            result["current_agent"] = result["agent"]["id"]
    out(result)


if __name__ == "__main__":
    main()
