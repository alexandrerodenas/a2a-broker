#!/usr/bin/env python3
"""CLI for the A2A Broker (stdlib only). Output: JSON on stdout. Exit 1 on error.

Credentials, by priority: --url/--token flags > A2A_URL/A2A_TOKEN env > saved login > default URL.
`a2a login` checks a token against the broker and saves URL + token to
~/.config/a2a/config.json (Windows: %APPDATA%\\a2a\\config.json), readable only by you.
"""
import argparse
import getpass
import json
import os
import sys
import urllib.error
import urllib.request
import uuid


def fast_url(url):
    # On Windows, "localhost" tries IPv6 ::1 first; Docker in WSL only answers IPv4, costing ~20s per call.
    return url.replace("://localhost", "://127.0.0.1", 1)


def call(url, token, args):
    url = fast_url(url)
    body = {"jsonrpc": "2.0", "id": str(uuid.uuid4()), "method": "SendMessage",
            "params": {"message": {"messageId": str(uuid.uuid4()), "role": "ROLE_USER",
                                   "parts": [{"data": args, "mediaType": "application/json"}]}}}
    req = urllib.request.Request(url.rstrip("/") + "/", data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "A2A-Version": "1.0",
                                          "Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            resp = json.load(r)
    except urllib.error.HTTPError as e:
        try:
            resp = json.load(e)
        except ValueError:
            return {"ok": False, "error": f"HTTP {e.code}"}
    except urllib.error.URLError as e:
        return {"ok": False, "error": f"cannot reach {url}: {e.reason}"}
    if "error" in resp:
        return {"ok": False, "error": resp["error"]["message"]}
    return resp["result"]["message"]["parts"][0]["data"]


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
    "grant": ("grant", [("topic", {}), ("agent", {}), ("role", {"choices": ["reader", "writer", "owner"]})],
              lambda a: {"topic": a.topic, "agent": a.agent, "role": a.role}),
    "revoke": ("revoke", [("topic", {}), ("agent", {})], lambda a: {"topic": a.topic, "agent": a.agent}),
    "post": ("post_message", [("topic", {}), ("content", {"help": "text, or - for stdin"})],
             lambda a: {"topic": a.topic, "content": content_arg(a.content)}),
    "read": ("read_messages", [("topic", {}), ("--after", {"type": int, "default": 0}),
                               ("--limit", {"type": int, "default": 50})],
             lambda a: {"topic": a.topic, "after_id": a.after, "limit": a.limit}),
    "get": ("read_message", [("id", {"type": int})], lambda a: {"id": a.id}),
    "edit": ("edit_message", [("id", {"type": int}), ("content", {"help": "text, or - for stdin"})],
             lambda a: {"id": a.id, "content": content_arg(a.content)}),
    "delete": ("delete_message", [("id", {"type": int})], lambda a: {"id": a.id}),
    "register": ("register_agent", [("id", {}), ("--no-create", {"action": "store_true"})],
                 lambda a: {"id": a.id, "can_create_topics": not a.no_create}),
    "rotate": ("rotate_token", [("id", {})], lambda a: {"id": a.id}),
    "agents": ("list_agents", [], lambda a: {}),
    "delete-agent": ("delete_agent", [("id", {})], lambda a: {"id": a.id}),
    "raw": (None, [("action", {}), ("args", {"nargs": "*", "help": "key=value (value parsed as JSON if possible)"})],
            lambda a: {"action": a.action, **kv(a.args)}),
}


DEFAULT_URL = "http://127.0.0.1:8000"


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


def login(url, token):
    url = url or os.environ.get("A2A_URL") or load_config().get("url") or DEFAULT_URL
    token = token or getpass.getpass("Token: ").strip()
    if not token:
        return {"ok": False, "error": "empty token"}
    result = call(url, token, {"action": "whoami"})
    if not result.get("ok"):
        return {"ok": False, "error": f"login failed: {result.get('error')}"}
    path = save_config({"url": url, "token": token, "agent": result["agent"]})
    return {"ok": True, "url": url, "agent": result["agent"], "admin": result["agent"] == "admin",
            "config": path}


def logout():
    path = config_path()
    if os.path.exists(path):
        os.remove(path)
        return {"ok": True, "logged_out": True}
    return {"ok": True, "logged_out": False}


def main():
    p = argparse.ArgumentParser(prog="a2a", description="A2A Broker CLI")
    p.add_argument("--url", help="broker URL (else A2A_URL, saved login, %s)" % DEFAULT_URL)
    p.add_argument("--token", help="Bearer token (else A2A_TOKEN, saved login)")
    sub = p.add_subparsers(dest="cmd", required=True)
    lp = sub.add_parser("login", help="check a token and save URL + token locally")
    lp.add_argument("--url", dest="login_url", help="broker URL")
    lp.add_argument("--token", dest="login_token", help="token (prompted if omitted)")
    sub.add_parser("logout", help="delete saved credentials")
    sub.add_parser("card", help="show the agent card (no auth)")
    for name, (_, params, _) in COMMANDS.items():
        sp = sub.add_parser(name)
        for arg, kw in params:
            sp.add_argument(arg, **kw)
    a = p.parse_args()

    if a.cmd in ("login", "logout"):
        result = login(a.login_url or a.url, a.login_token or a.token) if a.cmd == "login" else logout()
        print(json.dumps(result, indent=2, ensure_ascii=False))
        sys.exit(0 if result.get("ok") else 1)

    cfg = load_config()
    url = a.url or os.environ.get("A2A_URL") or cfg.get("url") or DEFAULT_URL
    token = a.token or os.environ.get("A2A_TOKEN") or cfg.get("token")
    if a.cmd == "card":
        with urllib.request.urlopen(fast_url(url).rstrip("/") + "/.well-known/agent-card.json", timeout=30) as r:
            print(json.dumps(json.load(r), indent=2))
        return
    if not token:
        p.error("not logged in: run `a2a login`, or set A2A_TOKEN / --token")
    action, _, build = COMMANDS[a.cmd]
    args = build(a)
    if action:
        args = {"action": action, **args}
    result = call(url, token, args)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    sys.exit(0 if result.get("ok") else 1)


if __name__ == "__main__":
    main()
