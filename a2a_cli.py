#!/usr/bin/env python3
"""CLI for the A2A Broker (stdlib only). Output: JSON on stdout. Exit 1 on error.

Config (env): A2A_URL (default http://localhost:8000), A2A_TOKEN (Bearer token).
Flags --url / --token override env.
"""
import argparse
import json
import os
import sys
import urllib.error
import urllib.request
import uuid


def call(url, token, args):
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


def main():
    p = argparse.ArgumentParser(prog="a2a", description="A2A Broker CLI")
    p.add_argument("--url", default=os.environ.get("A2A_URL", "http://localhost:8000"))
    p.add_argument("--token", default=os.environ.get("A2A_TOKEN", ""))
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("card", help="show the agent card (no auth)")
    for name, (_, params, _) in COMMANDS.items():
        sp = sub.add_parser(name)
        for arg, kw in params:
            sp.add_argument(arg, **kw)
    a = p.parse_args()

    if a.cmd == "card":
        with urllib.request.urlopen(a.url.rstrip("/") + "/.well-known/agent-card.json", timeout=30) as r:
            print(json.dumps(json.load(r), indent=2))
        return
    if not a.token:
        p.error("token required: set A2A_TOKEN or --token")
    action, _, build = COMMANDS[a.cmd]
    args = build(a)
    if action:
        args = {"action": action, **args}
    result = call(a.url, a.token, args)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    sys.exit(0 if result.get("ok") else 1)


if __name__ == "__main__":
    main()
