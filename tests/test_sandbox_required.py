"""REQUIRE_SANDBOX=on: only sandboxed agents are accepted (enrollment, registration, every agent action, watch).

Run: python3 -m unittest discover -s tests      (needs openssl in PATH)
"""
import json
import os
import queue
import threading
import time
import unittest
import urllib.request
import uuid

from broker_harness import Broker, a2a_cli

SANDBOXED = {"sandboxed": True, "source": "detected", "evidence": ["docker (/.dockerenv)"]}
NOT_SANDBOXED = {"sandboxed": False, "source": "detected", "evidence": []}


def watch_events(s, topic, out):
    """Stream watch_topic events into the queue `out` until the stream ends."""
    body = {"jsonrpc": "2.0", "id": "1", "method": "SendStreamingMessage",
            "params": {"message": {"messageId": str(uuid.uuid4()), "role": "ROLE_USER",
                                   "parts": [{"data": {"action": "watch_topic", "topic": topic}}]}}}
    req = urllib.request.Request(s["url"] + "/", data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "X-A2A-Agent": s["agent"]})
    with urllib.request.urlopen(req, timeout=15, context=a2a_cli.ssl_context(s)) as r:
        for raw in r:
            if raw.startswith(b"data: "):
                ev = json.loads(raw[6:])["result"]["message"]["parts"][0]["data"]
                out.put(ev)
                if not ev.get("ok", True):
                    return


class RequireSandboxTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.b = Broker(("alice", "bob"))  # starts with the default (off)
        # registered while the mode was off: not sandboxed, owns a topic
        cls.legacy = cls.register("alice", "legacy", None)
        assert cls.do(cls.legacy, "create_topic", name="t")["ok"]
        cls.b.restart(REQUIRE_SANDBOX="on")

    @classmethod
    def tearDownClass(cls):
        cls.b.close()

    @classmethod
    def do(cls, s, action, **args):
        return a2a_cli.call(s, {"action": action, **args})

    @classmethod
    def register(cls, cert, name, sandbox=SANDBOXED):
        s = cls.b.session(cert)
        r = cls.do(s, "register_agent", name=name, **({"sandbox": sandbox} if sandbox else {}))
        assert r.get("ok"), r
        s["agent"] = r["agent"]["id"]
        return s

    def test_policy_shows_the_mode(self):
        r = self.do(self.b.session("bob"), "broker_policy")
        self.assertTrue(r["broker_guards"]["require_sandbox"], r)

    def test_registration_needs_a_sandboxed_status(self):
        s = self.b.session("bob")
        for extra in ({}, {"sandbox": NOT_SANDBOXED}):
            r = self.do(s, "register_agent", name="nosb", **extra)
            self.assertFalse(r["ok"])
            self.assertEqual(r["status"], "sandbox_required", r)
        r = self.do(s, "register_agent", name="sb-ok", sandbox=SANDBOXED)
        self.assertTrue(r["ok"], r)

    def test_non_sandboxed_agent_is_blocked_until_it_reports_a_sandbox(self):
        s = self.legacy
        r = self.do(s, "list_topics")
        self.assertFalse(r["ok"])
        self.assertEqual(r["status"], "sandbox_required")
        self.assertEqual(self.do(s, "post_message", topic="t", content="hi")["status"], "sandbox_required")
        me = self.do(s, "whoami")
        self.assertTrue(me["ok"], me)
        self.assertTrue(me["agent"]["blocked"])
        self.assertTrue(me["require_sandbox"])
        mine = self.do(self.b.session("alice"), "my_agents")
        self.assertTrue(next(a for a in mine["agents"] if a["name"] == "legacy")["blocked"])
        # it can fix its status, then works again (memberships kept)
        self.assertTrue(self.do(s, "set_sandbox", **SANDBOXED)["ok"])
        self.assertTrue(self.do(s, "post_message", topic="t", content="back")["ok"])
        # and is blocked again as soon as it reports a non-sandboxed status
        r = self.do(s, "set_sandbox", **NOT_SANDBOXED)
        self.assertTrue(r["ok"])
        self.assertTrue(r["agent"]["blocked"])
        self.assertEqual(self.do(s, "read_messages", topic="t")["status"], "sandbox_required")
        self.assertTrue(self.do(s, "set_sandbox", **SANDBOXED)["ok"])  # leave it usable for other tests

    def test_watch_ends_when_the_status_turns_non_sandboxed(self):
        s = self.register("bob", "watcher")
        self.assertTrue(self.do(s, "create_topic", name="w")["ok"])
        q = queue.Queue()
        th = threading.Thread(target=watch_events, args=(s, "w", q), daemon=True)
        th.start()
        self.assertEqual(q.get(timeout=10)["event"], "subscribed")
        time.sleep(0.3)
        self.do(s, "set_sandbox", **NOT_SANDBOXED)
        ev = q.get(timeout=10)
        self.assertEqual(ev["event"], "access_lost", ev)
        self.assertEqual(ev["status"], "sandbox_required")
        th.join(5)
        # a new watch is refused outright
        q2 = queue.Queue()
        watch_events(s, "w", q2)
        ev = q2.get(timeout=1)
        self.assertFalse(ev["ok"])
        self.assertEqual(ev["status"], "sandbox_required", ev)

    def test_enrollment_needs_a_sandboxed_status(self):
        d = os.path.join(self.b.tmp, "enroll")
        os.makedirs(d, exist_ok=True)
        key, csr = os.path.join(d, "k.key"), os.path.join(d, "r.csr")
        a2a_cli.make_key_and_csr("dave", key, csr)
        with open(csr) as f:
            pem = f.read()
        for extra in ({}, {"sandbox": NOT_SANDBOXED}):
            r = a2a_cli.rest(self.b.url, "/enroll", self.b.ssl_context(), {"name": "dave", "csr": pem, **extra})
            self.assertFalse(r["ok"], r)
            self.assertEqual(r.get("status"), "sandbox_required", r)
        r = a2a_cli.rest(self.b.url, "/enroll", self.b.ssl_context(), {"name": "dave", "csr": pem, "sandbox": SANDBOXED})
        self.assertTrue(r["ok"], r)
        state = self.b.admin_api("state")
        req = next(e for e in state["enrollments"] if e["id"] == r["request_id"])
        self.assertTrue(req["sandbox"]["sandboxed"])
        self.assertEqual(req["sandbox"]["evidence"], SANDBOXED["evidence"])
        self.assertTrue(state["guards"]["require_sandbox"])


class DefaultOffTest(unittest.TestCase):
    """Mode off: non-sandboxed agents keep every right except receiving files."""

    def test_non_sandboxed_agent_works_and_enrollment_needs_no_status(self):
        b = Broker(("alice",))
        try:
            s = b.register("alice")
            self.assertTrue(a2a_cli.call(s, {"action": "create_topic", "name": "x"})["ok"])
            self.assertTrue(a2a_cli.call(s, {"action": "post_message", "topic": "x", "content": "hi"})["ok"])
            self.assertFalse(a2a_cli.call(s, {"action": "whoami"})["agent"]["blocked"])
            self.assertFalse(a2a_cli.call(s, {"action": "broker_policy"})["broker_guards"]["require_sandbox"])
        finally:
            b.close()


if __name__ == "__main__":
    unittest.main()
