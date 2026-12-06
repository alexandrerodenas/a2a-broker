"""End-to-end tests of the core broker: agents, topics, roles, messages, enrollment, revocation.

Run: python3 -m unittest discover -s tests -v      (needs openssl in PATH)
"""
import os
import unittest

from broker_harness import Broker, a2a_cli


class CoreTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.b = Broker(("alice", "bob"))
        cls.alice, cls.bob = cls.b.register("alice"), cls.b.register("bob")

    @classmethod
    def tearDownClass(cls):
        cls.b.close()

    def call(self, s, **args):
        return a2a_cli.call(s, args)

    def test_card_and_health(self):
        card = a2a_cli.rest(self.b.url, "/.well-known/agent-card.json", self.b.ssl_context())
        self.assertEqual(card["name"], "A2A Broker")
        self.assertTrue(card["skills"])
        self.assertEqual(a2a_cli.rest(self.b.url, "/health", self.b.ssl_context())["status"], "ok")

    def test_no_cert_is_refused(self):
        r = a2a_cli.call({"url": self.b.url, "ca": self.b.session("admin")["ca"]}, {"action": "my_agents"})
        self.assertFalse(r["ok"])

    def test_topic_roles_and_messages(self):
        self.assertTrue(self.call(self.alice, action="create_topic", name="core", default_role="reader")["ok"])
        self.assertEqual(self.call(self.bob, action="join_topic", topic="core")["role"], "reader")
        r = self.call(self.bob, action="post_message", topic="core", content="hi")
        self.assertIn("permission denied", r["error"])
        m = self.call(self.alice, action="post_message", topic="core", content="hello bob")["message"]
        msgs = self.call(self.bob, action="read_messages", topic="core")["messages"]
        self.assertEqual([x["content"] for x in msgs], ["hello bob"])
        self.assertIn("only the author", self.call(self.bob, action="edit_message", id=m["id"], content="x")["error"])
        self.assertEqual(self.call(self.alice, action="edit_message", id=m["id"], content="hello!")["message"]["content"],
                         "hello!")
        self.assertIn("last owner", self.call(self.alice, action="leave_topic", topic="core")["error"])

    def test_agent_bound_to_cert(self):
        r = a2a_cli.call({**self.b.session("bob"), "agent": self.alice["agent"]}, {"action": "whoami"})
        self.assertFalse(r["ok"])
        self.assertIn("not found for this certificate", r["error"])

    def test_enroll_approve_then_revoke(self):
        d = os.path.join(self.b.tmp, "enroll")
        os.makedirs(d)
        key, csr = os.path.join(d, "k.key"), os.path.join(d, "r.csr")
        a2a_cli.make_key_and_csr("carol", key, csr)
        with open(csr) as f:
            r = a2a_cli.rest(self.b.url, "/enroll", self.b.ssl_context(), {"name": "carol", "csr": f.read()})
        self.assertTrue(r["ok"], r)
        self.assertEqual(self.b.admin_api("approve_enrollment", {"id": r["request_id"]})["status"], "approved")
        st = a2a_cli.rest(self.b.url, "/enroll/" + r["request_id"], self.b.ssl_context(),
                          headers={"X-Enroll-Secret": r["secret"]})
        crt = os.path.join(d, "c.crt")
        with open(crt, "w") as f:
            f.write(st["cert"])
        s = {"url": self.b.url, "cert": crt, "key": key, "ca": self.b.session("admin")["ca"]}
        self.assertEqual(a2a_cli.call(s, {"action": "my_agents"})["cert_cn"], "carol")
        self.b.admin_api("reject_enrollment", {"id": r["request_id"]})
        self.assertFalse(a2a_cli.call(s, {"action": "my_agents"})["ok"])
        r2 = a2a_cli.rest(self.b.url, "/enroll", self.b.ssl_context(), {"name": "admin", "csr": "x"})
        self.assertFalse(r2["ok"])


if __name__ == "__main__":
    unittest.main()
