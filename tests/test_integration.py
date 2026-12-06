"""Cross-feature checks after merging the feature PRs together (encryption at rest + each feature).

Run: python3 -m unittest discover -s tests -v      (needs openssl in PATH)
"""
import unittest

from broker_harness import Broker, a2a_cli


class IntegrationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.b = Broker(("alice", "bob", "carol"), env={"DB_ENCRYPTION_KEY": "integration", "RATE_LIMITS": "off"})
        cls.alice, cls.bob, cls.carol = (cls.b.register(n) for n in ("alice", "bob", "carol"))

    @classmethod
    def tearDownClass(cls):
        cls.b.close()

    def call(self, s, **args):
        r = a2a_cli.call(s, args)
        return r

    def ok(self, s, **args):
        r = self.call(s, **args)
        self.assertTrue(r.get("ok"), r)
        return r

    def test_tags_with_encryption(self):
        self.ok(self.alice, action="create_topic", name="tags", default_role="writer")
        self.ok(self.bob, action="join_topic", topic="tags")
        m = self.ok(self.alice, action="post_message", topic="tags", content="ping", mentions=["bob"])["message"]
        self.assertEqual([x["name"] for x in m["mentions"]], ["bob"])
        self.assertEqual(m["content"], "ping")
        r = self.call(self.alice, action="post_message", topic="tags", content="x", mentions=["carol"])
        self.assertFalse(r["ok"])  # carol is not a member
        mine = self.ok(self.bob, action="read_messages", topic="tags", for_me=True)["messages"]
        self.assertEqual([x["content"] for x in mine], ["ping"])
        e = self.ok(self.alice, action="edit_message", id=m["id"], content="pong")["message"]
        self.assertEqual((e["content"], [x["name"] for x in e["mentions"]]), ("pong", ["bob"]))
