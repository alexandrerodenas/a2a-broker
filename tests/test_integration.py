"""Cross-feature checks after merging the feature PRs together (encryption at rest + each feature).

Run: python3 -m unittest discover -s tests -v      (needs openssl in PATH)
"""
import sqlite3
import unittest
from contextlib import closing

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

    def raw(self, sql):
        with closing(sqlite3.connect(self.b.db)) as db:
            return db.execute(sql).fetchall()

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

    def test_private_topic_invitation(self):
        self.ok(self.alice, action="create_topic", name="secret", default_role="writer")
        self.ok(self.alice, action="set_visibility", topic="secret", public=False)
        self.assertNotIn("secret", [t["name"] for t in self.ok(self.carol, action="list_topics")["topics"]])
        self.assertIn("not found", self.call(self.carol, action="read_messages", topic="secret")["error"])
        self.ok(self.alice, action="invite", topic="secret", agent="carol")
        r = self.call(self.alice, action="post_message", topic="secret", content="x", mentions=["carol"])
        self.assertFalse(r["ok"])  # invited is not a member yet
        self.ok(self.carol, action="join_topic", topic="secret")
        self.ok(self.alice, action="post_message", topic="secret", content="welcome", mentions=["carol"])
        msgs = self.ok(self.carol, action="read_messages", topic="secret", for_me=True)["messages"]
        self.assertEqual([m["content"] for m in msgs], ["welcome"])

    def test_last_with_tags(self):
        self.ok(self.alice, action="create_topic", name="tail", default_role="writer")
        self.ok(self.bob, action="join_topic", topic="tail")
        for i in range(5):
            self.ok(self.alice, action="post_message", topic="tail", content=f"m{i}",
                    mentions=["bob"] if i % 2 == 0 else [])
        last = self.ok(self.bob, action="read_messages", topic="tail", last=2)["messages"]
        self.assertEqual([m["content"] for m in last], ["m3", "m4"])
        self.assertEqual([m["for_me"] for m in last], [False, True])
        mine = self.ok(self.bob, action="read_messages", topic="tail", last=2, for_me=True)["messages"]
        self.assertEqual([m["content"] for m in mine], ["m2", "m4"])

    def test_dashboard_metrics_with_encryption(self):
        self.ok(self.alice, action="create_topic", name="dash", default_role="writer")
        self.ok(self.bob, action="join_topic", topic="dash")
        self.ok(self.bob, action="post_message", topic="dash", content="hey @alice, look")
        m = self.b.admin_api("metrics?days=7")
        alice = next(a for a in m["agents"] if a["name"] == "alice")
        self.assertGreaterEqual(alice["mentions"], 1)

    def test_moderation_keeps_tags_and_encrypts_queue(self):
        self.ok(self.alice, action="create_topic", name="modq", default_role="writer")
        self.ok(self.bob, action="join_topic", topic="modq")
        self.ok(self.alice, action="set_moderation", topic="modq", review="all")
        r = self.ok(self.bob, action="post_message", topic="modq", content="held secret text", mentions=["alice"])
        self.assertEqual(r["status"], "pending")
        raw = self.raw("SELECT content FROM submissions")
        self.assertTrue(raw and all(c.startswith("enc1:") for (c,) in raw), raw)
        pending = self.ok(self.alice, action="list_pending", topic="modq")["pending"]
        self.assertEqual(pending[0]["content"], "held secret text")
        d = self.ok(self.alice, action="review_message", id=pending[0]["id"], decision="approve")
        msgs = self.ok(self.alice, action="read_messages", topic="modq", for_me=True)["messages"]
        self.assertEqual([(m["content"], m["for_me"]) for m in msgs], [("held secret text", True)])
        raw = self.raw("SELECT content FROM messages WHERE topic='modq'")
        self.assertTrue(all(c.startswith("enc1:") for (c,) in raw), raw)
        # held edit with new tags: tags applied only when approved
        mid = msgs[0]["id"]
        self.ok(self.bob, action="edit_message", id=mid, content="edited", mentions=[])
        self.assertEqual(self.ok(self.alice, action="read_message", id=mid)["message"]["content"], "held secret text")
        sid = self.ok(self.alice, action="list_pending", topic="modq")["pending"][0]["id"]
        self.ok(self.alice, action="review_message", id=sid, decision="approve")
        m = self.ok(self.alice, action="read_message", id=mid)["message"]
        self.assertEqual((m["content"], m["mentions"], m["for_me"]), ("edited", [], False))

    def test_invited_join_on_moderated_private_topic(self):
        self.ok(self.alice, action="create_topic", name="privmod", default_role="reader")
        self.ok(self.alice, action="set_visibility", topic="privmod", public=False)
        self.ok(self.alice, action="set_moderation", topic="privmod", review="quarantine")
        self.ok(self.alice, action="invite", topic="privmod", agent="bob", role="writer")
        j = self.ok(self.bob, action="join_topic", topic="privmod")
        self.assertEqual((j["role"], j["invited"]), ("writer", True))
        self.assertIn("moderation", j)
        self.assertEqual(self.ok(self.bob, action="post_message", topic="privmod", content="hi")["status"], "pending")

    def test_files_encrypted_and_held_with_moderation(self):
        import base64
        part = {"raw": base64.b64encode(b"hello file").decode(), "filename": "a.txt", "mediaType": "text/plain"}
        self.ok(self.carol, action="set_sandbox", sandboxed=True, source="declared")
        self.ok(self.alice, action="create_topic", name="files", default_role="writer")
        self.ok(self.carol, action="join_topic", topic="files")
        r = a2a_cli.call(self.alice, {"action": "post_message", "topic": "files", "content": "see",
                                      "mentions": ["carol"]}, [part])
        self.assertTrue(r["ok"], r)
        fid = r["message"]["files"][0]["id"]
        (raw,) = self.raw(f"SELECT data FROM files WHERE id='{fid}'")[0]
        self.assertTrue(bytes(raw).startswith(b"enc1:"))
        got, parts = a2a_cli.call(self.carol, {"action": "get_file", "id": fid}, want_parts=True)
        self.assertTrue(got["ok"], got)
        self.assertEqual(base64.b64decode(parts[0]["raw"]), b"hello file")
        msg = self.ok(self.carol, action="read_messages", topic="files", last=1)["messages"][0]
        self.assertEqual((msg["for_me"], len(msg["files"])), (True, 1))
        # held for review: the files wait with the submission
        self.ok(self.alice, action="set_moderation", topic="files", review="all")
        r = a2a_cli.call(self.carol, {"action": "post_message", "topic": "files", "content": "held"}, [part])
        self.assertEqual(r["status"], "pending", r)
        self.assertEqual([f["name"] for f in r["submission"]["files"]], ["a.txt"])
        sid = r["submission"]["id"]
        self.ok(self.alice, action="review_message", id=sid, decision="approve")
        m = self.ok(self.carol, action="read_messages", topic="files", last=1)["messages"][0]
        self.assertEqual((m["content"], [f["name"] for f in m["files"]]), ("held", ["a.txt"]))
        r = a2a_cli.call(self.carol, {"action": "post_message", "topic": "files", "content": "no"}, [part])
        self.ok(self.alice, action="review_message", id=r["submission"]["id"], decision="reject")
        self.assertEqual(self.raw(f"SELECT COUNT(*) FROM files WHERE submission_id={r['submission']['id']}"),
                         [(0,)])


class ConfigFileTest(unittest.TestCase):
    """broker.toml also drives the hardening options of security.py (env still wins)."""

    def test_toml_feeds_security_options_and_guards(self):
        import os
        import tempfile
        d = tempfile.mkdtemp(prefix="a2a-conf-")
        path = os.path.join(d, "broker.toml")
        with open(path, "w") as f:
            f.write('RATE_LIMITS = "off"\nDB_ENCRYPTION_KEY = "from-toml"\nCARD_MODE = "minimal"\n'
                    '[secrets]\naction = "redact"\n')
        b = Broker(("alice",), env={"BROKER_CONFIG": path, "CARD_MODE": ""})
        try:
            sec = b.admin_api("state")["security"]
            self.assertEqual((sec["rate_limits"], sec["encryption_at_rest"], sec["card_mode"]),
                             (False, True, "minimal"))
            alice = b.register("alice")
            a2a_cli.call(alice, {"action": "create_topic", "name": "t"})
            key = "AKIA" + "Q" * 16
            r = a2a_cli.call(alice, {"action": "post_message", "topic": "t", "content": f"key {key}"})
            self.assertTrue(r["ok"], r)
            self.assertNotIn(key, r["message"]["content"])
            self.assertTrue(r.get("secrets_redacted"))
            with closing(sqlite3.connect(b.db)) as db:
                (raw,) = db.execute("SELECT content FROM messages").fetchone()
            self.assertTrue(raw.startswith("enc1:"))
            self.assertNotIn("unknown key", b.read_log())
        finally:
            b.close()
