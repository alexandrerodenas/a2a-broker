"""End-to-end tests of the hardening options: rate limits, audit log, agent card modes, certificate renewal,
intermediate CA + offline signing, encryption at rest, backups, body size limit.

Run: python3 -m unittest discover -s tests -v      (needs openssl in PATH, `cryptography` for encryption tests)
"""
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import unittest
import urllib.request
import uuid

from broker_harness import ROOT, Broker, a2a_cli

try:
    import cryptography  # noqa: F401
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False


def stream_first_event(s, topic):
    body = {"jsonrpc": "2.0", "id": "1", "method": "SendStreamingMessage",
            "params": {"message": {"messageId": str(uuid.uuid4()), "role": "ROLE_USER",
                                   "parts": [{"data": {"action": "watch_topic", "topic": topic}}]}}}
    req = urllib.request.Request(s["url"] + "/", data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "X-A2A-Agent": s["agent"]})
    r = urllib.request.urlopen(req, timeout=10, context=a2a_cli.ssl_context(s))
    for raw in r:
        line = raw.decode().strip()
        if line.startswith("data: "):
            return r, json.loads(line[6:])["result"]["message"]["parts"][0]["data"]


class LimitsAndAuditTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.b = Broker(("alice", "bob"), env={"RATE_LIMITS": "post=3/60,enroll=2/3600,watch=1",
                                              "MAX_BODY_BYTES": "20000", "CARD_MODE": "minimal"})
        cls.alice, cls.bob = cls.b.register("alice"), cls.b.register("bob")
        a2a_cli.call(cls.alice, {"action": "create_topic", "name": "lim"})

    @classmethod
    def tearDownClass(cls):
        cls.b.close()

    def test_post_rate_limit(self):
        a2a_cli.call(self.bob, {"action": "join_topic", "topic": "lim"})
        results = [a2a_cli.call(self.bob, {"action": "post_message", "topic": "lim", "content": f"m{i}"})
                   for i in range(4)]
        self.assertTrue(all(r["ok"] for r in results[:3]), results)
        self.assertIn("rate limited (post)", results[3]["error"])
        self.assertTrue(a2a_cli.call(self.bob, {"action": "read_messages", "topic": "lim"})["ok"])  # reads still work

    def test_enroll_rate_limit(self):
        codes = []
        for i in range(3):
            r = a2a_cli.rest(self.b.url, "/enroll", self.b.ssl_context(), {"name": f"spam{i}", "csr": "bad"})
            codes.append(r.get("error", ""))
        self.assertIn("rate limited (enroll)", codes[2])

    def test_watch_concurrency(self):
        first, ev = stream_first_event(self.alice, "lim")
        try:
            self.assertEqual(ev["event"], "subscribed")
            second, ev2 = stream_first_event(self.alice, "lim")
            second.close()
            self.assertIn("rate limited (watch)", ev2["error"])
        finally:
            first.close()

    def test_body_limit(self):
        r = a2a_cli.call(self.alice, {"action": "post_message", "topic": "lim", "content": "x" * 30000})
        self.assertFalse(r["ok"])
        self.assertIn("too large", json.dumps(r))

    def test_minimal_card(self):
        card = a2a_cli.rest(self.b.url, "/.well-known/agent-card.json", self.b.ssl_context())
        self.assertEqual(card["skills"], [])
        self.assertNotIn("Topic-based", card["description"])

    def test_audit_log(self):
        a2a_cli.call(self.alice, {"action": "create_topic", "name": "audited"})
        a2a_cli.call(self.alice, {"action": "grant", "topic": "audited", "agent": "bob", "role": "writer"})
        a2a_cli.call(self.alice, {"action": "post_message", "topic": "audited", "content": "secret body"})
        self.b.admin_api("delete_topic", {"topic": "audited"})
        rows = self.b.admin_api("audit?q=audited")["audit"]
        actions = [(r["action"], r["actor"]) for r in rows]
        self.assertIn(("create_topic", "alice"), actions)
        self.assertIn(("grant", "alice"), actions)
        self.assertIn(("admin.delete_topic", "admin"), actions)
        self.assertNotIn("post_message", [a for a, _ in actions])
        self.assertNotIn("secret body", json.dumps(rows))
        self.assertTrue(all(r["ip"] == "127.0.0.1" for r in rows))
        self.assertEqual(rows[0]["agent_name"] if rows[0]["action"] != "admin.delete_topic" else "alice", "alice")
        r = a2a_cli.rest(self.b.url, "/admin/api/audit", self.b.ssl_context("alice"))
        self.assertIn("admin certificate required", r["error"])


class CertificatesTest(unittest.TestCase):
    """Intermediate CA, renewal (automatic and approved), offline signing."""

    @classmethod
    def setUpClass(cls):
        cls.b = Broker(("alice", "bob", "dan"), intermediate=True)

    @classmethod
    def tearDownClass(cls):
        cls.b.close()

    def copy_session(self, name):
        d = os.path.join(self.b.tmp, "copy-" + name)
        os.makedirs(d, exist_ok=True)
        s = self.b.session(name)
        for k in ("cert", "key"):
            shutil.copy(s[k], d)
            s[k] = os.path.join(d, os.path.basename(s[k]))
        return s

    def test_intermediate_bundle(self):
        with open(os.path.join(self.b.certs, "ca.crt")) as f:
            bundle = f.read()
        self.assertEqual(bundle.count("BEGIN CERTIFICATE"), 2)
        root = os.path.join(self.b.certs, "root", "root.crt")
        out = subprocess.run(["openssl", "x509", "-in", root, "-noout", "-fingerprint", "-sha256"],
                             capture_output=True, text=True, check=True).stdout
        state = self.b.admin_api("state")
        self.assertEqual(state["ca_fingerprint"], out.split("=", 1)[1].strip().upper())
        self.assertEqual(a2a_cli.root_fp(bundle), state["ca_fingerprint"].replace(":", ""))

    def test_auto_renewal_keeps_agents_and_revokes_old_cert(self):
        s = self.copy_session("alice")
        old = dict(s)
        aid = a2a_cli.call(s, {"action": "register_agent", "name": "alice"})["agent"]["id"]
        with open(s["cert"]) as f:
            old_pem = f.read()
        shutil.copy(s["cert"], s["cert"] + ".orig")
        shutil.copy(s["key"], s["key"] + ".orig")
        r = a2a_cli.renew(s)
        self.assertEqual(r["status"], "renewed", r)
        with open(s["cert"]) as f:
            self.assertNotEqual(f.read(), old_pem)
        me = a2a_cli.call({**s, "agent": aid}, {"action": "whoami"})
        self.assertTrue(me["ok"], me)
        self.assertLess(me["cert_days_left"], 91)
        stale = {**old, "cert": s["cert"] + ".orig", "key": s["key"] + ".orig"}
        self.assertFalse(a2a_cli.call(stale, {"action": "my_agents"})["ok"])
        actions = [a["action"] for a in self.b.admin_api("audit?q=renew")["audit"]]
        self.assertIn("renew_request", actions)

    def test_offline_signing_and_approved_renewal(self):
        self.b.restart(TLS_CA_KEY="/nonexistent/ca.key", RENEW_AUTO="0")
        try:
            s = self.copy_session("bob")
            r = a2a_cli.renew(s)
            self.assertEqual(r["status"], "pending", r)
            req = [e for e in self.b.admin_api("state")["enrollments"] if e["status"] == "pending"][0]
            self.assertIn("sign the CSR offline", self.b.admin_api("approve_enrollment", {"id": req["id"]})["error"])
            csr = self.b.admin_api("csr?id=" + req["id"])["csr"]
            d = os.path.join(self.b.tmp, "offline")
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, "bob.csr"), "w") as f:
                f.write(csr)
            # a cert for another key is refused
            wrong = self.b.session("dan")["cert"]
            with open(wrong) as f:
                self.assertIn("public key", self.b.admin_api("issue_enrollment", {"id": req["id"], "cert": f.read()})["error"])
            env = dict(os.environ, CA_CERT=os.path.join(self.b.certs, "ca.crt"), CA_KEY=os.path.join(self.b.certs, "ca.key"))
            subprocess.run(["sh", os.path.join(ROOT, "sign-csr.sh"), os.path.join(d, "bob.csr")], env=env,
                           check=True, capture_output=True)
            with open(os.path.join(d, "bob.crt")) as f:
                ok = self.b.admin_api("issue_enrollment", {"id": req["id"], "cert": f.read()})
            self.assertEqual(ok["status"], "approved", ok)
            r = a2a_cli.renew(s)
            self.assertEqual(r["status"], "renewed", r)
            self.assertEqual(a2a_cli.call(s, {"action": "my_agents"})["cert_cn"], "bob")
        finally:
            self.b.restart(TLS_CA_KEY=os.path.join(self.b.certs, "ca.key"), RENEW_AUTO="1")


@unittest.skipUnless(HAVE_CRYPTO, "needs the cryptography package")
class EncryptionAndBackupTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.b = Broker(("alice",), env={"BACKUP_DIR": "", "CARD_MODE": "private"})
        cls.alice = cls.b.register("alice")
        a2a_cli.call(cls.alice, {"action": "create_topic", "name": "enc"})
        a2a_cli.call(cls.alice, {"action": "post_message", "topic": "enc", "content": "before key"})
        cls.backups = os.path.join(cls.b.tmp, "backups")
        cls.b.restart(DB_ENCRYPTION_KEY="correct horse", BACKUP_DIR=cls.backups, BACKUP_PASSPHRASE="pw")

    @classmethod
    def tearDownClass(cls):
        cls.b.close()

    def raw_contents(self, path=None):
        con = sqlite3.connect(path or self.b.db)
        try:
            return [r[0] for r in con.execute("SELECT content FROM messages ORDER BY id")]
        finally:
            con.close()

    def test_contents_encrypted_at_rest(self):
        a2a_cli.call(self.alice, {"action": "post_message", "topic": "enc", "content": "after key"})
        raw = self.raw_contents()
        self.assertTrue(all(c.startswith("enc1:") for c in raw), raw)
        msgs = a2a_cli.call(self.alice, {"action": "read_messages", "topic": "enc"})["messages"]
        self.assertEqual([m["content"] for m in msgs][:2], ["before key", "after key"])

    def test_wrong_or_missing_key_refuses_to_start(self):
        for env in ({"DB_ENCRYPTION_KEY": "wrong"}, {"DB_ENCRYPTION_KEY": ""}):
            p = subprocess.run([sys.executable, os.path.join(ROOT, "app.py")], env={**self.b.env, **env,
                               "PORT": "1"}, capture_output=True, text=True, timeout=30)
            self.assertNotEqual(p.returncode, 0)
            self.assertIn("DB_ENCRYPTION_KEY", p.stderr)

    def test_encrypted_backup_roundtrip(self):
        r = self.b.admin_api("backup", {"reason": "test"})
        self.assertTrue(r["backup"].endswith(".db.enc"), r)
        src = os.path.join(self.backups, r["backup"])
        with open(src, "rb") as f:
            self.assertTrue(f.read().startswith(b"A2ABK1"))
        out = os.path.join(self.b.tmp, "restored.db")
        subprocess.run([sys.executable, os.path.join(ROOT, "security.py"), "decrypt-backup", src, out],
                       env=dict(os.environ, BACKUP_PASSPHRASE="pw"), check=True, capture_output=True)
        self.assertTrue(self.raw_contents(out))

    def test_private_card(self):
        r = a2a_cli.rest(self.b.url, "/.well-known/agent-card.json", self.b.ssl_context())
        self.assertIn("client certificate required", r["error"])
        self.assertEqual(a2a_cli.rest(self.b.url, "/.well-known/agent-card.json",
                                      self.b.ssl_context("alice"))["name"], "A2A Broker")


if __name__ == "__main__":
    unittest.main()
