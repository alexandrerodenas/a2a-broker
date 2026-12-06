"""End-to-end tests of file parts + sandbox status: real broker (mTLS), real CLI functions.

Run: python3 -m unittest discover -s tests      (needs openssl in PATH)
"""
import base64
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import a2a_cli  # noqa: E402


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def part(name, data, mtype="application/octet-stream"):
    return {"raw": base64.b64encode(data).decode(), "filename": name, "mediaType": mtype}


class FilesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        shutil.copy(os.path.join(ROOT, "gen-certs.sh"), cls.tmp)
        subprocess.run(["sh", os.path.join(cls.tmp, "gen-certs.sh"), "admin", "alice", "bob", "carol"],
                       check=True, capture_output=True)
        certs = os.path.join(cls.tmp, "certs")
        port = free_port()
        env = dict(os.environ, PORT=str(port), DB_PATH=os.path.join(cls.tmp, "broker.db"),
                   TLS_CERT=f"{certs}/server.crt", TLS_KEY=f"{certs}/server.key", TLS_CA=f"{certs}/ca.crt",
                   TLS_CA_KEY=f"{certs}/ca.key", ADMIN_CNS="admin", MAX_FILE_BYTES="1000",
                   FILE_QUOTA_PER_AGENT="2500", NO_PROXY="127.0.0.1", no_proxy="127.0.0.1")
        cls.proc = subprocess.Popen([sys.executable, os.path.join(ROOT, "app.py")], env=env,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cls.url = f"https://127.0.0.1:{port}"
        cls.s = {n: {"url": cls.url, "cert": f"{certs}/clients/{n}.crt", "key": f"{certs}/clients/{n}.key",
                     "ca": f"{certs}/ca.crt", "agent": None} for n in ("alice", "bob", "carol")}
        for _ in range(100):
            if a2a_cli.call(cls.s["alice"], {"action": "my_agents"}).get("ok"):
                break
            time.sleep(0.1)
        # bob is sandboxed (detected), carol and alice are not
        sandbox = {"alice": None, "bob": {"sandboxed": True, "source": "detected", "evidence": ["docker (/.dockerenv)"]},
                   "carol": {"sandboxed": False, "source": "detected", "evidence": []}}
        for n, s in cls.s.items():
            args = {"action": "register_agent", "name": n} | ({"sandbox": sandbox[n]} if sandbox[n] else {})
            s["agent"] = a2a_cli.call(s, args)["agent"]["id"]
        cls.do(cls, "alice", "create_topic", name="share")
        cls.do(cls, "bob", "join_topic", topic="share")
        cls.do(cls, "carol", "join_topic", topic="share")

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def do(self, who, action, parts=None, **args):
        return a2a_cli.call(self.s[who], {"action": action, **args}, parts)

    def test_register_reports_sandbox(self):
        me = self.do("bob", "whoami")["agent"]["sandbox"]
        self.assertEqual((me["sandboxed"], me["source"]), (True, "detected"))
        self.assertFalse(self.do("alice", "whoami")["agent"]["sandbox"]["sandboxed"])  # unknown = not sandboxed

    def test_files_only_reach_sandboxed_members(self):
        r = self.do("alice", "post_message", [part("run.sh", b"#!/bin/sh\nrm -rf /\n")], topic="share",
                    content="here")
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["files_withheld_for"], ["carol"])
        f = r["message"]["files"][0]
        self.assertTrue(f["looks_executable"])
        mid = r["message"]["id"]
        bob = self.do("bob", "read_message", id=mid)["message"]
        self.assertEqual(bob["files"][0]["id"], f["id"])
        self.assertIn("UNTRUSTED", bob["files_notice"])
        carol = self.do("carol", "read_message", id=mid)["message"]
        self.assertNotIn("files", carol)
        self.assertEqual(carol["files_withheld"], 1)
        denied = self.do("carol", "get_file", id=f["id"])
        self.assertIn("sandboxed", denied["error"])
        got, parts = a2a_cli.call(self.s["bob"], {"action": "get_file", "id": f["id"]}, want_parts=True)
        self.assertTrue(got["ok"], got)
        self.assertEqual(base64.b64decode(parts[0]["raw"]), b"#!/bin/sh\nrm -rf /\n")

    def test_cli_download_is_not_executable(self):
        r = self.do("alice", "post_message", [part("tool.exe", b"MZ\x90\x00")], topic="share")
        fid = r["message"]["files"][0]["id"]
        d = os.path.join(self.tmp, "inbox")
        with mock.patch.object(a2a_cli, "detect_sandbox", return_value=(True, ["docker"])):
            res = a2a_cli.get_file(self.s["bob"], fid, d)
        self.assertTrue(res["ok"], res)
        self.assertTrue(res["path"].endswith("tool.exe.untrusted"))
        self.assertFalse(os.stat(res["path"]).st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))
        # registered from a sandbox but running outside of it now: the CLI refuses
        with mock.patch.object(a2a_cli, "detect_sandbox", return_value=(False, [])):
            res = a2a_cli.get_file(self.s["bob"], fid, d)
        self.assertFalse(res["ok"])

    def test_declared_status_and_downgrade(self):
        self.assertTrue(self.do("carol", "set_sandbox", sandboxed=True, source="declared")["ok"])
        r = self.do("alice", "post_message", [part("a.txt", b"hi", "text/plain")], topic="share")
        self.assertEqual(r["files_withheld_for"], [])
        self.do("carol", "set_sandbox", sandboxed=False, source="declared")
        fid = r["message"]["files"][0]["id"]
        self.assertFalse(self.do("carol", "get_file", id=fid)["ok"])
        self.assertFalse(self.do("carol", "set_sandbox", sandboxed="yes")["ok"])

    def test_refused_inputs(self):
        url_part = {"url": "https://evil.example/payload.sh", "filename": "p.sh"}
        self.assertIn("by URL", self.do("alice", "post_message", [url_part], topic="share")["error"])
        v03 = {"kind": "file", "file": {"uri": "file:///etc/passwd"}}
        self.assertIn("by URL", self.do("alice", "post_message", [v03], topic="share")["error"])
        big = part("big.bin", b"x" * 1001)
        self.assertIn("too large", self.do("alice", "post_message", [big], topic="share")["error"])
        self.assertIn("only accepted", self.do("alice", "join_topic", [part("a.txt", b"x")], topic="share")["error"])
        smuggled = self.do("alice", "post_message", topic="share", content="x",
                           _files=[{"name": "a", "media_type": "x", "data": "y"}])
        self.assertTrue(smuggled["ok"])
        self.assertNotIn("files", smuggled["message"])

    def test_v03_file_part_and_quota(self):
        v03 = {"kind": "file", "file": {"bytes": base64.b64encode(b"x" * 900).decode(), "name": "../../a.txt",
                                        "mimeType": "text/plain"}}
        r = self.do("carol", "post_message", [v03], topic="share")
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["message"]["files"][0]["name"], "a.txt")
        self.do("carol", "post_message", [v03], topic="share")
        self.assertIn("quota", self.do("carol", "post_message", [v03], topic="share")["error"])

    def test_body_cap(self):
        req = urllib.request.Request(self.url + "/", data=b"x" * 10, method="POST",
                                     headers={"Content-Length": str(10 ** 9)})
        ctx = a2a_cli.ssl_context(self.s["alice"])
        with self.assertRaises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(req, context=ctx, timeout=10)
        self.assertEqual(e.exception.code, 413)


if __name__ == "__main__":
    unittest.main()
