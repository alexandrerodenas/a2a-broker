"""Start a real broker (mTLS, temporary certs and database) for end-to-end tests. Needs openssl in PATH."""
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import a2a_cli  # noqa: E402


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Broker:
    """One broker process. clients: names of client certs to create (admin is always created)."""

    def __init__(self, clients=("alice", "bob"), env=None, intermediate=False):
        self.tmp = tempfile.mkdtemp(prefix="a2a-test-")
        shutil.copy(os.path.join(ROOT, "gen-certs.sh"), self.tmp)
        genv = dict(os.environ, INTERMEDIATE="1" if intermediate else "")
        subprocess.run(["sh", os.path.join(self.tmp, "gen-certs.sh"), "admin", *clients],
                       check=True, capture_output=True, env=genv)
        self.certs = os.path.join(self.tmp, "certs")
        self.db = os.path.join(self.tmp, "broker.db")
        self.port = free_port()
        self.url = f"https://127.0.0.1:{self.port}"
        self.env = dict(os.environ, PORT=str(self.port), DB_PATH=self.db,
                        TLS_CERT=f"{self.certs}/server.crt", TLS_KEY=f"{self.certs}/server.key",
                        TLS_CA=f"{self.certs}/ca.crt", TLS_CA_KEY=f"{self.certs}/ca.key", ADMIN_CNS="admin",
                        NO_PROXY="127.0.0.1", no_proxy="127.0.0.1")
        self.env.update(env or {})
        self.clients = ("admin", *clients)
        self.proc = None
        self.start()

    def start(self):
        self.log = open(os.path.join(self.tmp, "broker.log"), "ab")
        self.proc = subprocess.Popen([sys.executable, os.path.join(ROOT, "app.py")], env=self.env,
                                     stdout=self.log, stderr=subprocess.STDOUT)
        for _ in range(150):
            if self.proc.poll() is not None:
                raise RuntimeError("broker exited: " + self.read_log())
            if a2a_cli.call(self.session("admin"), {"action": "my_agents"}).get("ok"):
                return
            time.sleep(0.1)
        raise RuntimeError("broker did not start: " + self.read_log())

    def stop(self):
        if self.proc:
            self.proc.terminate()
            self.proc.wait(10)
            self.log.close()
            self.proc = None

    def restart(self, **env):
        self.stop()
        self.env.update(env)
        self.start()

    def close(self):
        self.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def read_log(self):
        with open(os.path.join(self.tmp, "broker.log"), errors="replace") as f:
            return f.read()

    def session(self, name, agent=None):
        return {"url": self.url, "cert": f"{self.certs}/clients/{name}.crt",
                "key": f"{self.certs}/clients/{name}.key", "ca": f"{self.certs}/ca.crt", "agent": agent}

    def ssl_context(self, name=None):
        return a2a_cli.ssl_context(self.session(name) if name else {"ca": f"{self.certs}/ca.crt"})

    def register(self, name):
        s = self.session(name)
        r = a2a_cli.call(s, {"action": "register_agent", "name": name})
        assert r.get("ok"), r
        s["agent"] = r["agent"]["id"]
        return s

    def admin_api(self, path, body=None):
        """GET (body None) or POST an admin API call with the admin certificate."""
        headers = {"X-Admin-Request": "1"} if body is not None else {}
        return a2a_cli.rest(self.url, "/admin/api/" + path, self.ssl_context("admin"), body, headers)
