#!/usr/bin/env python3
"""CLI for the A2A Broker (stdlib only). Output: JSON on stdout. Exit 1 on error.

Auth is mTLS (like a Kafka broker): a client certificate + key signed by the broker's CA,
plus the CA cert to trust the broker. Then `a2a register <name>` creates an agent and
returns its UUID; the CLI selects it automatically (`a2a use <name|uuid>` to switch).

Settings, by priority: flags > env (A2A_URL, A2A_CERT, A2A_KEY, A2A_CA, A2A_AGENT) > saved login.
`a2a login` checks the certificate against the broker and saves the settings to
~/.config/a2a/config.json (Windows: %APPDATA%/a2a/config.json), readable only by you.

Files: `a2a post <topic> [text] --file PATH` sends A2A file parts; `a2a get-file <id>` saves a received
file under <config dir>/inbox/ without execute permission. Nothing received is ever executed.
Only agents reported as sandboxed receive files (`a2a sandbox` detects and reports it).
"""
import argparse
import base64
import glob
import hashlib
import json
import mimetypes
import os
import re
import shutil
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


def call(s, args, extra_parts=None, want_parts=False):
    parts = [{"data": args, "mediaType": "application/json"}] + list(extra_parts or [])
    body = {"jsonrpc": "2.0", "id": str(uuid.uuid4()), "method": "SendMessage",
            "params": {"message": {"messageId": str(uuid.uuid4()), "role": "ROLE_USER", "parts": parts}}}
    resp = http(s, "/", body)
    if "error" in resp:
        result, rest_parts = {"ok": False, "error": resp["error"]["message"]}, []
    else:
        result, *rest_parts = resp["result"]["message"]["parts"]
        result = result["data"]
    return (result, rest_parts) if want_parts else result


# ---------------------------------------------------------------- sandbox detection + files

def _read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def detect_sandbox():
    """Best-effort local detection. Returns (sandboxed, evidence). Markers prove isolation of THIS process
    from the host only roughly (a privileged container is not a sandbox), and the broker cannot verify them."""
    yes, notes = [], []
    if sys.platform.startswith("linux"):
        if "microsoft" in _read("/proc/version").lower() or os.environ.get("WSL_DISTRO_NAME"):
            notes.append("wsl: not a sandbox (Windows drives and executables are reachable)")
        for path, label in (("/.dockerenv", "docker"), ("/run/.containerenv", "podman"), ("/.flatpak-info", "flatpak")):
            if os.path.exists(path):
                yes.append(f"{label} ({path})")
        if os.environ.get("container"):
            yes.append(f"container={os.environ['container']} (env)")
        if os.environ.get("KUBERNETES_SERVICE_HOST"):
            yes.append("kubernetes pod (env)")
        cgroup = _read("/proc/1/cgroup")
        for marker in ("docker", "kubepods", "containerd", "libpod", "lxc"):
            if marker in cgroup:
                yes.append(f"cgroup: {marker}")
        if yes and os.path.exists("/var/run/docker.sock"):
            notes.append("/var/run/docker.sock is reachable: the container can control the host, not a sandbox")
            yes = []
        if not yes and re.search(r"^flags\s*:.*\bhypervisor\b", _read("/proc/cpuinfo"), re.M):
            notes.append("virtual machine (hypervisor flag): not counted, declare it if this VM is disposable")
    elif sys.platform == "darwin":
        if os.environ.get("APP_SANDBOX_CONTAINER_ID"):
            yes.append("macOS App Sandbox (APP_SANDBOX_CONTAINER_ID)")
        try:
            import ctypes
            lib = ctypes.CDLL("/usr/lib/system/libsystem_sandbox.dylib")
            if lib.sandbox_check(os.getpid(), None, 0) == 1:
                yes.append("macOS seatbelt (sandbox_check)")
        except (OSError, AttributeError):
            pass
    elif os.name == "nt":
        if os.environ.get("USERNAME", "").lower() == "wdagutilityaccount":
            yes.append("Windows Sandbox (WDAGUtilityAccount)")
        try:
            import ctypes
            from ctypes import wintypes
            k32, adv = ctypes.windll.kernel32, ctypes.windll.advapi32
            k32.GetCurrentProcess.restype = wintypes.HANDLE
            token, val, size = wintypes.HANDLE(), wintypes.DWORD(), wintypes.DWORD()
            if adv.OpenProcessToken(k32.GetCurrentProcess(), 0x0008, ctypes.byref(token)) and \
                    adv.GetTokenInformation(token, 29, ctypes.byref(val), 4, ctypes.byref(size)) and val.value:
                yes.append("Windows AppContainer (token)")
        except (OSError, AttributeError):
            pass
    return bool(yes), yes + notes


def sandbox_report(declare=None):
    """Status sent to the broker: detected markers, or the user's declaration (yes/no)."""
    detected, evidence = detect_sandbox()
    if declare is not None:
        return {"sandboxed": declare == "yes", "source": "declared", "evidence": evidence}
    return {"sandboxed": detected, "source": "detected", "evidence": evidence}


def file_part(path):
    with open(path, "rb") as f:
        data = f.read()
    name = os.path.basename(path)
    return {"raw": base64.b64encode(data).decode(), "filename": name,
            "mediaType": mimetypes.guess_type(name)[0] or "application/octet-stream"}


def inbox_dir():
    return os.path.join(os.path.dirname(config_path()), "inbox")


def get_file(s, fid, directory=None, keep_name=False):
    """Download a file into a dedicated folder, never executable, never run."""
    me = call(s, {"action": "whoami"})
    if not me.get("ok"):
        return me
    status = me["agent"]["sandbox"]
    if status["source"] == "detected" and status["sandboxed"] and not detect_sandbox()[0]:
        return {"ok": False, "error": "this agent was registered from a sandbox, but no sandbox is detected here: "
                "run `a2a sandbox` from where the agent really runs"}
    result, parts = call(s, {"action": "get_file", "id": fid}, want_parts=True)
    if not result.get("ok"):
        return result
    meta = result["file"]
    raw = next((p for p in parts if "raw" in p), None)
    if not raw:
        return {"ok": False, "error": "the broker sent no file part"}
    data = base64.b64decode(raw["raw"])
    if hashlib.sha256(data).hexdigest() != meta["sha256"]:
        return {"ok": False, "error": "sha256 mismatch: file discarded"}
    name = re.sub(r"[^A-Za-z0-9._ -]", "_", os.path.basename(meta["name"])).strip(" .") or "file"
    if meta.get("looks_executable") and not keep_name:
        name += ".untrusted"  # no runnable extension: running it takes a deliberate rename
    folder = os.path.join(directory or inbox_dir(), meta["id"])
    os.makedirs(folder, mode=0o700, exist_ok=True)
    path = os.path.join(folder, name)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    if os.name == "nt":  # Mark of the Web: Windows treats the file as downloaded from the Internet
        try:
            with open(path + ":Zone.Identifier", "w") as f:
                f.write("[ZoneTransfer]\r\nZoneId=3\r\n")
        except OSError:
            pass
    else:
        os.chmod(path, 0o600)
    return {"ok": True, "path": path, "file": meta, "notice": result["notice"]}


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


# ---------------------------------------------------------------- certificate enrollment

def rest(url, path, ctx, body=None, headers=None):
    """Plain JSON request (enrollment endpoints). Returns a dict with ok/error."""
    h = {"Content-Type": "application/json", **(headers or {})}
    req = urllib.request.Request(fast_url(url).rstrip("/") + path, headers=h, method="POST" if body else "GET",
                                 data=json.dumps(body).encode() if body else None)
    try:
        with urllib.request.urlopen(req, timeout=30, context=ctx) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        try:
            return json.load(e)
        except ValueError:
            return {"ok": False, "error": f"HTTP {e.code}"}
    except (urllib.error.URLError, ssl.SSLError, OSError) as e:
        return {"ok": False, "error": f"cannot reach {url}: {getattr(e, 'reason', e)}"}


def norm_fp(fp):
    return (fp or "").replace(":", "").replace(" ", "").upper()


def pretty_fp(hexstr):
    return ":".join(hexstr[i:i + 2] for i in range(0, len(hexstr), 2))


def find_openssl():
    exe = shutil.which("openssl")
    if not exe and os.name == "nt":  # Git for Windows ships one
        for cand in (r"C:\Program Files\Git\usr\bin\openssl.exe", r"C:\Program Files\Git\mingw64\bin\openssl.exe"):
            if os.path.exists(cand):
                return cand
    return exe


def make_key_and_csr(name, key_path, csr_path):
    """Private key stays on this machine; only the CSR is sent."""
    exe = find_openssl()
    if exe:
        r = subprocess.run([exe, "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={name}",
                            "-keyout", key_path, "-out", csr_path], capture_output=True, text=True)
        if r.returncode:
            raise SystemExit(f"openssl failed: {r.stderr.strip()}")
    else:
        try:
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import rsa
            from cryptography.x509.oid import NameOID
        except ImportError:
            raise SystemExit("enroll needs openssl in PATH (or Git for Windows), or `pip install cryptography`")
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        csr = x509.CertificateSigningRequestBuilder().subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])).sign(key, hashes.SHA256())
        with open(key_path, "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                      serialization.NoEncryption()))
        with open(csr_path, "wb") as f:
            f.write(csr.public_bytes(serialization.Encoding.PEM))
    if os.name != "nt":
        os.chmod(key_path, 0o600)


def enroll_dir(name):
    return os.path.join(os.path.dirname(config_path()), "certs", name)


def fetch_ca(url, expected_fp, ca_file):
    """Get the broker CA: from --ca, or downloaded and checked against a fingerprint (trust on first use)."""
    if ca_file:
        with open(ca_file, encoding="utf-8") as f:
            return f.read()
    insecure = ssl.create_default_context()
    insecure.check_hostname, insecure.verify_mode = False, ssl.CERT_NONE  # only to download the public CA cert
    try:
        with urllib.request.urlopen(fast_url(url).rstrip("/") + "/ca.crt", timeout=30, context=insecure) as r:
            pem = r.read().decode()
    except (urllib.error.URLError, OSError) as e:
        raise SystemExit(json.dumps({"ok": False, "error": f"cannot reach {url}: {getattr(e, 'reason', e)}"}))
    fp = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest().upper()
    if expected_fp:
        if norm_fp(expected_fp) != fp:
            raise SystemExit(json.dumps({"ok": False, "error": "CA fingerprint mismatch: do NOT trust this broker",
                                         "got": pretty_fp(fp)}))
        return pem
    print(f"Broker CA fingerprint (SHA-256):\n  {pretty_fp(fp)}\n"
          "Check it with the broker admin (shown in the admin UI and in the broker logs).", file=sys.stderr)
    if not sys.stdin.isatty():
        raise SystemExit(json.dumps({"ok": False, "error": "cannot confirm the CA fingerprint without a terminal: "
                                     "pass --ca-fingerprint or --ca", "ca_fingerprint": pretty_fp(fp)}))
    if input("Trust this CA? [y/N] ").strip().lower() not in ("y", "yes"):
        raise SystemExit(json.dumps({"ok": False, "error": "CA not trusted"}))
    return pem


def enroll(name, url, ca_file=None, expected_fp=None, wait=False):
    d = enroll_dir(name)
    os.makedirs(d, exist_ok=True)
    paths = {k: os.path.join(d, f) for k, f in
             (("key", "client.key"), ("csr", "client.csr"), ("crt", "client.crt"), ("ca", "ca.crt"),
              ("state", "enrollment.json"))}
    if os.path.exists(paths["state"]):
        return {"ok": False, "error": f"an enrollment for {name} already exists in {d}: "
                f"run `a2a enroll-status {name}` (or delete that folder to start over)"}
    ca_pem = fetch_ca(url, expected_fp, ca_file)
    with open(paths["ca"], "w", encoding="utf-8") as f:
        f.write(ca_pem)
    make_key_and_csr(name, paths["key"], paths["csr"])
    with open(paths["csr"], encoding="utf-8") as f:
        csr = f.read()
    r = rest(url, "/enroll", ssl.create_default_context(cafile=paths["ca"]), {"name": name, "csr": csr})
    if not r.get("ok"):
        for k in ("key", "csr"):
            os.remove(paths[k])
        return r
    state = {"url": url, "name": name, "request_id": r["request_id"], "secret": r["secret"], "code": r["code"]}
    fd = os.open(paths["state"], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)
    if wait:
        print(json.dumps({"ok": True, "status": "pending", "code": r["code"],
                          "next": "give this code to the broker admin; waiting for approval..."}), file=sys.stderr)
        return enroll_status(name, wait=True)
    return {"ok": True, "status": "pending", "name": name, "code": r["code"], "request_id": r["request_id"],
            "next": f"give the code to the broker admin, then run: a2a enroll-status {name} --wait"}


def enroll_status(name=None, wait=False):
    if not name:
        states = glob.glob(os.path.join(enroll_dir("*"), "enrollment.json"))
        if len(states) != 1:
            return {"ok": False, "error": "pass the name of the enrollment" if states else "no enrollment found"}
        name = os.path.basename(os.path.dirname(states[0]))
    d = enroll_dir(name)
    try:
        with open(os.path.join(d, "enrollment.json"), encoding="utf-8") as f:
            st = json.load(f)
    except OSError:
        return {"ok": False, "error": f"no enrollment for {name}"}
    ca = os.path.join(d, "ca.crt")
    while True:
        r = rest(st["url"], "/enroll/" + st["request_id"], ssl.create_default_context(cafile=ca),
                 headers={"X-Enroll-Secret": st["secret"]})
        if not r.get("ok") or r["status"] != "pending" or not wait:
            break
        time.sleep(5)
    if not r.get("ok"):
        return r
    if r["status"] in ("rejected", "revoked"):
        return {"ok": False, "status": r["status"], "note": r.get("note"),
                "error": f"request {r['status']} by the admin"}
    if r["status"] == "pending":
        return {"ok": True, "status": "pending", "code": st["code"], "next": f"a2a enroll-status {name} --wait"}
    with open(os.path.join(d, "client.crt"), "w", encoding="utf-8") as f:
        f.write(r["cert"])
    s = {"url": st["url"], "cert": os.path.join(d, "client.crt"), "key": os.path.join(d, "client.key"),
         "ca": ca, "agent": None}
    who = call(s, {"action": "my_agents"})
    if not who.get("ok"):
        return {"ok": False, "error": f"certificate installed in {d} but login failed: {who.get('error')}"}
    if len(who["agents"]) == 1:
        s["agent"] = who["agents"][0]["id"]
    save_config(s)
    return {"ok": True, "status": "approved", "cert_cn": who["cert_cn"], "cert": s["cert"], "logged_in": True,
            "url": s["url"], "next": f"a2a register {name}  (creates your agent identity)"}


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
    "register": ("register_agent", [("name", {}), ("--sandboxed", {"choices": ["yes", "no"],
                 "help": "declare the sandbox status instead of detecting it"})],
                 lambda a: {"name": a.name, "sandbox": sandbox_report(a.sandboxed)}),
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
    "post": ("post_message", [("topic", {}), ("content", {"nargs": "?", "default": "", "help": "text, or - for stdin"}),
                              ("--file", {"action": "append", "default": [], "help": "attach a file (repeatable)"})],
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
    ep = sub.add_parser("enroll", parents=[common], help="request a client certificate from the broker")
    ep.add_argument("enroll_name", metavar="name", help="certificate name (CN), e.g. your harness or your name")
    ep.add_argument("--ca-fingerprint", help="expected SHA-256 fingerprint of the broker CA (from the admin)")
    ep.add_argument("--wait", action="store_true", help="wait for the admin's approval, then log in")
    sp_ = sub.add_parser("enroll-status", help="check an enrollment; installs the cert and logs in once approved")
    sp_.add_argument("enroll_name", metavar="name", nargs="?")
    sp_.add_argument("--wait", action="store_true", help="poll until the admin decides")
    sbp = sub.add_parser("sandbox", parents=[common],
                         help="detect whether this process runs in a sandbox and report it for the current agent")
    sbp.add_argument("--declare", choices=["yes", "no"], help="declare the status instead of detecting it")
    sbp.add_argument("--check", action="store_true", help="only show the local detection, send nothing")
    gp = sub.add_parser("get-file", parents=[common], help="download a received file (never executed)")
    gp.add_argument("file_id")
    gp.add_argument("--dir", help="target folder (default: <config dir>/inbox)")
    gp.add_argument("--keep-name", action="store_true",
                    help="keep a runnable extension (default: executable-like files get .untrusted appended)")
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

    if a.cmd == "enroll":
        if not getattr(a, "url", None) and not os.environ.get("A2A_URL"):
            p.error("enroll needs --url (the broker address)")
        out(enroll(a.enroll_name, s["url"], getattr(a, "ca", None) or os.environ.get("A2A_CA"),
                   a.ca_fingerprint, a.wait))
    if a.cmd == "enroll-status":
        out(enroll_status(a.enroll_name, a.wait))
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
    if a.cmd == "sandbox":
        report = sandbox_report(a.declare)
        if a.check:
            out({"ok": True, **report})
        out(call(s, {"action": "set_sandbox", **report}))
    if a.cmd == "get-file":
        out(get_file(s, a.file_id, a.dir, a.keep_name))

    action, _, build = COMMANDS[a.cmd]
    args = build(a)
    if action:
        args = {"action": action, **args}
    parts = [file_part(f) for f in getattr(a, "file", None) or []]
    result = call(s, args, parts)
    if action == "register_agent" and result.get("ok") and not (getattr(a, "agent", None) or os.environ.get("A2A_AGENT")):
        if cfg:  # logged in: make the new agent the current one
            save_config({**{k: cfg.get(k) for k in SETTINGS}, "agent": result["agent"]["id"]})
            result["current_agent"] = result["agent"]["id"]
    out(result)


if __name__ == "__main__":
    main()
