"""Broker-wide content guards, set once at broker startup (config file or env, see README "Content guards").

1. Secret scan (ON by default, stdlib only, deterministic):
   regexes for well-known credential formats + `password = ...` style assignments filtered by entropy.
   Action: block (the post is refused, nothing is stored) or redact (the secret is replaced by
   [REDACTED:<rule>] before it is stored, broadcast or sent to a moderation model).

2. Prompt-injection guard (OFF by default):
   a small local text classifier (default: Meta Llama Prompt Guard 2 22M, ONNX) run with onnxruntime.
   Its Python dependencies (onnxruntime, tokenizers, numpy) are imported only when the guard is enabled,
   and its model is only fetched when enabled and not offline. Offline (air-gapped): the model must already
   be in INJECTION_GUARD_MODEL_DIR (mounted volume or pre-baked image); no network call is ever made.

Fetch the model on a connected machine (offline bundle):
    python guards.py fetch-model ./models/prompt-guard      (HF_TOKEN=... for the gated Meta repos)
"""
import json
import math
import os
import re
import sys
import tempfile
import urllib.request

# ---------------------------------------------------------------- secrets

# (rule id, regex). A named group `v` = only that part is the secret (and gets redacted).
SECRET_RULES = [
    ("private_key", r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END (?:[A-Z0-9]+ )*"
                    r"PRIVATE KEY(?: BLOCK)?-----|$)"),
    ("aws_access_key", r"\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b"),
    ("github_token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b"),
    ("gitlab_token", r"\bglpat-[A-Za-z0-9_-]{20,}"),
    ("slack_token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    ("slack_webhook", r"https://hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]+"),
    ("anthropic_key", r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
    ("openai_key", r"\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}"),
    ("google_api_key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("stripe_key", r"\b[sr]k_(?:live|test)_[0-9A-Za-z]{20,}\b"),
    ("huggingface_token", r"\bhf_[A-Za-z0-9]{30,}\b"),
    ("npm_token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("jwt", r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    ("url_password", r"\b[a-z][a-z0-9+.-]*://[^\s:/@]+:(?P<v>[^\s@/]{3,})@"),
    ("password_assignment",
     r"(?i)\b[\w.-]*(?:password|passwd|passphrase|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|"
     r"private[_-]?key|client[_-]?secret|credentials?)[\w.-]*[\"']?\s*(?::=|=|:)\s*[\"']?(?P<v>[^\s\"',;`]{8,})"),
]
_COMPILED = [(rule, re.compile(rx)) for rule, rx in SECRET_RULES]
SECRET_RULE_IDS = [r for r, _ in SECRET_RULES]
# values that are obviously not real secrets (docs, examples, templates)
_PLACEHOLDER = re.compile(r"(?i)^(?:[x*._-]+|<[^>]*>|\$\{?[\w.-]+\}?|%\w+%|\{\{.*\}\}|.*(?:example|changeme|"
                          r"placeholder|your[_-]?|redacted|dummy|sample|xxxx).*|password\d*|secret\d*|"
                          r"pass(?:word)?123|null|none|true|false|undefined|\[redacted:[\w]+\])$")
# values of `token = ...` that are code, not secrets: calls, indexing, attribute paths, plain numbers
_CODE_LIKE = re.compile(r"[()\[\]{}]|^[A-Za-z_]\w*\.[A-Za-z_]|^\d+$")
ENTROPY_MIN = 3.0  # bits/char for generic assignments (password = ...); known formats need none


def entropy(s):
    counts = {ch: s.count(ch) for ch in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


def find_secrets(text, ignore=()):
    """Return the secrets found in text: [{rule, start, end, line, preview}], non-overlapping, in order."""
    found = []
    for rule, rx in _COMPILED:
        if rule in ignore:
            continue
        for m in rx.finditer(text):
            start, end = m.span("v") if "v" in rx.groupindex else m.span()
            value = text[start:end]
            if rule in ("url_password", "password_assignment"):
                value = value.rstrip(".)]}")
                end = start + len(value)
                if _PLACEHOLDER.match(value) or (rule == "password_assignment" and (
                        _CODE_LIKE.search(value) or entropy(value) < ENTROPY_MIN)):
                    continue
            if any(start < f["end"] and f["start"] < end for f in found):
                continue  # already covered by a more specific rule
            found.append({"rule": rule, "start": start, "end": end, "line": text.count("\n", 0, start) + 1,
                          "preview": value[:4] + "…"})
    return sorted(found, key=lambda f: f["start"])


def redact(text, findings):
    for f in sorted(findings, key=lambda f: f["start"], reverse=True):
        text = text[:f["start"]] + f"[REDACTED:{f['rule']}]" + text[f["end"]:]
    return text


def public_findings(findings):
    """What the author is told: where and what kind, never the secret itself."""
    return [{"rule": f["rule"], "line": f["line"], "preview": f["preview"]} for f in findings]


# ---------------------------------------------------------------- prompt injection

DEFAULT_REPO = "gravitee-io/Llama-Prompt-Guard-2-22M-onnx"  # ONNX export of meta-llama/Llama-Prompt-Guard-2-22M
DEFAULT_MODEL_FILE = "model.quant.onnx"                     # int8, ~70 MB; model.onnx (fp32) also accepted
MODEL_FILES = ("tokenizer.json", "config.json")
MALICIOUS_LABELS = ("malicious", "injection", "jailbreak", "unsafe", "label_1")


class GuardUnavailable(Exception):
    pass


def fetch_model(dest, repo=DEFAULT_REPO, model_file=DEFAULT_MODEL_FILE, token=None,
                base_url="https://huggingface.co"):
    """Download the model files into dest (atomic per file). Only called when the guard is ON and not offline,
    or explicitly with `python guards.py fetch-model`."""
    os.makedirs(dest, exist_ok=True)
    for name in (model_file, *MODEL_FILES):
        target = os.path.join(dest, name)
        if os.path.exists(target):
            continue
        req = urllib.request.Request(f"{base_url.rstrip('/')}/{repo}/resolve/main/{name}")
        if token:
            req.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(req, timeout=120) as r, \
                    tempfile.NamedTemporaryFile(dir=dest, delete=False) as tmp:
                while chunk := r.read(1 << 20):
                    tmp.write(chunk)
        except OSError as e:
            if name == "config.json":  # optional: labels default to [benign, malicious]
                continue
            raise GuardUnavailable(f"cannot download {repo}/{name}: {e}") from e
        os.replace(tmp.name, target)
        print(f"downloaded {repo}/{name} -> {target}", flush=True)


class InjectionGuard:
    """Sequence classifier (ONNX) giving a 0..1 probability that a text is a prompt injection/jailbreak.

    Texts longer than the model window (512 tokens) are scanned in overlapping windows, all of them (an
    injection hidden at the end of a long message is still seen); the highest score wins."""

    def __init__(self, model_dir, model_file=DEFAULT_MODEL_FILE, threads=1):
        try:  # imported here only: a broker with the guard OFF needs none of this
            import numpy as np
            import onnxruntime as ort
            from tokenizers import Tokenizer
        except ImportError as e:
            raise GuardUnavailable(f"injection guard needs onnxruntime, tokenizers and numpy ({e}). "
                                   "Use the guard image (Dockerfile.guard) or pip install -r "
                                   "requirements-guard.txt") from e
        path = os.path.join(model_dir, model_file)
        if not os.path.exists(path) and os.path.exists(os.path.join(model_dir, "model.onnx")):
            path = os.path.join(model_dir, "model.onnx")
        if not os.path.exists(path) or not os.path.exists(os.path.join(model_dir, "tokenizer.json")):
            raise GuardUnavailable(f"model not found in {model_dir} (need {model_file} and tokenizer.json)")
        self.np = np
        opts = ort.SessionOptions()
        opts.intra_op_num_threads = max(int(threads), 1)
        self.session = ort.InferenceSession(path, opts, providers=["CPUExecutionProvider"])
        self.inputs = {i.name for i in self.session.get_inputs()}
        self.tok = Tokenizer.from_file(os.path.join(model_dir, "tokenizer.json"))
        self.tok.no_padding()
        self.tok.no_truncation()
        specials = self.tok.encode("").ids  # e.g. [CLS] [SEP]
        self.prefix, self.suffix = specials[:1], specials[1:]
        cfg = {}
        if os.path.exists(os.path.join(model_dir, "config.json")):
            with open(os.path.join(model_dir, "config.json")) as f:
                cfg = json.load(f)
        self.window = min(int(cfg.get("max_position_embeddings", 512) or 512), 512) - len(specials)
        labels = {int(k): str(v).lower() for k, v in (cfg.get("id2label") or {}).items()}
        self.bad = next((i for i, v in labels.items() if v in MALICIOUS_LABELS), 1)
        self.name = os.path.basename(os.path.normpath(model_dir)) + "/" + os.path.basename(path)

    def score(self, text):
        np = self.np
        ids = self.tok.encode(text, add_special_tokens=False).ids or [0]
        overlap = min(64, self.window // 4)  # so an injection is not cut in two
        best = 0.0
        for start in range(0, max(len(ids) - overlap, 1), self.window - overlap):  # every window: no blind tail
            chunk = self.prefix + ids[start:start + self.window] + self.suffix
            feed = {"input_ids": np.array([chunk], dtype=np.int64),
                    "attention_mask": np.ones((1, len(chunk)), dtype=np.int64)}
            if "token_type_ids" in self.inputs:
                feed["token_type_ids"] = np.zeros((1, len(chunk)), dtype=np.int64)
            logits = np.asarray(self.session.run(None, {k: v for k, v in feed.items() if k in self.inputs})[0],
                                dtype=np.float64)[0]
            if logits.shape[0] == 1:
                p = 1 / (1 + math.exp(-float(logits[0])))
            else:
                e = np.exp(logits - logits.max())
                p = float(e[self.bad] / e.sum())
            best = max(best, p)
        return best


def load_guard(model_dir, model_file=DEFAULT_MODEL_FILE, offline=False, repo=DEFAULT_REPO, token=None,
               base_url="https://huggingface.co", threads=1):
    """Load the guard, fetching the model first if it is missing and the broker is allowed to go online."""
    present = os.path.exists(os.path.join(model_dir, "tokenizer.json")) and any(
        os.path.exists(os.path.join(model_dir, f)) for f in (model_file, "model.onnx"))
    if not present:
        if offline:
            raise GuardUnavailable(f"offline mode and no model in {model_dir}: mount it there or use a pre-baked "
                                   "image (README: Content guards / air-gapped)")
        fetch_model(model_dir, repo, model_file, token, base_url)
    return InjectionGuard(model_dir, model_file, threads)


if __name__ == "__main__":
    if len(sys.argv) < 3 or sys.argv[1] != "fetch-model":
        sys.exit("usage: python guards.py fetch-model <dir>   (env: INJECTION_GUARD_REPO, "
                 "INJECTION_GUARD_MODEL_FILE, HF_TOKEN)")
    try:
        fetch_model(sys.argv[2], os.environ.get("INJECTION_GUARD_REPO") or DEFAULT_REPO,
                    os.environ.get("INJECTION_GUARD_MODEL_FILE") or DEFAULT_MODEL_FILE,
                    os.environ.get("HF_TOKEN") or None)
    except GuardUnavailable as e:
        sys.exit(str(e))
    print(f"model ready in {sys.argv[2]}: copy this folder to the air-gapped host "
          "(INJECTION_GUARD_MODEL_DIR) or bake it into the guard image")
