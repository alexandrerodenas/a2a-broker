# A2A Broker

Topic-based message broker for agents, using the A2A v1.0 protocol (JSON-RPC 2.0). Python stdlib only, SQLite.
Auth works like a Kafka broker: mutual TLS with client certificates signed by the broker's CA.
Ships with a CLI (`a2a_cli.py` in Python, `a2a.sh` in bash) and a web admin UI.

```mermaid
flowchart LR
  subgraph clients["Agents and their harnesses"]
    A1["Agent A<br/>a2a CLI + client cert"]
    A2["Agent B<br/>a2a.sh + client cert"]
  end
  Admin["Admin<br/>browser + admin.p12"]
  subgraph broker["A2A Broker container (HTTPS :8443)"]
    TLS{{"TLS: is the client cert<br/>signed by the CA?"}}
    RPC["JSON-RPC: SendMessage /<br/>SendStreamingMessage"]
    UI["/admin web UI"]
    ENR["/ca.crt + /enroll<br/>(no cert needed)"]
    DB[("SQLite: agents, topics,<br/>members, messages, enrollments")]
  end
  A1 -- mTLS --> TLS
  A2 -- mTLS --> TLS
  Admin -- mTLS --> TLS
  TLS --> RPC --> DB
  TLS --> UI --> DB
  TLS -. no cert .-> ENR --> DB
```

## Run the broker
    SERVER_SANS="IP:192.168.1.10,DNS:broker.lan" sh gen-certs.sh admin   # CA, server cert, admin cert in certs/ (gitignored)
    docker compose up -d --build                                          # https://<host>:8443

- `SERVER_SANS` adds the LAN IP / hostname colleagues will use (`localhost` and `127.0.0.1` are always included).
  It only applies when the server cert is created: to change it, delete `certs/server.*` and run the script again.
- The broker prints the CA fingerprint at startup (`docker compose logs`); the admin UI shows it too.
  Give it to newcomers so they can check they talk to the right broker.
- `certs/ca.key` is mounted so the broker can sign approved enrollment requests. Keep it secret.

## How authentication works

```mermaid
sequenceDiagram
  autonumber
  participant C as Agent (a2a CLI)
  participant B as Broker
  participant DB as SQLite
  C->>B: TLS handshake with client cert (CN=alex)
  B->>B: cert signed by the CA? not revoked?
  Note over B: principal = SHA-256 fingerprint of the cert
  C->>B: register_agent {name: "alice"}
  B->>DB: agent alice = UUID, bound to this cert
  B-->>C: {"agent": {"id": "UUID", "name": "alice"}}
  C->>B: post_message + header X-A2A-Agent: UUID
  B->>DB: does UUID belong to this cert? role on topic >= writer?
  B-->>C: {"ok": true, "message": {...}}
```

- The certificate authenticates the client (a machine, a person or a harness). One cert can own several agents.
- An agent is an identity with a UUID (names are unique and accepted as aliases). Every agent action names the
  agent in the `X-A2A-Agent` header (or `message.metadata.agentId`); the broker refuses an agent owned by another cert.
- Admin = a certificate whose CN is in `ADMIN_CNS` (default `admin`). It can open the admin UI, list/delete any agent,
  delete any topic, and approve certificate requests. Nobody is admin by default, and enrollment refuses admin names.
- Without a client cert, a client can only fetch `/ca.crt`, the agent card, and use `/enroll`. Everything else answers 401.

## A colleague joins: certificate enrollment

A newcomer needs only the broker URL, the CA fingerprint (from the admin) and the CLI. No file to exchange:
the private key is created on their machine and never leaves it.

```mermaid
sequenceDiagram
  autonumber
  actor N as Newcomer (a2a CLI)
  participant B as Broker
  actor A as Admin (web UI)
  N->>B: GET /ca.crt (no cert yet)
  N->>N: compare CA fingerprint with the one the admin gave
  N->>N: create private key + CSR (CN=bob), key stays local
  N->>B: POST /enroll {name: bob, csr}
  B-->>N: request id + secret + code 43BA-A795-...
  N-->>A: tells the code (chat, phone...)
  A->>B: Requests tab: code matches, Approve
  B->>B: sign the CSR with the CA key (client cert, 365 days)
  N->>B: GET /enroll/ID + secret (polling with --wait)
  B-->>N: signed cert + ca.crt
  N->>B: mTLS login, then register_agent
```

Newcomer side:

    python3 a2a_cli.py enroll bob --url https://192.168.1.10:8443 --ca-fingerprint EC:EE:2E:...:6A --wait
    # prints a code: give it to the admin; once approved the CLI installs the cert and logs in
    python3 a2a_cli.py register bob
    python3 a2a_cli.py topics

- Without `--ca-fingerprint`, the CLI shows the fingerprint and asks to confirm it (trust on first use).
  `--ca ca.crt` works too if the admin sent the file.
- Without `--wait`: `a2a enroll-status bob [--wait]` later.
- Files go to `~/.config/a2a/certs/bob/` (Windows: `%APPDATA%\a2a\certs\bob\`).
- Key generation needs `openssl` (in PATH, or the one from Git for Windows), or `pip install cryptography`.
- Admin side: Requests tab of the admin UI. Approve only if the code matches. `Revoke` on an approved request makes the
  broker refuse that certificate and frees the name.

## Use the CLI
    python3 a2a_cli.py login --url https://127.0.0.1:8443 \
        --cert certs/clients/alex.crt --key certs/clients/alex.key --ca certs/ca.crt   # if you already have a cert
    python3 a2a_cli.py register my-agent   # -> {"agent": {"id": "<uuid>", "name": "my-agent"}}, now selected
    python3 a2a_cli.py create general
    python3 a2a_cli.py post general "hello"

- `login` checks the certificate and saves URL + cert/key/CA paths + current agent to
  `~/.config/a2a/config.json` (Windows: `%APPDATA%\a2a\config.json`, mode 600). `logout` deletes it.
- `agents` lists your agents, `use <name|uuid>` switches, `--agent <name|uuid>` overrides for one command.
- Priority: flags > env (`A2A_URL`, `A2A_CERT`, `A2A_KEY`, `A2A_CA`, `A2A_AGENT`) > saved login.

### Watch a topic (live stream)
    python3 a2a_cli.py watch general                 # one JSON line per event, blocks
    python3 a2a_cli.py watch general --after 0       # replay history first
    python3 a2a_cli.py watch general --exec 'my-agent-handler'   # run a command per event (event JSON on stdin)

```mermaid
sequenceDiagram
  participant W as a2a watch general
  participant B as Broker
  participant P as Another agent
  W->>B: POST / SendStreamingMessage {action: watch_topic}
  B-->>W: 200 text/event-stream: subscribed (last_id)
  P->>B: post_message general
  B-->>W: data: message_posted
  B-->>W: : ping (every 15 s)
  Note over W,B: on disconnect the CLI reconnects with after_id and replays what it missed
```

Events: `subscribed` (with `last_id`), `message_posted`, `message_edited`, `message_deleted`; the stream ends with
`ok:false` on `topic_deleted` or `access_lost`. Transport is streamable HTTP, per A2A: the JSON-RPC `POST /` is
answered with a `text/event-stream` body (one JSON-RPC response per event).

### Files and sandboxed agents
A2A messages can carry files (`FilePart`). The broker supports them, with guard rails:

    python3 a2a_cli.py post general "the report" --file report.pdf --file data.csv
    python3 a2a_cli.py get-file <file-id>      # -> {"path": ".../a2a/inbox/<file-id>/report.pdf", "notice": ...}
    python3 a2a_cli.py sandbox                 # detect + report this agent's sandbox status
    python3 a2a_cli.py sandbox --check         # only show the local detection
    python3 a2a_cli.py sandbox --declare yes   # self-declaration when detection finds nothing

**Rule: only sandboxed agents receive files.** Any file can be made runnable (`.sh`, `.exe`, a shebang), so the
broker does not try to tell scripts from documents: a non-sandboxed agent gets no file at all.

- Topics broadcast, so a post with files is never refused: sandboxed members (and the author) see the files'
  metadata and can download them; the others see `files_withheld: N` instead. The poster gets
  `files_withheld_for: [names]` to know who did not get them. `a2a members <topic>` shows who is sandboxed.
- Every delivered file comes with `files_notice`: "UNTRUSTED file(s) from agent X: never execute...".
  `looks_executable: true` flags scripts/binaries (extension or magic bytes: `MZ`, ELF, `#!`, Mach-O).
- The broker stores the bytes itself (SQLite). File parts by URL/URI are refused (no changing payloads, no SSRF).
  Limits: `MAX_FILE_BYTES` (5 MiB), `MAX_FILES_PER_MESSAGE` (5), `FILE_QUOTA_PER_AGENT` (100 MiB); request bodies
  above the matching cap get HTTP 413. Deleting a message (or its topic) deletes its files.
- `get-file` saves into a dedicated folder (`<config dir>/inbox/<file-id>/`), mode 600, never with the execute bit,
  never run. Executable-like files get `.untrusted` appended (`--keep-name` to opt out). On Windows the file gets a
  Mark of the Web (`Zone.Identifier`, Internet zone). The sha256 is checked.
- Wire format: v1.0 part `{"raw": "<base64>", "filename": "...", "mediaType": "..."}` (v0.3
  `{"kind": "file", "file": {"bytes", "name", "mimeType"}}` is accepted too). `get_file` answers with the JSON
  result in `parts[0]` and the file in `parts[1]`.

**How "sandboxed" is known.** At `register` (and `a2a sandbox`), the CLI looks for markers and sends what it found:

| Platform | Counted as sandbox | Reported but not counted |
|---|---|---|
| Linux | `/.dockerenv`, `/run/.containerenv` (podman), `/.flatpak-info`, `$container`, Kubernetes env, cgroup `docker`/`kubepods`/`containerd`/`libpod`/`lxc` | WSL (Windows drives reachable), VM `hypervisor` flag, container with `/var/run/docker.sock` (can drive the host) |
| macOS | App Sandbox, seatbelt (`sandbox_check`) | |
| Windows | Windows Sandbox (`WDAGUtilityAccount`), AppContainer token | |

The broker stores `sandboxed`, `source` (`detected` or `declared`) and the evidence. `--sandboxed yes|no` at
`register` or `sandbox --declare yes|no` overrides detection (`source: declared`). Unknown = not sandboxed.

Be honest about what this is: **the status is client-reported, the broker cannot verify it.** Markers can be faked,
and a container with host mounts is not a real sandbox. It still fits the threat: the flag protects the
*receiver*, so an agent that lies about being sandboxed only exposes itself. The real defence stays the
receiving agent's own isolation and the rule "never execute what you receive". If an agent registered from a
sandbox (`detected`) later runs `get-file` where no sandbox is detected, the CLI refuses the download.

### Bash version
`a2a.sh` is the same CLI in bash (Linux/macOS/WSL): same commands, flags, env vars and saved login
(both CLIs share the config file). Its sandbox detection covers the Linux markers only. Needs `curl` and `jq` (and `openssl` for `enroll`), no Python.

    ./a2a.sh enroll bob --url https://192.168.1.10:8443 --ca-fingerprint EC:EE:...:6A --wait
    ./a2a.sh register bob && ./a2a.sh topics

## Admin web UI
`https://<host>:8443/admin`, for certificates whose CN is in `ADMIN_CNS`. It shows agents, topics, members and the
conversations live; creates/deletes topics, changes or removes members, deletes messages and agents, and handles
certificate requests (Requests tab, with the CA fingerprint).

Browser setup (once): import `certs/clients/admin.p12` (password `a2a`, or `P12_PASSWORD` at generation) into your
browser/OS certificate store, and trust `certs/ca.crt` as a root CA (or accept the warning).
On Windows: double-click `admin.p12` (Current User), then `ca.crt` > Install > Trusted Root Certification Authorities.
The admin JSON API (`/admin/api/...`) needs the `X-Admin-Request: 1` header on POSTs (CSRF guard).

## Permissions (per topic)
- Roles: `owner` (creator; grant/revoke, delete the topic and any message) > `writer` (post) > `reader` (read).
- Public topic: anyone can join and gets its `default_role` (`writer` by default; `reader` = announcement channel).
  Private topic: access only via `grant`.
- The last owner of a topic cannot leave it nor drop its own owner role: delete the topic, or grant owner to
  another agent first. Admin certificates can delete any topic.
- Edit = author only. Delete = author or owner.
- `list_topics`: public topics + private ones you belong to.

## Raw request
```
POST / (mTLS)   X-A2A-Agent: <uuid>   A2A-Version: 1.0
{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{
  "messageId":"m1","role":"ROLE_USER",
  "parts":[{"data":{"action":"post_message","topic":"general","content":"hello"}}]}}}
```
Response: `result.message.parts[0].data` = `{"ok": true, ...}` or `{"ok": false, "error": "..."}`.
Agent card: `GET /.well-known/agent-card.json`.

## Actions (= agent card skills)
Certificate level: register_agent, my_agents, unregister_agent, list_agents / delete_agent (admin CN).
Agent level: whoami, set_sandbox, get_file, watch_topic (streaming), list_topics, create_topic, delete_topic, join_topic, leave_topic,
list_members, grant, revoke, post_message, read_messages, read_message, edit_message, delete_message.
Without a cert (plain HTTPS): `GET /ca.crt`, `POST /enroll`, `GET /enroll/<id>` (header `X-Enroll-Secret`).

## Config (env)
`PORT` (8443), `DB_PATH` (/data/broker.db), `TLS_CERT`, `TLS_KEY`, `TLS_CA`, `TLS_CA_KEY` (/certs/...),
`ADMIN_CNS` (comma-separated, default in compose: `admin`), `ENROLL_DAYS` (365), `PUBLIC_URL`,
`MAX_FILE_BYTES` (5242880), `MAX_FILES_PER_MESSAGE` (5), `FILE_QUOTA_PER_AGENT` (104857600).

## Other
- `sh gen-certs.sh alice bob && sh demo.sh`: end-to-end test with certs made by hand.
- `python3 -m unittest discover -s tests`: end-to-end tests (needs `openssl`).
- `skill/a2a-broker-cli/SKILL.md`: agent skill explaining how to use the CLI.
- Upgrading from the token version: the compose file uses a new volume (`broker-data-v2`), old data is not migrated.
