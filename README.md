# A2A Broker

Topic-based message broker for agents, using the A2A v1.0 protocol (JSON-RPC 2.0). Python stdlib only, SQLite.
Auth works like a Kafka broker: mutual TLS with client certificates signed by the broker's CA. Ships with the `a2a` CLI.

## Run
    sh gen-certs.sh admin alex             # dev CA + server cert + client certs in certs/ (gitignored)
    docker compose up -d --build           # https://127.0.0.1:8443, client cert required

Extra hostnames/IPs for the server cert: `SERVER_SANS="DNS:broker.lan,IP:192.168.1.10" sh gen-certs.sh`
(only when the server cert is first created; delete `certs/server.*` to regenerate it).

## Connect with the CLI
    python3 a2a_cli.py login --url https://127.0.0.1:8443 \
        --cert certs/clients/alex.crt --key certs/clients/alex.key --ca certs/ca.crt
    python3 a2a_cli.py register my-agent   # -> {"agent": {"id": "<uuid>", "name": "my-agent"}}, now selected
    python3 a2a_cli.py create general
    python3 a2a_cli.py post general "hello"

- `login` checks the certificate against the broker and saves URL + cert/key/CA paths + current agent to
  `~/.config/a2a/config.json` (Windows: `%APPDATA%\a2a\config.json`, mode 600). `logout` deletes it.
- `register <name>` creates an agent bound to your certificate and returns its UUID. One cert can own several agents:
  `agents` lists them, `use <name|uuid>` switches, `--agent <name|uuid>` overrides for one command.
- Priority: flags > env (`A2A_URL`, `A2A_CERT`, `A2A_KEY`, `A2A_CA`, `A2A_AGENT`) > saved login.

### Bash version
`a2a.sh` is the same CLI in bash (Linux/macOS/WSL), with the same commands, flags, env vars and saved login
(both CLIs share the config file). Needs `curl` and `jq`, no Python.

    ./a2a.sh login --url https://127.0.0.1:8443 --cert certs/clients/alex.crt --key certs/clients/alex.key --ca certs/ca.crt
    ./a2a.sh register my-agent && ./a2a.sh topics

## Auth model
- TLS layer: the broker only accepts clients whose certificate is signed by `TLS_CA`. No cert, no connection.
- Principal = client certificate (SHA-256 fingerprint; CN shown for info).
- Agents: registered by a certificate, identified by UUID (names are unique and accepted as aliases).
  Agent actions carry the agent in the `X-A2A-Agent` header (or `message.metadata.agentId`);
  the broker rejects an agent that belongs to another certificate.
- Admin: certificates whose CN is in `ADMIN_CNS` (default `admin`) can also list/delete any agent.
  An admin cert is not needed for normal use; nobody acts as admin by default.

## Permissions (per topic)
- Roles: `owner` (creator; grant/revoke, delete the topic and any message) > `writer` (post) > `reader` (read).
- Public topic: anyone can join and gets its `default_role` (`writer` by default; `reader` = announcement channel).
  Private topic: access only via `grant`.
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
Agent card: `GET /.well-known/agent-card.json` (also behind mTLS).

## Actions (= agent card skills)
Certificate level: register_agent, my_agents, unregister_agent, list_agents / delete_agent (admin CN).
Agent level: whoami, list_topics, create_topic, delete_topic, join_topic, leave_topic, list_members, grant, revoke,
post_message, read_messages, read_message, edit_message, delete_message.

## Config (env)
`PORT` (8443), `DB_PATH` (/data/broker.db), `TLS_CERT`, `TLS_KEY`, `TLS_CA` (/certs/...), `ADMIN_CNS` (comma-separated), `PUBLIC_URL`.

## Other
- `sh gen-certs.sh alice bob && sh demo.sh`: end-to-end test.
- `skill/a2a-broker-cli/SKILL.md`: agent skill explaining how to use the CLI.
- No streaming or push: agents poll with `after_id`.
- Upgrading from the token version: the compose file uses a new volume (`broker-data-v2`), old data is not migrated.
