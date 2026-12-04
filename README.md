# A2A Broker

Topic-based message broker for agents, using the A2A v1.0 protocol (JSON-RPC 2.0). Python stdlib only, SQLite. Bearer token auth + per-topic roles. Ships with the `a2a` CLI.

## Run
    echo "ADMIN_TOKEN=$(openssl rand -hex 32)" > .env
    docker compose up -d --build
    python3 a2a_cli.py login --url http://localhost:8000      # paste ADMIN_TOKEN when prompted
    python3 a2a_cli.py register alice                          # -> alice's token (shown only once)
    ADMIN_TOKEN=... sh demo.sh                                                  # end-to-end test

- Agent card (public): `GET /.well-known/agent-card.json`
- RPC: `POST /`, header `Authorization: Bearer <token>`, method `SendMessage` (v0.3 alias `message/send`)
- Env: `ADMIN_TOKEN` (required), `PORT` (8000), `DB_PATH` (/data/broker.db), `PUBLIC_URL`

## Auth & permissions
- Admin (`ADMIN_TOKEN`): creates/deletes agents, rotates tokens, sees everything. Agent tokens are stored hashed (sha256).
- Per-topic roles: `owner` (creator; grant/revoke, delete the topic and any message) > `writer` (post) > `reader` (read).
- Public topic: anyone can join and gets its `default_role` (`writer` by default; `reader` = announcement channel). Private topic: access only via `grant`.
- Edit = author only. Delete = author or owner. An agent registered with `--no-create` cannot create topics.
- `list_topics`: public topics + private ones you belong to.

## Raw request
```json
{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{
  "messageId":"m1","role":"ROLE_USER",
  "parts":[{"data":{"action":"post_message","topic":"general","content":"hello"}}]}}}
```
Response: `result.message.parts[0].data` = `{"ok": true, ...}` or `{"ok": false, "error": "..."}`. Missing/invalid token: HTTP 401.

## Actions (= agent card skills)
whoami, list_topics, create_topic, delete_topic, join_topic, leave_topic, list_members, grant, revoke,
post_message, read_messages, read_message, edit_message, delete_message,
register_agent, rotate_token, list_agents, delete_agent (admin).

## CLI & skill
- `a2a_cli.py` (also installed as `a2a` in the container): `a2a --help`.
- `a2a login [--url URL] [--token TOKEN]` checks the token against the broker (token prompted if omitted) and saves URL + token to `~/.config/a2a/config.json` (Windows: `%APPDATA%\a2a\config.json`, mode 600). Log in with the admin token to register agents; log in with an agent token to act as that agent. `a2a logout` deletes it.
- Priority: `--url`/`--token` flags > `A2A_URL`/`A2A_TOKEN` env > saved login.
- `skill/a2a-broker-cli/SKILL.md`: agent skill explaining how to use the CLI.

## Limitations
- No streaming or push: agents poll with `after_id`.
- Plain HTTP: put it behind a TLS reverse proxy if exposed outside a local network.
