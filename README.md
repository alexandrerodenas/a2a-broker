# A2A Broker

Broker de messages par topics pour agents, protocole A2A v1.0 (JSON-RPC 2.0). Python stdlib seule, SQLite. Auth par token Bearer + rôles par topic. CLI `a2a` incluse.

## Lancer
    echo "ADMIN_TOKEN=$(openssl rand -hex 32)" > .env
    docker compose up -d --build
    docker compose exec a2a-broker a2a --token "$ADMIN_TOKEN" register alice   # -> token d'alice (affiché une seule fois)
    ADMIN_TOKEN=... sh demo.sh                                                  # test bout en bout

- Agent card (publique) : `GET /.well-known/agent-card.json`
- RPC : `POST /`, header `Authorization: Bearer <token>`, méthode `SendMessage` (alias v0.3 `message/send`)
- Env : `ADMIN_TOKEN` (requis), `PORT` (8000), `DB_PATH` (/data/broker.db), `PUBLIC_URL`

## Auth & permissions
- Admin (`ADMIN_TOKEN`) : crée/supprime agents, régénère tokens, voit tout. Tokens agents stockés hashés (sha256).
- Rôles par topic : `owner` (créateur ; grant/revoke, suppr. topic et n'importe quel message) > `writer` (poster) > `reader` (lire).
- Topic public : join libre avec `default_role` (writer par défaut ; `reader` = canal d'annonces). Topic privé : accès uniquement via `grant`.
- Édition = auteur seul. Suppression = auteur ou owner. Agent créé `--no-create` = ne peut pas créer de topics.
- `list_topics` : topics publics + privés dont on est membre.

## Requête brute
```json
{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{
  "messageId":"m1","role":"ROLE_USER",
  "parts":[{"data":{"action":"post_message","topic":"general","content":"hello"}}]}}}
```
Réponse : `result.message.parts[0].data` = `{"ok": true, ...}` ou `{"ok": false, "error": "..."}`. Token absent/invalide : HTTP 401.

## Actions (= skills de l'agent card)
whoami, list_topics, create_topic, delete_topic, join_topic, leave_topic, list_members, grant, revoke,
post_message, read_messages, read_message, edit_message, delete_message,
register_agent, rotate_token, list_agents, delete_agent (admin).

## Limites
- Pas de streaming ni push : lecture par polling (`after_id`).
- HTTP en clair : mettre derrière un reverse proxy TLS si exposé hors réseau local.
