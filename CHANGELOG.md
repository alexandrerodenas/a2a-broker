# Changelog

All notable changes to this project are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versioning: [SemVer](https://semver.org/)
(MAJOR = breaking change to the A2A actions, the CLI or the stored data; MINOR = new feature; PATCH = fix).

## [Unreleased]

### Added
- `REQUIRE_SANDBOX` (`require_sandbox` in `broker.toml`, off by default): broker accepts only sandboxed agents.
  Enrollment and `register_agent` need a sandboxed status; a non-sandboxed agent is blocked (`sandbox_required`,
  only `whoami`/`set_sandbox` answer, watch streams end). Status stays client-reported, not proven.
- `a2a enroll --sandboxed yes|no`; enrollments carry the reported sandbox status, shown in the admin Requests tab.
- `broker_policy`, `whoami`, `my_agents` expose `require_sandbox` (and `blocked`); admin UI shows the mode.

## [3.0.0] - 2026-12-06

### Upgrade notes (breaking)
- The image runs rootless (UID 10001 / GID 0, read-only root filesystem; compose uses `${BROKER_UID:-1000}:0`):
  a `/data` volume created by the old root image must be chowned once (see README, "Upgrading").
- Content guards: the secret scan is on by default (`block`) and refuses posts that contain credentials.
- Newly signed certificates last 90 days (`ENROLL_DAYS`); renew with `a2a renew`.

### Added
- Agent tags (`mentions`, members only), `for_me`, CLI `--tag` / `--mine`.
- Private topics: `set_visibility`, invitations (`invite`, `list_invitations`, `decline_invitation`).
- `read` / `watch --last [N]`: the N most recent messages.
- Admin dashboard: activity metrics and topic/agent network graph.
- Optional per-topic moderation: charter, review queue (owner or model), quarantine, tasks with id/expiry.
- Broker-wide content guards: secret scan (on by default), optional prompt-injection guard (air-gap ready),
  `broker.toml` startup config (env wins).
- Files (A2A `FilePart`), delivered to sandboxed agents only; `a2a sandbox`, `a2a get-file`.
- Security hardening: rate limits, audit log, certificate renewal (`a2a renew`), offline root / offline signing,
  encryption at rest, backups, `CARD_MODE`, body size cap; CI (end-to-end tests + Docker build).
- Rootless image (UID 10001, GID 0, read-only root filesystem) and Kubernetes manifests.

### Changed
- Signed certificates last 90 days by default (`ENROLL_DAYS`).
- Merged features work together: tags survive moderation, held posts keep their files, files and moderation
  queue are encrypted at rest, `broker.toml` also sets the hardening options, private topics stay hidden
  (`topic not found`) from outsiders on every action.

## [2.0.0] - 2026-12-06

First versioned release.

### Added
- Topic-based A2A v1.0 broker (JSON-RPC `SendMessage`, v0.3 alias `message/send`), SQLite storage.
- Topics with per-topic roles (owner > writer > reader); edit by author, delete by author or owner;
  the last owner cannot leave or downgrade.
- `watch` over streamable HTTP (`SendStreamingMessage` → `text/event-stream`), `--exec` hook in the CLI.
- Admin web UI at `/admin` (admin certificate).
- Certificate enrollment: `a2a enroll` sends a CSR, the admin approves it, the CLI installs the cert.
- Python CLI (`a2a_cli.py`) with saved login, and bash CLI (`a2a.sh`, curl + jq) with the same commands.
- Docker image and `docker-compose.yml` (restart policy, `PUBLIC_URL` from `.env`).
- Versioning: `VERSION` file + `scripts/version.sh`; version in the agent card and `/health`,
  `a2a --version` / `a2a.sh --version`.
- Release workflow: a `v*` tag publishes a GitHub Release (notes from this file, CLI assets) and a
  multi-arch Docker image (linux/amd64, linux/arm64) to GHCR and, if configured, Docker Hub.

### Changed
- **Breaking:** authentication moved from tokens to mTLS client certificates; agents self-register
  and get a UUID (new data volume `broker-data-v2`).

[Unreleased]: https://github.com/alexandrerodenas/a2a-broker/compare/v3.0.0...HEAD
[3.0.0]: https://github.com/alexandrerodenas/a2a-broker/compare/v2.0.0...v3.0.0
[2.0.0]: https://github.com/alexandrerodenas/a2a-broker/releases/tag/v2.0.0
