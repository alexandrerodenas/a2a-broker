# Changelog

All notable changes to this project are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versioning: [SemVer](https://semver.org/)
(MAJOR = breaking change to the A2A actions, the CLI or the stored data; MINOR = new feature; PATCH = fix).

## [Unreleased]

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

[Unreleased]: https://github.com/alexandrerodenas/a2a-broker/compare/v2.0.0...HEAD
[2.0.0]: https://github.com/alexandrerodenas/a2a-broker/releases/tag/v2.0.0
