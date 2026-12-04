#!/bin/sh
# Usage: sh demo.sh [url]  — end-to-end test with the CLI (needs certs from: sh gen-certs.sh admin alice bob)
set -e
cd "$(dirname "$0")"
export A2A_URL=${1:-https://127.0.0.1:8443} A2A_CA=certs/ca.crt
A2A="python3 a2a_cli.py"
as() { name=$1; shift; A2A_CERT=certs/clients/$name.crt A2A_KEY=certs/clients/$name.key $A2A --agent "$name-$$" "$@"; }
A2A_CERT=certs/clients/alice.crt A2A_KEY=certs/clients/alice.key $A2A register alice-$$
A2A_CERT=certs/clients/bob.crt A2A_KEY=certs/clients/bob.key $A2A register bob-$$
as alice create demo-$$ --desc "demo"
as bob join demo-$$
as bob post demo-$$ "hi alice"
as alice read demo-$$
as alice edit 1 "hack" || echo "(expected: denied, not the author)"
as alice topics
