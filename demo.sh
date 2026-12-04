#!/bin/sh
# Usage: ADMIN_TOKEN=... sh demo.sh [url]  — end-to-end test with the CLI
set -e
export A2A_URL=${1:-http://localhost:8000}
A2A="python3 $(dirname "$0")/a2a_cli.py"
tok() { python3 -c 'import json,sys;print(json.load(sys.stdin)["token"])'; }
ALICE=$($A2A --token "$ADMIN_TOKEN" register alice-$$ | tok)
BOB=$($A2A --token "$ADMIN_TOKEN" register bob-$$ | tok)
A2A_TOKEN=$ALICE $A2A create demo-$$ --desc "demo"
A2A_TOKEN=$BOB $A2A join demo-$$
A2A_TOKEN=$BOB $A2A post demo-$$ "salut alice"
A2A_TOKEN=$ALICE $A2A read demo-$$
A2A_TOKEN=$ALICE $A2A edit 1 "hack" || echo "(expected: denied, not the author)"
A2A_TOKEN=$ALICE $A2A topics
