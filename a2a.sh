#!/usr/bin/env bash
# a2a.sh: bash CLI for the A2A Broker (same commands as a2a_cli.py). Needs: bash, curl, jq.
# Output: JSON on stdout. Exit 1 on error.
#
# Auth is mTLS: client cert + key signed by the broker's CA, plus the CA cert.
# Settings, by priority: flags (--url --cert --key --ca --agent, before or after the command)
#   > env (A2A_URL A2A_CERT A2A_KEY A2A_CA A2A_AGENT) > saved login (~/.config/a2a/config.json,
#   same file as the Python CLI).
set -uo pipefail

VERSION="3.0.0"  # kept in sync with VERSION by scripts/version.sh
DEFAULT_URL="https://127.0.0.1:8443"
CONFIG="${XDG_CONFIG_HOME:-$HOME/.config}/a2a/config.json"

usage() {
  cat <<'EOF'
usage: a2a.sh [--version] [--url URL] [--cert FILE] [--key FILE] [--ca FILE] [--agent NAME|UUID] <command> [args]

Enroll:    enroll <name> --url URL [--ca FILE | --ca-fingerprint FP] [--sandboxed yes|no] [--wait] | enroll-status [name] [--wait]
           (get a client certificate signed by the broker after admin approval; needs openssl)
Session:   login | logout | use <agent> | card | renew [--wait]  (new key + cert before expiry)
Agents:    register <name> [--sandboxed yes|no] | agents | unregister <agent> | whoami | policy (broker settings + content guards)
           sandbox [--declare yes|no] [--check]   (detect/report if this agent runs in a sandbox)
Topics:    topics [--joined] | create <name> [--desc TEXT] [--private] [--default-role reader|writer]
           delete-topic <topic> | join <topic> | leave <topic> | members <topic>
           grant <topic> <agent> reader|writer|owner | revoke <topic> <agent>
           visibility <topic> public|private | invite <topic> <agent> [--role reader|writer|owner]
           invitations [topic] | decline <topic>   (accept an invitation with: join <topic>)
Messages:  post <topic> [text|-] [--file PATH]... [--tag AGENT]... [--task [--ttl SEC]] [--certify TOKEN] | get <id>
           get-file <file-id> [--dir DIR] [--keep-name]   (saved without exec permission, never run)
           read <topic> [--after ID] [--limit N] [--last [N]] [--mine]
           watch <topic> [--after ID | --last [N]] [--exec CMD] [--mine]   (JSON line per new event; CMD gets it on stdin)
           edit <id> <text|-> [--tag AGENT]... [--no-tags] [--certify TOKEN] | delete <id>
           (--tag: tag a member of the topic, name or UUID; --mine: only messages that tag me)
Moderation: moderation <topic> | submissions [topic]
           moderate <topic> [--charter TEXT|-] [--charter-mode off|first|all] [--review off|tasks,quarantine,all]
                    [--reviewer owner|model] [--tasks open|delegants]
           pending <topic> | approve <id> [--trust] [--reason TEXT] | reject <id> [--reason TEXT]
           trust <topic> <agent> [--off] | delegant <topic> <agent> [--off]
Admin:     all-agents | delete-agent <agent>
Other:     raw <action> [key=value ...]   (value parsed as JSON if valid, else string)
EOF
}

die() { jq -n --arg e "$1" '{ok:false, error:$e}'; exit 1; }
need() { [ "$1" -ge "$2" ] || { usage >&2; exit 2; }; }

OPT_CAFP= OPT_WAIT=
for bin in curl jq; do
  command -v "$bin" >/dev/null || { echo "a2a.sh: $bin is required" >&2; exit 2; }
done

# --- parse global options anywhere on the line ---
OPT_URL= OPT_CERT= OPT_KEY= OPT_CA= OPT_AGENT=
ARGS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --url) OPT_URL=$2; shift 2 ;;
    --cert) OPT_CERT=$2; shift 2 ;;
    --key) OPT_KEY=$2; shift 2 ;;
    --ca) OPT_CA=$2; shift 2 ;;
    --agent) OPT_AGENT=$2; shift 2 ;;
    --ca-fingerprint) OPT_CAFP=$2; shift 2 ;;
    --wait) OPT_WAIT=1; shift ;;
    -h|--help) usage; exit 0 ;;
    --version) echo "a2a.sh $VERSION"; exit 0 ;;
    *) ARGS+=("$1"); shift ;;
  esac
done
set -- "${ARGS[@]+"${ARGS[@]}"}"
[ $# -ge 1 ] || { usage >&2; exit 2; }
CMD=$1; shift

cfg() { [ -f "$CONFIG" ] && jq -r --arg k "$1" '.[$k] // empty' "$CONFIG" 2>/dev/null; }
abspath() { case "$1" in "") ;; /*) echo "$1" ;; "~/"*) echo "$HOME/${1#\~/}" ;; *) echo "$PWD/$1" ;; esac; }

URL=${OPT_URL:-${A2A_URL:-$(cfg url)}}; URL=${URL:-$DEFAULT_URL}
URL=${URL/:\/\/localhost/:\/\/127.0.0.1}; URL=${URL%/}
CERT=$(abspath "${OPT_CERT:-${A2A_CERT:-$(cfg cert)}}")
KEY=$(abspath "${OPT_KEY:-${A2A_KEY:-$(cfg key)}}")
CA=$(abspath "${OPT_CA:-${A2A_CA:-$(cfg ca)}}")
AGENT=${OPT_AGENT:-${A2A_AGENT:-$(cfg agent)}}

save_config() { # url cert key ca agent
  mkdir -p "$(dirname "$CONFIG")"
  (umask 077; jq -n --arg url "$1" --arg cert "$2" --arg key "$3" --arg ca "$4" --arg agent "$5" \
    '{url:$url, cert:$cert, key:$key, ca:$ca, agent:(if $agent == "" then null else $agent end)}' > "$CONFIG")
}

curl_tls() { # extra curl args...
  local opts=(-sS --max-time 30 --cert "$CERT")
  [ -n "$KEY" ] && opts+=(--key "$KEY")
  [ -n "$CA" ] && opts+=(--cacert "$CA")
  curl "${opts[@]}" "$@"
}

# call <agent-or-empty> <args-json>  -> prints the action result (ok/error JSON)
call() {
  local agent=$1 args=$2 body resp hdr=()
  body=$(jq -nc --argjson args "$args" --arg mid "$(uuid)" \
    '{jsonrpc:"2.0", id:$mid, method:"SendMessage",
      params:{message:{messageId:$mid, role:"ROLE_USER", parts:[{data:$args, mediaType:"application/json"}]}}}')
  [ -n "$agent" ] && hdr=(-H "X-A2A-Agent: $agent")
  if ! resp=$(curl_tls -X POST "$URL/" -H "Content-Type: application/json" -H "A2A-Version: 1.0" \
      "${hdr[@]+"${hdr[@]}"}" --data-binary "$body" 2>&1); then
    jq -n --arg e "cannot reach $URL/: ${resp##*curl: }" '{ok:false, error:$e}'
    return
  fi
  jq 'if .error then {ok:false, error:.error.message} else .result.message.parts[0].data end' <<<"$resp" 2>/dev/null \
    || jq -n --arg e "bad response: $resp" '{ok:false, error:$e}'
}

uuid() {
  if [ -r /proc/sys/kernel/random/uuid ]; then cat /proc/sys/kernel/random/uuid
  else od -An -N16 -tx1 /dev/urandom | tr -d ' \n' | sed -E 's/(.{8})(.{4})(.{4})(.{4})(.{12})/\1-\2-\3-\4-\5/'; fi
}

# rpc_body <args-json> [file...] -> JSON-RPC SendMessage body on stdout, files as A2A raw parts
rpc_body() {
  local args=$1 f tmp parts='[]'; shift
  for f in "$@"; do
    [ -f "$f" ] || die "no such file: $f"
    tmp=$(mktemp); base64 < "$f" | tr -d '\n' > "$tmp"
    parts=$(jq -c --rawfile b "$tmp" --arg n "$(basename "$f")" '. + [{raw:$b, filename:$n, mediaType:"application/octet-stream"}]' <<<"$parts")
    rm -f "$tmp"
  done
  jq -nc --argjson args "$args" --argjson extra "$parts" --arg mid "$(uuid)" \
    '{jsonrpc:"2.0", id:$mid, method:"SendMessage",
      params:{message:{messageId:$mid, role:"ROLE_USER", parts:([{data:$args, mediaType:"application/json"}] + $extra)}}}'
}

# raw_call <args-json> [file...] -> full JSON-RPC response (all parts)
raw_call() {
  local hdr=() tmp resp
  [ -n "$AGENT" ] && hdr=(-H "X-A2A-Agent: $AGENT")
  tmp=$(mktemp); rpc_body "$@" > "$tmp" || { rm -f "$tmp"; exit 1; }
  resp=$(curl_tls -X POST "$URL/" -H "Content-Type: application/json" -H "A2A-Version: 1.0" \
      "${hdr[@]+"${hdr[@]}"}" --data-binary "@$tmp" 2>&1) || { rm -f "$tmp"; die "cannot reach $URL/: ${resp##*curl: }"; }
  rm -f "$tmp"; printf '%s' "$resp"
}

# detect_sandbox -> {sandboxed, evidence[]} (Linux markers only; the Python CLI also checks macOS/Windows)
detect_sandbox() {
  local yes=() notes=() m
  if grep -qi microsoft /proc/version 2>/dev/null || [ -n "${WSL_DISTRO_NAME:-}" ]; then
    notes+=("wsl: not a sandbox (Windows drives and executables are reachable)"); fi
  [ -e /.dockerenv ] && yes+=("docker (/.dockerenv)")
  [ -e /run/.containerenv ] && yes+=("podman (/run/.containerenv)")
  [ -e /.flatpak-info ] && yes+=("flatpak (/.flatpak-info)")
  [ -n "${container:-}" ] && yes+=("container=$container (env)")
  [ -n "${KUBERNETES_SERVICE_HOST:-}" ] && yes+=("kubernetes pod (env)")
  for m in docker kubepods containerd libpod lxc; do
    grep -q "$m" /proc/1/cgroup 2>/dev/null && yes+=("cgroup: $m"); done
  if [ ${#yes[@]} -gt 0 ] && [ -e /var/run/docker.sock ]; then
    notes+=("/var/run/docker.sock is reachable: the container can control the host, not a sandbox"); yes=(); fi
  if [ ${#yes[@]} -eq 0 ] && grep -qE '^flags.*\bhypervisor\b' /proc/cpuinfo 2>/dev/null; then
    notes+=("virtual machine (hypervisor flag): not counted, declare it if this VM is disposable"); fi
  jq -nc --argjson s "$([ ${#yes[@]} -gt 0 ] && echo true || echo false)" \
    '{sandboxed:$s, evidence:$ARGS.positional}' --args "${yes[@]+"${yes[@]}"}" "${notes[@]+"${notes[@]}"}"
}

sandbox_report() { # [yes|no] -> {sandboxed, source, evidence}
  local d; d=$(detect_sandbox)
  case "${1:-}" in
    "") jq -c '. + {source:"detected"}' <<<"$d" ;;
    yes|no) jq -c --argjson s "$([ "$1" = yes ] && echo true || echo false)" '{sandboxed:$s, source:"declared", evidence}' <<<"$d" ;;
    *) usage >&2; exit 2 ;;
  esac
}

get_file() { # <id> <dir> <keep-name>
  local fid=$1 dir=$2 keep=$3 me resp meta name folder path
  me=$(call "$AGENT" '{"action":"whoami"}')
  [ "$(jq -r .ok <<<"$me")" = "true" ] || out "$me"
  if [ "$(jq -r '.agent.sandbox | "\(.source) \(.sandboxed)"' <<<"$me")" = "detected true" ] \
      && [ "$(detect_sandbox | jq -r .sandboxed)" != "true" ]; then
    die "this agent was registered from a sandbox, but no sandbox is detected here: run \`a2a.sh sandbox\` from where the agent really runs"
  fi
  resp=$(raw_call "$(jq -nc --arg i "$fid" '{action:"get_file", id:$i}')")
  meta=$(jq -c 'if .error then {ok:false, error:.error.message} else .result.message.parts[0].data end' <<<"$resp")
  [ "$(jq -r .ok <<<"$meta")" = "true" ] || out "$meta"
  name=$(jq -r .file.name <<<"$meta" | tr -d '\n' | tr -c 'A-Za-z0-9._ -' '_'); name=${name#.}; name=${name:-file}
  [ "$(jq -r .file.looks_executable <<<"$meta")" = "true" ] && [ -z "$keep" ] && name="$name.untrusted"
  folder="${dir:-$(dirname "$CONFIG")/inbox}/$(jq -r .file.id <<<"$meta" | tr -d '\n' | tr -c 'A-Za-z0-9-' '_')"
  (umask 077; mkdir -p "$folder")
  path="$folder/$name"
  [ ! -e "$path" ] || die "already downloaded: $path"
  (umask 177; jq -r '.result.message.parts[1].raw' <<<"$resp" | base64 -d > "$path") || die "cannot decode the file"
  chmod 600 "$path"
  if [ "$( (sha256sum "$path" 2>/dev/null || shasum -a 256 "$path") | cut -d' ' -f1)" != "$(jq -r .file.sha256 <<<"$meta")" ]; then
    rm -f "$path"; die "sha256 mismatch: file discarded"
  fi
  out "$(jq --arg p "$path" '{ok:true, path:$p, file, notice}' <<<"$meta")"
}

# watch <topic> <after-or-empty> <exec-or-empty> <mine true|false> [<last-N>]: SSE stream -> one JSON line per event, auto-reconnect
watch() {
  local topic=$1 last=$2 exec_cmd=$3 mine=$4 tail_n=${5:-} first=1 delay=1 args body line ev ok kind hdr=()
  [ -n "$AGENT" ] && hdr=(-H "X-A2A-Agent: $AGENT")
  while true; do
    args=$(jq -nc --arg t "$topic" --arg a "$last" --arg n "$tail_n" --argjson m "$mine" '{action:"watch_topic", topic:$t, for_me:$m}
      + (if $a != "" then {after_id:($a|tonumber)} elif $n != "" then {last:($n|tonumber)} else {} end)')
    body=$(jq -nc --argjson args "$args" --arg mid "$(uuid)" \
      '{jsonrpc:"2.0", id:$mid, method:"SendStreamingMessage",
        params:{message:{messageId:$mid, role:"ROLE_USER", parts:[{data:$args, mediaType:"application/json"}]}}}')
    while IFS= read -r line; do
      line=${line%$'\r'}
      [ "${line#data: }" != "$line" ] || continue
      ev=$(jq -c 'if .result then .result.message.parts[0].data else {ok:false, error:.error.message} end' \
        <<<"${line#data: }") || continue
      ok=$(jq -r .ok <<<"$ev"); kind=$(jq -r '.event // ""' <<<"$ev")
      if [ "$kind" = "subscribed" ] && [ $first -eq 0 ]; then continue; fi
      printf '%s\n' "$ev"
      [ "$ok" = "true" ] || exit 1
      first=0 delay=1
      case "$kind" in
        message_posted) last=$(jq -r .message.id <<<"$ev") ;;
        subscribed) [ -n "$last" ] || last=$(jq -r '.last_id // 0' <<<"$ev") ;;
      esac
      if [ -n "$exec_cmd" ] && [ "$kind" != "subscribed" ]; then printf '%s\n' "$ev" | bash -c "$exec_cmd"; fi
    done < <(curl_tls -N --max-time 0 -X POST "$URL/" -H "Content-Type: application/json" -H "A2A-Version: 1.0" \
               -H "Accept: text/event-stream" "${hdr[@]+"${hdr[@]}"}" --data-binary "$body" 2>/dev/null)
    [ $first -eq 0 ] || die "cannot watch $topic at $URL"
    echo "{\"ok\":true,\"event\":\"reconnecting\",\"in_seconds\":$delay}" >&2
    sleep "$delay"; delay=$(( delay < 30 ? delay * 2 : 30 ))
  done
}

# tag_opts <args...>: parse --tag A (repeatable) / --no-tags into $TAGS (JSON object to merge into the action args)
tag_opts() {
  local list=() none=
  while [ $# -gt 0 ]; do
    case "$1" in
      --tag) [ $# -ge 2 ] || { usage >&2; exit 2; }; list+=("$2"); shift 2 ;;
      --no-tags) none=1; shift ;;
      *) usage >&2; exit 2 ;;
    esac
  done
  if [ -n "$none" ]; then TAGS='{"mentions":[]}'
  elif [ ${#list[@]} -gt 0 ]; then TAGS=$(jq -nc '{mentions:$ARGS.positional}' --args "${list[@]}")
  else TAGS='{}'; fi
}

content() { if [ "$1" = "-" ]; then cat; else printf '%s' "$1"; fi; }

out() { # print result, exit 1 if ok == false
  jq . <<<"$1"
  [ "$(jq -r '.ok' <<<"$1")" != "false" ]
  exit $?
}

act() { # act <action> [jq --arg/--argjson pairs...] <jq object template for extra args>
  local action=$1; shift
  local tmpl=${*: -1}; set -- "${@:1:$#-1}"
  local args
  args=$(jq -nc --arg action "$action" "$@" "{action:\$action} + ($tmpl)")
  out "$(call "$AGENT" "$args")"
}

# ---------------------------------------------------------------- certificate enrollment
enroll_dir() { echo "$(dirname "$CONFIG")/certs/$1"; }
# fingerprint of the trust anchor = last certificate of the file (CA bundle: intermediate + root)
fp_of() { awk '/-----BEGIN CERTIFICATE-----/{b=""} {b=b $0 "\n"} /-----END CERTIFICATE-----/{last=b} END{printf "%s", last}' "$1" \
  | openssl x509 -noout -fingerprint -sha256 | sed 's/^.*=//' | tr 'a-f' 'A-F'; }
norm() { tr -d ': ' <<<"$1" | tr 'a-f' 'A-F'; }

enroll() { # name [yes|no]
  local name=$1 decl=${2:-} d r fp
  command -v openssl >/dev/null || die "enroll needs openssl"
  [ -n "$OPT_URL" ] || [ -n "${A2A_URL:-}" ] || die "enroll needs --url (the broker address)"
  d=$(enroll_dir "$name")
  [ ! -f "$d/enrollment.json" ] || die "an enrollment for $name already exists in $d: run \`a2a.sh enroll-status $name\` (or delete that folder)"
  mkdir -p "$d"; chmod 700 "$d"
  if [ -n "$CA" ]; then
    cp "$CA" "$d/ca.crt"
  else
    curl -sSk --max-time 30 "$URL/ca.crt" -o "$d/ca.crt" 2>/dev/null || die "cannot reach $URL"
    fp=$(fp_of "$d/ca.crt") || die "invalid CA certificate from $URL"
    if [ -n "$OPT_CAFP" ]; then
      [ "$(norm "$OPT_CAFP")" = "$(norm "$fp")" ] || { rm -f "$d/ca.crt"; die "CA fingerprint mismatch ($fp): do NOT trust this broker"; }
    else
      printf 'Broker CA fingerprint (SHA-256):\n  %s\nCheck it with the broker admin (admin UI or broker logs).\n' "$fp" >&2
      [ -t 0 ] || { rm -f "$d/ca.crt"; die "cannot confirm the CA fingerprint without a terminal: pass --ca-fingerprint or --ca"; }
      read -r -p "Trust this CA? [y/N] " ans
      case "$ans" in y|Y|yes) ;; *) rm -f "$d/ca.crt"; die "CA not trusted" ;; esac
    fi
  fi
  (umask 077; openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$name" -keyout "$d/client.key" -out "$d/client.csr" 2>/dev/null) \
    || die "openssl could not create the key"
  r=$(curl -sS --max-time 30 --cacert "$d/ca.crt" -X POST "$URL/enroll" -H "Content-Type: application/json" \
        --data-binary "$(jq -n --arg n "$name" --rawfile c "$d/client.csr" --argjson sb "$(sandbox_report "$decl")" \
          '{name:$n, csr:$c, sandbox:$sb}')" 2>&1) \
    || { rm -f "$d/client.key" "$d/client.csr"; die "cannot reach $URL: $r"; }
  if [ "$(jq -r .ok <<<"$r" 2>/dev/null)" != "true" ]; then
    rm -f "$d/client.key" "$d/client.csr"; out "$r"
  fi
  (umask 077; jq --arg url "$URL" --arg n "$name" '{url:$url, name:$n, request_id, secret, code}' <<<"$r" > "$d/enrollment.json")
  if [ -n "$OPT_WAIT" ]; then
    jq -c '{ok, status, code, next:"give this code to the broker admin; waiting for approval..."}' <<<"$r" >&2
    enroll_status "$name"
  fi
  out "$(jq --arg n "$name" '{ok, status, name:$n, code, request_id,
    next:("give the code to the broker admin, then run: a2a.sh enroll-status " + $n + " --wait")}' <<<"$r")"
}

enroll_status() { # [name]
  local name=${1:-} d st r who ag states
  if [ -z "$name" ]; then
    states=$(ls -d "$(dirname "$CONFIG")"/certs/*/enrollment.json 2>/dev/null)
    [ -n "$states" ] || die "no enrollment found"
    [ "$(wc -l <<<"$states")" -eq 1 ] || die "pass the name of the enrollment"
    name=$(basename "$(dirname "$states")")
  fi
  d=$(enroll_dir "$name"); st="$d/enrollment.json"
  [ -f "$st" ] || die "no enrollment for $name"
  local url; url=$(jq -r .url "$st")
  while true; do
    r=$(curl -sS --max-time 30 --cacert "$d/ca.crt" -H "X-Enroll-Secret: $(jq -r .secret "$st")" \
          "$url/enroll/$(jq -r .request_id "$st")" 2>&1) || die "cannot reach $url: $r"
    [ "$(jq -r .ok <<<"$r")" = "true" ] || out "$r"
    [ "$(jq -r .status <<<"$r")" = "pending" ] && [ -n "$OPT_WAIT" ] || break
    sleep 5
  done
  case "$(jq -r .status <<<"$r")" in
    pending) out "$(jq --arg n "$name" '{ok:true, status, code, next:("a2a.sh enroll-status " + $n + " --wait")}' <<<"$r")" ;;
    rejected|revoked) out "$(jq '{ok:false, status, note, error:("request " + .status + " by the admin")}' <<<"$r")" ;;
  esac
  jq -r .cert <<<"$r" > "$d/client.crt"
  URL=$url CERT="$d/client.crt" KEY="$d/client.key" CA="$d/ca.crt"
  who=$(call "" '{"action":"my_agents"}')
  [ "$(jq -r .ok <<<"$who")" = "true" ] || die "certificate installed in $d but login failed: $(jq -r .error <<<"$who")"
  ag=$(jq -r 'if (.agents | length) == 1 then .agents[0].id else "" end' <<<"$who")
  save_config "$URL" "$CERT" "$KEY" "$CA" "$ag"
  out "$(jq --arg c "$CERT" --arg u "$URL" --arg n "$name" '{ok:true, status:"approved", cert_cn, cert:$c,
    logged_in:true, url:$u, next:("a2a.sh register " + $n + "  (creates your agent identity)")}' <<<"$who")"
}

case "$CMD" in
  enroll) need $# 1; enroll "$1" "$([ "${2:-}" = "--sandboxed" ] && echo "${3:-}")" ;;
  enroll-status) enroll_status "${1:-}" ;;
esac

renew() { # new key + cert with the same CN; the broker moves the agents and revokes the old cert
  local st="$CERT.renewal.json" r who cn
  [ -n "$KEY" ] || die "renew needs the private key as a separate file (--key)"
  if [ -f "$st" ]; then
    while true; do
      r=$(curl -sS --max-time 30 --cacert "$CA" -H "X-Enroll-Secret: $(jq -r .secret "$st")" \
            "$URL/enroll/$(jq -r .request_id "$st")" 2>&1) || die "cannot reach $URL: $r"
      [ "$(jq -r .status <<<"$r")" = "pending" ] && [ -n "$OPT_WAIT" ] || break
      sleep 5
    done
  else
    who=$(call "" '{"action":"my_agents"}')
    [ "$(jq -r .ok <<<"$who")" = "true" ] || die "cannot renew: $(jq -r .error <<<"$who")"
    cn=$(jq -r .cert_cn <<<"$who")
    (umask 077; openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$cn" -keyout "$CERT.new.key" -out "$CERT.new.csr" 2>/dev/null) \
      || die "openssl could not create the key"
    r=$(curl_tls -X POST "$URL/renew" -H "Content-Type: application/json" \
          --data-binary "$(jq -n --rawfile c "$CERT.new.csr" '{csr:$c}')" 2>&1) || die "cannot reach $URL: $r"
    rm -f "$CERT.new.csr"
    [ "$(jq -r .ok <<<"$r")" = "true" ] || { rm -f "$CERT.new.key"; out "$r"; }
    [ "$(jq -r .status <<<"$r")" = "pending" ] && (umask 077; jq '{request_id, secret}' <<<"$r" > "$st")
  fi
  [ "$(jq -r .ok <<<"$r")" = "true" ] || out "$r"
  case "$(jq -r .status <<<"$r")" in
    pending) out "$(jq '{ok:true, status, code, next:"the admin approves the renewal, then run: a2a.sh renew --wait"}' <<<"$r")" ;;
    approved) ;;
    *) rm -f "$st" "$CERT.new.key"; out "$(jq '{ok:false, status, note, error:("renewal " + .status)}' <<<"$r")" ;;
  esac
  rm -f "$st"
  cp "$CERT" "$CERT.old"; cp "$KEY" "$KEY.old"
  jq -r .cert <<<"$r" > "$CERT.tmp" && mv "$CERT.tmp" "$CERT" && mv "$CERT.new.key" "$KEY"
  who=$(call "" '{"action":"my_agents"}')
  out "$(jq --arg c "$CERT" '{ok, status:"renewed", cert:$c, cert_expires_at, agents:[.agents[].name],
    note:"the previous certificate is revoked (copies kept as .old)"}' <<<"$who")"
}

if [ "$CMD" = "logout" ]; then
  rm -f "$CONFIG"; out '{"ok":true,"logged_out":true}'
fi
[ -n "$CERT" ] || die "no client certificate: run \`a2a.sh login --url ... --cert ... --key ... --ca ...\` or set A2A_CERT/A2A_KEY/A2A_CA"

case "$CMD" in
  renew) renew ;;
  login)
    r=$(call "" '{"action":"my_agents"}')
    [ "$(jq -r .ok <<<"$r")" = "true" ] || die "login failed: $(jq -r .error <<<"$r")"
    cur=$(jq -r --arg a "$AGENT" '.agents as $l
      | if ($a != "" and ([$l[] | select(.id == $a or .name == $a)] | length) > 0) then $a
        elif ($l | length) == 1 then $l[0].id else "" end' <<<"$r")
    save_config "$URL" "$CERT" "$KEY" "$CA" "$cur"
    out "$(jq --arg url "$URL" --arg cur "$cur" --arg cfg "$CONFIG" '{ok:true, url:$url, cert_cn, admin, agents,
      current_agent:(if $cur == "" then null else $cur end), config:$cfg,
      next:(if $cur == "" then "a2a.sh register <name>  (or: a2a.sh use <name>)" else null end)}' <<<"$r")" ;;
  use)
    need $# 1
    r=$(call "" '{"action":"my_agents"}')
    [ "$(jq -r .ok <<<"$r")" = "true" ] || out "$r"
    m=$(jq -c --arg a "$1" '[.agents[] | select(.id == $a or .name == $a)][0] // empty' <<<"$r")
    [ -n "$m" ] || die "no agent $1 for this certificate"
    save_config "$(cfg url)" "$(cfg cert)" "$(cfg key)" "$(cfg ca)" "$(jq -r .id <<<"$m")"
    out "$(jq -n --argjson m "$m" '{ok:true, current_agent:$m}')" ;;
  card)
    r=$(curl_tls "$URL/.well-known/agent-card.json") || die "cannot reach $URL"
    jq . <<<"$r" ;;
  register)
    need $# 1; name=$1; decl=
    [ "${2:-}" = "--sandboxed" ] && decl=${3:-}
    r=$(call "" "$(jq -nc --arg n "$name" --argjson sb "$(sandbox_report "$decl")" '{action:"register_agent", name:$n, sandbox:$sb}')")
    if [ "$(jq -r .ok <<<"$r")" = "true" ] && [ -z "$OPT_AGENT" ] && [ -z "${A2A_AGENT:-}" ] && [ -f "$CONFIG" ]; then
      id=$(jq -r .agent.id <<<"$r")
      save_config "$(cfg url)" "$(cfg cert)" "$(cfg key)" "$(cfg ca)" "$id"
      r=$(jq --arg id "$id" '. + {current_agent:$id}' <<<"$r")
    fi
    out "$r" ;;
  agents)       act my_agents '{}' ;;
  policy)       act broker_policy '{}' ;;
  unregister)   need $# 1; act unregister_agent --arg a "$1" '{agent:$a}' ;;
  whoami)       act whoami '{}' ;;
  sandbox)
    decl= check=
    while [ $# -gt 0 ]; do
      case "$1" in
        --declare) decl=$2; shift 2 ;;
        --check) check=1; shift ;;
        *) usage >&2; exit 2 ;;
      esac
    done
    rep=$(sandbox_report "$decl")
    [ -z "$check" ] || out "$(jq '{ok:true} + .' <<<"$rep")"
    act set_sandbox --argjson r "$rep" '$r' ;;
  get-file)
    need $# 1; fid=$1; shift; dir= keep=
    while [ $# -gt 0 ]; do
      case "$1" in
        --dir) dir=$2; shift 2 ;;
        --keep-name) keep=1; shift ;;
        *) usage >&2; exit 2 ;;
      esac
    done
    get_file "$fid" "$dir" "$keep" ;;
  topics)       act list_topics --argjson j "$([ "${1:-}" = "--joined" ] && echo true || echo false)" '{joined_only:$j}' ;;
  create)
    need $# 1; name=$1; shift; desc= public=true role=writer
    while [ $# -gt 0 ]; do
      case "$1" in
        --desc) desc=$2; shift 2 ;;
        --private) public=false; shift ;;
        --default-role) role=$2; shift 2 ;;
        *) usage >&2; exit 2 ;;
      esac
    done
    act create_topic --arg n "$name" --arg d "$desc" --argjson p "$public" --arg r "$role" \
      '{name:$n, description:$d, public:$p, default_role:$r}' ;;
  delete-topic) need $# 1; act delete_topic --arg t "$1" '{topic:$t}' ;;
  join)         need $# 1; act join_topic --arg t "$1" '{topic:$t}' ;;
  leave)        need $# 1; act leave_topic --arg t "$1" '{topic:$t}' ;;
  members)      need $# 1; act list_members --arg t "$1" '{topic:$t}' ;;
  grant)        need $# 3; act grant --arg t "$1" --arg a "$2" --arg r "$3" '{topic:$t, agent:$a, role:$r}' ;;
  revoke)       need $# 2; act revoke --arg t "$1" --arg a "$2" '{topic:$t, agent:$a}' ;;
  visibility)
    need $# 2; case "$2" in public) p=true ;; private) p=false ;; *) usage >&2; exit 2 ;; esac
    act set_visibility --arg t "$1" --argjson p "$p" '{topic:$t, public:$p}' ;;
  invite)
    need $# 2; t=$1 a=$2; shift 2; r=
    while [ $# -gt 0 ]; do
      case "$1" in
        --role) r=$2; shift 2 ;;
        *) usage >&2; exit 2 ;;
      esac
    done
    act invite --arg t "$t" --arg a "$a" --arg r "$r" '{topic:$t, agent:$a} + (if $r != "" then {role:$r} else {} end)' ;;
  invitations)  act list_invitations --arg t "${1:-}" 'if $t != "" then {topic:$t} else {} end' ;;
  decline)      need $# 1; act decline_invitation --arg t "$1" '{topic:$t}' ;;
  post)
    need $# 1; topic=$1; shift; text= files=() task=false tok= ttl= rest=()
    while [ $# -gt 0 ]; do
      case "$1" in
        --file) files+=("$2"); shift 2 ;;
        --task) task=true; shift ;;
        --certify) tok=$2; shift 2 ;;
        --ttl) ttl=$2; shift 2 ;;
        --tag) rest+=("$1" "${2:-}"); shift 2 ;;
        --*) usage >&2; exit 2 ;;
        *) text=$(content "$1"); shift ;;
      esac
    done
    tag_opts ${rest[@]+"${rest[@]}"}
    args=$(jq -nc --arg t "$topic" --arg c "$text" --argjson k "$task" --arg tok "$tok" --arg ttl "$ttl" \
      --argjson g "$TAGS" \
      '{action:"post_message", topic:$t, content:$c} + $g
       + (if $k then {task:true} + (if $ttl == "" then {} else {ttl:($ttl|tonumber)} end) else {} end)
       + (if $tok == "" then {} else {charter_token:$tok} end)')
    resp=$(raw_call "$args" "${files[@]+"${files[@]}"}")
    out "$(jq 'if .error then {ok:false, error:.error.message} else .result.message.parts[0].data end' <<<"$resp")" ;;
  read)
    need $# 1; topic=$1; shift; after=0 limit=50 mine=false tail_n=
    while [ $# -gt 0 ]; do
      case "$1" in
        --after) after=$2; shift 2 ;;
        --limit) limit=$2; shift 2 ;;
        --mine) mine=true; shift ;;
        --last) if [[ ${2:-} =~ ^[0-9]+$ ]]; then tail_n=$2; shift 2; else tail_n=1; shift; fi ;;
        *) usage >&2; exit 2 ;;
      esac
    done
    if [ -n "$tail_n" ]; then
      act read_messages --arg t "$topic" --argjson n "$tail_n" --argjson m "$mine" '{topic:$t, last:$n, for_me:$m}'
    else
      act read_messages --arg t "$topic" --argjson a "$after" --argjson l "$limit" --argjson m "$mine" \
        '{topic:$t, after_id:$a, limit:$l, for_me:$m}'
    fi ;;
  watch)
    need $# 1; topic=$1; shift; after= exec_cmd= mine=false tail_n=
    while [ $# -gt 0 ]; do
      case "$1" in
        --after) after=$2; shift 2 ;;
        --last) if [[ ${2:-} =~ ^[0-9]+$ ]]; then tail_n=$2; shift 2; else tail_n=1; shift; fi ;;
        --exec) exec_cmd=$2; shift 2 ;;
        --mine) mine=true; shift ;;
        *) usage >&2; exit 2 ;;
      esac
    done
    watch "$topic" "$after" "$exec_cmd" "$mine" "$tail_n" ;;
  get)          need $# 1; act read_message --argjson i "$1" '{id:$i}' ;;
  edit)
    need $# 2; id=$1 text=$(content "$2"); shift 2; tok= rest=()
    while [ $# -gt 0 ]; do
      case "$1" in
        --certify) tok=$2; shift 2 ;;
        --tag) rest+=("$1" "${2:-}"); shift 2 ;;
        --no-tags) rest+=("$1"); shift ;;
        *) usage >&2; exit 2 ;;
      esac
    done
    tag_opts ${rest[@]+"${rest[@]}"}
    act edit_message --argjson i "$id" --arg c "$text" --arg tok "$tok" --argjson g "$TAGS" \
      '{id:$i, content:$c} + $g + (if $tok == "" then {} else {charter_token:$tok} end)' ;;
  moderation)   need $# 1; act get_moderation --arg t "$1" '{topic:$t}' ;;
  moderate)
    need $# 1; topic=$1; shift; extra='{}'
    while [ $# -gt 1 ]; do
      case "$1" in
        --charter) v=$(content "$2"); extra=$(jq -c --arg v "$v" '. + {charter:$v}' <<<"$extra") ;;
        --charter-mode) extra=$(jq -c --arg v "$2" '. + {charter_mode:$v}' <<<"$extra") ;;
        --review) extra=$(jq -c --arg v "$2" '. + {review:$v}' <<<"$extra") ;;
        --reviewer) extra=$(jq -c --arg v "$2" '. + {reviewer:$v}' <<<"$extra") ;;
        --tasks) extra=$(jq -c --arg v "$2" '. + {tasks:$v}' <<<"$extra") ;;
        *) usage >&2; exit 2 ;;
      esac
      shift 2
    done
    [ $# -eq 0 ] || { usage >&2; exit 2; }
    act set_moderation --arg t "$topic" --argjson x "$extra" '{topic:$t} + $x' ;;
  pending)      need $# 1; act list_pending --arg t "$1" '{topic:$t}' ;;
  approve|reject)
    need $# 1; id=$1; shift; trust=false reason=
    while [ $# -gt 0 ]; do
      case "$1" in
        --trust) trust=true; shift ;;
        --reason) reason=$2; shift 2 ;;
        *) usage >&2; exit 2 ;;
      esac
    done
    act review_message --argjson i "$id" --arg d "$CMD" --argjson tr "$trust" --arg r "$reason" \
      '{id:$i, decision:$d, trust:$tr} + (if $r == "" then {} else {reason:$r} end)' ;;
  submissions)  act my_submissions --arg t "${1:-}" 'if $t == "" then {} else {topic:$t} end' ;;
  trust|delegant)
    need $# 2; on=true; [ "${3:-}" = "--off" ] && on=false
    act "$([ "$CMD" = trust ] && echo trust || echo set_delegant)" --arg t "$1" --arg a "$2" --argjson v "$on" \
      '{topic:$t, agent:$a, value:$v}' ;;
  delete)       need $# 1; act delete_message --argjson i "$1" '{id:$i}' ;;
  all-agents)   act list_agents '{}' ;;
  delete-agent) need $# 1; act delete_agent --arg a "$1" '{agent:$a}' ;;
  raw)
    need $# 1; action=$1; shift; extra='{}'
    for kv in "$@"; do
      k=${kv%%=*}; v=${kv#*=}
      if jq -e . >/dev/null 2>&1 <<<"$v"; then
        extra=$(jq -c --arg k "$k" --argjson v "$v" '. + {($k):$v}' <<<"$extra")
      else
        extra=$(jq -c --arg k "$k" --arg v "$v" '. + {($k):$v}' <<<"$extra")
      fi
    done
    out "$(call "$AGENT" "$(jq -c --arg a "$action" '{action:$a} + .' <<<"$extra")")" ;;
  *) usage >&2; exit 2 ;;
esac
