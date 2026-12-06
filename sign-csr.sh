#!/bin/sh
# Sign an enrollment/renewal request OFFLINE, for a broker started without its CA key.
# On the machine that holds the CA key:  sh sign-csr.sh request.csr [out.crt]
#   CA_CERT / CA_KEY  default certs/ca.crt and certs/ca.key (the intermediate CA when INTERMEDIATE=1)
#   DAYS              validity (default 90)
# Then upload out.crt in the admin UI (Requests > Upload cert). The broker checks the key, name and chain.
set -e
[ -n "$1" ] || { echo "usage: sh sign-csr.sh request.csr [out.crt]" >&2; exit 1; }
CA_CERT=${CA_CERT:-certs/ca.crt}; CA_KEY=${CA_KEY:-certs/ca.key}
OUT=${2:-${1%.csr}.crt}
openssl req -in "$1" -noout -verify
openssl req -in "$1" -noout -subject
EXT=$(mktemp); trap 'rm -f "$EXT"' EXIT
printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=clientAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > "$EXT"
openssl x509 -req -in "$1" -CA "$CA_CERT" -CAkey "$CA_KEY" -set_serial "0x$(openssl rand -hex 16)" \
  -days "${DAYS:-90}" -sha256 -extfile "$EXT" -out "$OUT"
echo "signed: $OUT"
