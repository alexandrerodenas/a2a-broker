#!/bin/sh
# Generate a dev CA, the broker's server cert and client certs (like a Kafka mTLS setup).
# Usage: sh gen-certs.sh [client-name ...]      (default client: admin)
#   - Re-running keeps the existing CA and server cert; it only adds missing client certs.
#   - SERVER_SANS adds hostnames/IPs to the server cert, e.g. SERVER_SANS="DNS:broker.lan,IP:192.168.1.10"
#   - INTERMEDIATE=1 (first run only) creates an offline root CA in certs/root/ and an intermediate CA
#     (certs/ca.key) that the broker uses. certs/ca.crt is then the bundle intermediate + root.
#     Move certs/root/root.key off the machine: it is only needed to replace a compromised intermediate.
# Output: certs/ca.crt ca.key server.crt server.key, certs/clients/<name>.crt/.key/.p12
set -e
cd "$(dirname "$0")"
D=certs; DAYS=${DAYS:-825}
mkdir -p "$D/clients"
umask 077

if [ ! -f "$D/ca.key" ] && [ -n "$INTERMEDIATE" ]; then
  mkdir -p "$D/root"
  if [ ! -f "$D/root/root.crt" ]; then
    openssl req -x509 -newkey rsa:4096 -nodes -days 7300 -subj "/CN=A2A Broker Root CA" \
      -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
      -addext "subjectKeyIdentifier=hash" -keyout "$D/root/root.key" -out "$D/root/root.crt" 2>/dev/null
    echo "created root CA: $D/root/root.crt (MOVE $D/root/root.key OFFLINE)"
  fi
  [ -f "$D/root/root.key" ] || { echo "certs/root/root.key is needed (once) to create the intermediate CA" >&2; exit 1; }
  openssl req -newkey rsa:3072 -nodes -subj "/CN=A2A Broker Intermediate CA" \
    -keyout "$D/ca.key" -out "$D/ca.csr" 2>/dev/null
  printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > "$D/ca.ext"
  openssl x509 -req -in "$D/ca.csr" -CA "$D/root/root.crt" -CAkey "$D/root/root.key" -CAcreateserial \
    -days "${INTERMEDIATE_DAYS:-1825}" -sha256 -extfile "$D/ca.ext" -out "$D/intermediate.crt" 2>/dev/null
  cat "$D/intermediate.crt" "$D/root/root.crt" > "$D/ca.crt"
  rm -f "$D/ca.csr" "$D/ca.ext"
  echo "created intermediate CA: $D/ca.crt (intermediate + root bundle), key $D/ca.key"
fi

if [ ! -f "$D/ca.key" ]; then
  openssl req -x509 -newkey rsa:3072 -nodes -days 3650 -subj "/CN=A2A Broker CA" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" -keyout "$D/ca.key" -out "$D/ca.crt" 2>/dev/null
  echo "created CA: $D/ca.crt"
fi

# extensions required by strict verifiers (Python 3.13+, OpenSSL 3)
LEAF='basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
'

sign() { # name csr out extfile
  openssl x509 -req -in "$2" -CA "$D/ca.crt" -CAkey "$D/ca.key" -CAcreateserial \
    -days "$DAYS" -sha256 -extfile "$4" -out "$3" 2>/dev/null
}

if [ ! -f "$D/server.crt" ]; then
  SANS="DNS:localhost,IP:127.0.0.1${SERVER_SANS:+,$SERVER_SANS}"
  openssl req -newkey rsa:2048 -nodes -subj "/CN=a2a-broker" -keyout "$D/server.key" -out "$D/server.csr" 2>/dev/null
  printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\n%s' "$SANS" "$LEAF" > "$D/server.ext"
  sign server "$D/server.csr" "$D/server.crt" "$D/server.ext"
  rm -f "$D/server.csr" "$D/server.ext"
  echo "created server cert ($SANS)"
fi

[ $# -eq 0 ] && set -- admin
for name in "$@"; do
  if [ -f "$D/clients/$name.crt" ]; then
    echo "exists: $D/clients/$name.crt"
  else
  openssl req -newkey rsa:2048 -nodes -subj "/CN=$name" -keyout "$D/clients/$name.key" -out "$D/clients/$name.csr" 2>/dev/null
  printf 'extendedKeyUsage=clientAuth\n%s' "$LEAF" > "$D/clients/$name.ext"
  sign "$name" "$D/clients/$name.csr" "$D/clients/$name.crt" "$D/clients/$name.ext"
  rm -f "$D/clients/$name.csr" "$D/clients/$name.ext"
  echo "created client cert: $D/clients/$name.crt (+ .key)"
  fi
  # PKCS#12 bundle to import in a browser (admin web UI) or OS keychain; password: $P12_PASSWORD (default a2a)
  if [ ! -f "$D/clients/$name.p12" ]; then
    openssl pkcs12 -export -name "a2a $name" -in "$D/clients/$name.crt" -inkey "$D/clients/$name.key" \
      -certfile "$D/ca.crt" -out "$D/clients/$name.p12" -passout "pass:${P12_PASSWORD:-a2a}" \
      -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -macalg sha1 2>/dev/null \
    || openssl pkcs12 -export -name "a2a $name" -in "$D/clients/$name.crt" -inkey "$D/clients/$name.key" \
      -certfile "$D/ca.crt" -out "$D/clients/$name.p12" -passout "pass:${P12_PASSWORD:-a2a}"
    echo "created browser bundle: $D/clients/$name.p12 (password: ${P12_PASSWORD:-a2a})"
  fi
done
chmod 644 "$D/ca.crt" "$D/server.crt"
