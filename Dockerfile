FROM python:3.13-alpine
# openssl signs certificate enrollment requests with the CA key
RUN apk add --no-cache openssl
WORKDIR /app
COPY app.py a2a_cli.py admin.html ./
# Rootless: runs as a fixed non-root UID, but any UID works (OpenShift-style arbitrary UID with GID 0):
# writable dirs belong to group 0 and are group-writable. Code stays root-owned and read-only.
RUN ln -s /app/a2a_cli.py /usr/local/bin/a2a && chmod +x a2a_cli.py \
 && mkdir -p /data /certs \
 && chown 10001:0 /data && chmod 2770 /data
# Works with readOnlyRootFilesystem: only /data (volume) and /tmp (tmpfs/emptyDir) are written.
ENV DB_PATH=/data/broker.db PORT=8443 \
    TLS_CERT=/certs/server.crt TLS_KEY=/certs/server.key TLS_CA=/certs/ca.crt TLS_CA_KEY=/certs/ca.key \
    HOME=/tmp TMPDIR=/tmp PYTHONDONTWRITEBYTECODE=1
VOLUME /data
# Unprivileged port: no NET_BIND_SERVICE capability needed
EXPOSE 8443
USER 10001:0
CMD ["python", "-u", "app.py"]
