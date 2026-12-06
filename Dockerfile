FROM python:3.13-alpine
# openssl signs certificate enrollment requests with the CA key
RUN apk add --no-cache openssl
# cryptography: optional encryption at rest (DB_ENCRYPTION_KEY) and encrypted backups (BACKUP_PASSPHRASE)
RUN pip install --no-cache-dir "cryptography>=42"
WORKDIR /app
COPY app.py security.py metrics.py a2a_cli.py admin.html ./
RUN ln -s /app/a2a_cli.py /usr/local/bin/a2a && chmod +x a2a_cli.py
ENV DB_PATH=/data/broker.db PORT=8443 \
    TLS_CERT=/certs/server.crt TLS_KEY=/certs/server.key TLS_CA=/certs/ca.crt TLS_CA_KEY=/certs/ca.key
VOLUME /data
EXPOSE 8443
HEALTHCHECK --interval=30s --timeout=5s CMD ["python", "-c", "import os,ssl,urllib.request as u; u.urlopen('https://127.0.0.1:%s/health' % os.environ['PORT'], context=ssl._create_unverified_context(), timeout=4)"]
CMD ["python", "-u", "app.py"]
