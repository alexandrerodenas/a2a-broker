FROM python:3.13-alpine
# openssl signs certificate enrollment requests with the CA key
RUN apk add --no-cache openssl
WORKDIR /app
COPY app.py guards.py a2a_cli.py admin.html ./
RUN ln -s /app/a2a_cli.py /usr/local/bin/a2a && chmod +x a2a_cli.py
ENV DB_PATH=/data/broker.db PORT=8443 \
    TLS_CERT=/certs/server.crt TLS_KEY=/certs/server.key TLS_CA=/certs/ca.crt TLS_CA_KEY=/certs/ca.key
VOLUME /data
EXPOSE 8443
# Config file (optional): mount it at /config/broker.toml or set BROKER_CONFIG. Env vars win over it.
CMD ["python", "-u", "app.py"]
