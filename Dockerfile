FROM python:3.13-alpine
WORKDIR /app
COPY app.py a2a_cli.py ./
RUN ln -s /app/a2a_cli.py /usr/local/bin/a2a && chmod +x a2a_cli.py
ENV DB_PATH=/data/broker.db PORT=8000
VOLUME /data
EXPOSE 8000
CMD ["python", "-u", "app.py"]
