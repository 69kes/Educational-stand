FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY src/ ./src/
COPY dns_server.py ./

ENV DNS_HOST=0.0.0.0
ENV DNS_PORT=53
ENV WEB_HOST=0.0.0.0
ENV WEB_PORT=8000
ENV BLOCKLIST_PATH=/data/blocklist.txt

EXPOSE 53/udp 53/tcp 8000/tcp
EXPOSE 80/tcp
EXPOSE 443/tcp

RUN mkdir -p /data && touch /data/blocklist.txt

CMD ["python", "-m", "src.main"]
