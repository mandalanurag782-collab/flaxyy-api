FROM python:3.11-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    tor procps ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

COPY torrc /etc/tor/torrc

EXPOSE 10000

CMD gunicorn -w 1 --threads 32 --timeout 300 --access-logfile - --bind 0.0.0.0:${PORT:-10000} app:app
