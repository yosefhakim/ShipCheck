FROM node:22-slim AS frontend
WORKDIR /app/apps/web
COPY apps/web/package*.json ./
RUN npm ci
COPY apps/web ./
RUN npm run build

FROM rust:latest AS builder
WORKDIR /app
COPY . .
COPY --from=frontend /app/apps/web/public/build ./apps/web/public/build
RUN cargo build --release -p web

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates git sqlite3 libssl3 && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app/apps/web
COPY --from=builder /app/target/release/web /usr/local/bin/shipcheck-web
COPY --from=builder /app/apps/web/public ./public
COPY --from=builder /app/apps/web/resources/views ./resources/views
COPY --from=builder /app/apps/web/.env.example ./.env

ENV DATABASE_URL=sqlite://database/database.sqlite
ENV APP_ENV=production
ENV SERVER_HOST=0.0.0.0
ENV SERVER_PORT=10000
EXPOSE 10000

CMD ["/bin/sh", "-c", "mkdir -p database && chmod -R 777 database && sqlite3 database/database.sqlite 'CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, user_id INTEGER, ip_address TEXT, user_agent TEXT, payload TEXT NOT NULL, last_activity INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT NOT NULL, score INTEGER NOT NULL, files_scanned INTEGER NOT NULL, findings_count INTEGER NOT NULL, created_at DATETIME DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME DEFAULT CURRENT_TIMESTAMP);' && exec /usr/local/bin/shipcheck-web"]
