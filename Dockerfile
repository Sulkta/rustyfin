# Multi-stage build. The server is a mostly-static binary (sqlx bundles
# libsqlite3, rustls replaces OpenSSL), so the runtime image is the binary plus
# jellyfin-ffmpeg and TLS roots. The web client is a separate Leptos WASM bundle
# built with Trunk and served from /web.

# ── Web client (Leptos CSR / WASM) ──
FROM rust:1-bookworm AS web-builder
ARG TRUNK_VERSION=0.21.14
RUN rustup target add wasm32-unknown-unknown \
    && wget -qO- "https://github.com/trunk-rs/trunk/releases/download/v${TRUNK_VERSION}/trunk-x86_64-unknown-linux-gnu.tar.gz" \
       | tar -xzf - -C /usr/local/bin trunk
WORKDIR /app/crates/web
# Only the web crate is needed — it's a standalone workspace, built on its own.
COPY crates/web ./
RUN trunk build --release
# → /app/crates/web/dist

# ── Server ──
FROM rust:1-bookworm AS builder
WORKDIR /app
COPY . .
RUN cargo build --release --bin rustyfin

# ── Runtime ──
FROM debian:bookworm-slim
# jellyfin-ffmpeg7: the same hardware-accelerated ffmpeg build Jellyfin ships,
# version-matched to the transcode command lines this server generates. ffprobe
# is required at scan time to record per-file codec data — without it the server
# can't tell a client a stream is directly playable and ends up transcoding
# everything. NVENC/VAAPI/QSV are built in; the GPU itself is provided at run
# time by the container runtime (e.g. `--gpus all` or device passthrough).
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates gnupg wget \
    && mkdir -p /etc/apt/keyrings \
    && wget -qO- https://repo.jellyfin.org/jellyfin_team.gpg.key \
       | gpg --dearmor -o /etc/apt/keyrings/jellyfin.gpg \
    && echo "deb [signed-by=/etc/apt/keyrings/jellyfin.gpg arch=amd64] https://repo.jellyfin.org/debian bookworm main" \
       > /etc/apt/sources.list.d/jellyfin.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends jellyfin-ffmpeg7 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/rustyfin /usr/local/bin/rustyfin
# The built web UI (static assets) served at /web/.
COPY --from=web-builder /app/crates/web/dist /web
# Writable dir for the SQLite db (+ its -wal/-shm sidecars), metadata cache, and
# transcode scratch, bind-mounted on the host so it survives deploys. Owned by
# nobody so the dropped-privilege process can create the files.
RUN mkdir -p /data && chown nobody:nogroup /data
ENV RUSTYFIN_BIND=0.0.0.0 \
    RUSTYFIN_PORT=8096 \
    RUSTYFIN_DB_PATH=/data/rustyfin.db \
    RUSTYFIN_WEB_ROOT=/web \
    RUSTYFIN_FFMPEG=/usr/lib/jellyfin-ffmpeg/ffmpeg \
    RUSTYFIN_FFPROBE=/usr/lib/jellyfin-ffmpeg/ffprobe
EXPOSE 8096
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD wget -q -O- http://127.0.0.1:8096/healthz || exit 1
USER nobody
VOLUME ["/data"]
ENTRYPOINT ["/usr/local/bin/rustyfin"]
