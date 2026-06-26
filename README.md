# rustyfin

A pure-Rust, **Jellyfin/Emby-API-compatible** media server. Point your existing
clients — Findroid, Kodi, the official Jellyfin apps, anything that speaks the
Jellyfin HTTP API — at rustyfin and they keep working unchanged. Cloning that API
(plus the `/socket` WebSocket) is the whole point: it means a fresh server
implementation without rebuilding the client ecosystem.

Why Rust: one small static binary, no runtime/GC, memory-safe, and a low-footprint
SQLite-backed core that's comfortable on a NAS or a small VPS.

**In scope:** movie/TV libraries, metadata, per-user playback state, NVENC (and
software) hardware transcoding, remote control, and SyncPlay (synchronized group
playback). **Out of scope:** Live TV/DVR, DLNA, and the C# plugin model. `ffmpeg`
is *orchestrated* (the hard part is faithful argument generation), never
re-implemented. A separate pure-Rust WASM (Leptos) web client is a parallel track.

## Status

Pre-1.0 and in active development — usable today against real clients, not yet a
tagged release. What works:

- **Jellyfin-compatible auth** — `MediaBrowser`/`Emby` authorization-header
  parsing and PBKDF2-SHA512 password hashing that verifies existing
  Emby/Jellyfin hashes byte-for-byte (migration needs no password resets).
- **Library scan** — a faithful `Emby.Naming` port resolves Movies + TV from the
  filesystem; `ffprobe` fills media-stream details.
- **Browse + direct play** — `UserViews` / `Items` / `Shows` / `PlaybackInfo`,
  HTTP Range streaming, so a stock client can browse and play.
- **Metadata + images** — TMDB enrichment (overview, year, genres, cast,
  ratings, posters/backdrops/logos with blurhash).
- **Transcoding** — a `StreamBuilder`/`DeviceProfile` decision engine drives
  direct-play-vs-transcode, with HLS + progressive serving via NVENC or libx264.
- **Per-user state** — resume points, watched/favorite, Next Up.
- **Sessions** — the `/socket` push channel (keep-alive, live session list),
  remote control (cast Play/Pause/Seek/DisplayMessage between devices).
- **SyncPlay** — group create/join/leave with synchronized play/pause/seek.

Planned: OAuth/SSO, an Emby/Jellyfin→rustyfin migration CLI, and the web client.

## Quick start

```sh
RUSTYFIN_ADMIN_USERNAME=admin RUSTYFIN_ADMIN_PASSWORD=changeme \
RUSTYFIN_DB_PATH=./rustyfin.db \
RUSTYFIN_LIBRARIES="Movies|movies|/path/to/movies;Shows|tvshows|/path/to/tv" \
cargo run -p rustyfin-server
```

Then point a client at `http://localhost:8096`, or poke it directly:

```sh
curl localhost:8096/System/Info/Public
curl -X POST localhost:8096/Users/AuthenticateByName \
  -H 'Content-Type: application/json' \
  -H 'Authorization: MediaBrowser Client="curl", Device="cli", DeviceId="dev1", Version="1.0"' \
  -d '{"Username":"admin","Pw":"changeme"}'
```

`POST /Library/Refresh` scans the configured libraries (and enriches against TMDB
when `RUSTYFIN_TMDB_API_KEY` is set).

## Docker

The server ships as a container that reads its state from `/data`:

```sh
docker build -t rustyfin .
docker run --rm -p 8096:8096 \
  -e RUSTYFIN_ADMIN_USERNAME=admin -e RUSTYFIN_ADMIN_PASSWORD=changeme \
  -e RUSTYFIN_DB_PATH=/data/rustyfin.db \
  -v "$PWD/data:/data" -v /path/to/media:/media:ro \
  rustyfin
```

For hardware transcoding, pass the GPU through (e.g. `--device /dev/dri` and the
NVIDIA runtime) the same way you would for any ffmpeg/NVENC container.

## Configuration (env)

| Var | Default | Notes |
|---|---|---|
| `RUSTYFIN_BIND` | `0.0.0.0` | bind address |
| `RUSTYFIN_PORT` | `8096` | listen port |
| `RUSTYFIN_DB_PATH` | `rustyfin.db` | SQLite path (`/data/rustyfin.db` in the container) |
| `RUSTYFIN_SERVER_NAME` | `rustyfin` | human-facing server name |
| `RUSTYFIN_REPORTED_VERSION` | `10.11.11` | Jellyfin-compatible version reported to clients |
| `RUSTYFIN_ADMIN_USERNAME` | — | seed admin on first boot (empty DB) |
| `RUSTYFIN_ADMIN_PASSWORD` | — | seed admin password (read at runtime) |
| `RUSTYFIN_LIBRARIES` | — | `Name|movies\|tvshows|/p1,/p2;…` library config |
| `RUSTYFIN_TMDB_API_KEY` | — | TMDB v4 read token; absent ⇒ structure-only scan |
| `RUSTYFIN_FFMPEG` | `ffmpeg` | ffmpeg binary (use `jellyfin-ffmpeg` for NVENC) |
| `RUSTYFIN_ENABLE_NVENC` | `1` | `0` forces software transcoding |

### Bring your own TMDB key

Online metadata (overviews, posters, backdrops, cast, ratings) comes from
[The Movie Database](https://www.themoviedb.org/). **No API key is bundled** —
it's read only from `RUSTYFIN_TMDB_API_KEY` and is never compiled into the
binary. Register a free TMDB account, create an API application, and use the
**v4 "Read Access Token"** (`eyJ…`, sent as a Bearer token — not the v3 key).

With the key unset, rustyfin runs fine: it scans, browses, and direct-plays —
you just get titles and folder structure with no online artwork until a key is
set, at which point the next `POST /Library/Refresh` enriches the library.

There is no TVDB integration (TMDB covers movies and TV). Per TMDB's terms, the
web UI displays attribution and the key is for non-commercial use; supply your
own under your own TMDB account.

## Layout

```
crates/server/        the axum API server (binary `rustyfin`)
  src/auth/            MediaBrowser header parsing + request auth
  src/crypto.rs        Jellyfin-compatible password hashing
  src/naming/          Emby.Naming port (filename → media identity)
  src/scan/            library scanner + resolvers
  src/routes/          HTTP endpoints (System/Users/Items/Videos/Sessions/SyncPlay/…)
  src/streaming/       direct-play-vs-transcode decision (StreamBuilder)
  src/transcode/       ffmpeg arg generation + HLS/progressive serving
  src/session/         live sessions + the /socket push channel
  src/syncplay/        synchronized group playback
  migrations/          SQLite schema
spec/                 the Jellyfin OpenAPI spec this server targets
```

Sibling crates planned: `rustyfin-migrate` (Emby/Jellyfin import) and
`rustyfin-web` (Leptos WASM client).

## Compatibility

rustyfin is a clean-room reimplementation of the Jellyfin/Emby **API**, written
from the published OpenAPI spec and verified against real clients. It is not
affiliated with the Jellyfin or Emby projects. Trademarks belong to their owners.

## Contributing

Issues and pull requests are welcome. Please run `cargo test`, `cargo clippy
--all-targets -- -D warnings`, and `cargo fmt` before opening a PR. API-facing
changes should stay faithful to the Jellyfin wire format — there's a reference
server to diff against.

## License

rustyfin is licensed under the **GNU Affero General Public License v3.0 or
later** (AGPL-3.0-or-later). See [LICENSE](LICENSE) for the full text.

rustyfin is a clean-room reimplementation of the Jellyfin/Emby client API,
written against the published OpenAPI specification — it contains no Jellyfin
source code. Jellyfin is an independent project; rustyfin is not affiliated
with or endorsed by it. Bundled third-party components are listed in
[THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md).
