//! Runtime configuration, loaded from environment variables.

/// Server configuration. All fields have env overrides; secrets (the admin seed
/// password) are read from the environment at runtime, never compiled in. `Debug`
/// is hand-written to redact `admin_password` + `tmdb_api_key` (so a stray
/// `{:?}` / tracing dump of `Config` can't leak them); the set/unset distinction
/// is preserved.
#[derive(Clone)]
pub struct Config {
    /// Address to bind (default `0.0.0.0`).
    pub bind: String,
    /// Port to listen on (default `8096`, Jellyfin's conventional port).
    pub port: u16,
    /// SQLite database path (default `rustyfin.db` in the working dir; the
    /// container sets `/data/rustyfin.db`).
    pub db_path: String,
    /// Human-facing server name reported to clients (default `rustyfin`).
    pub server_name: String,
    /// Version string reported in `System/Info`. We report a Jellyfin-compatible
    /// version so clients enable the right feature set against us.
    pub reported_version: String,
    /// Product name reported to clients. Jellyfin clients gate behavior on this
    /// being `Jellyfin Server`.
    pub product_name: String,
    /// Optional admin username to seed when the user table is empty.
    pub admin_username: Option<String>,
    /// Optional admin password for the seed (read from env at runtime).
    pub admin_password: Option<String>,
    /// `ffprobe` binary used by the library scanner (default `ffprobe`).
    pub ffprobe: String,
    /// `ffmpeg` binary used to spawn transcodes. Default `ffmpeg`; the
    /// container points it at jellyfin-ffmpeg.
    pub ffmpeg: String,
    /// Directory transcode output (HLS segments / progressive files) is written
    /// to (default `transcodes/` next to the DB; the container sets
    /// `/data/transcodes`). Cleaned per-job on stop.
    pub transcode_path: String,
    /// Use NVENC (the RTX 2070) for transcodes. Default on; set
    /// `RUSTYFIN_ENABLE_NVENC=0` to force software libx264/libx265 (e.g. a host
    /// with no GPU).
    pub enable_nvenc: bool,
    /// Hard ceiling on concurrent ffmpeg transcodes (`RUSTYFIN_MAX_TRANSCODES`,
    /// default 8) — the backstop against a client spinning up unbounded NVENC
    /// sessions. Over the cap, new transcode requests get 503. NOTE: this is a
    /// GLOBAL cap, not per-user — one busy client can occupy every slot and 503
    /// the rest. Size it to expected concurrent users; a per-user cap is
    /// deliberately NOT imposed (it would diverge from Jellyfin's single global
    /// throttle). Direct-play is unaffected (no transcode slot).
    pub max_transcodes: usize,
    /// Configured library roots, parsed from `RUSTYFIN_LIBRARIES`.
    pub libraries: Vec<crate::scan::Library>,
    /// TMDB API auth for metadata + artwork — a v4 Read Access Token, sent
    /// as `Authorization: Bearer`. When unset, the library still scans and
    /// browses (structure only); metadata enrichment is skipped cleanly. Never
    /// compiled in; read from the environment at runtime.
    pub tmdb_api_key: Option<String>,
    /// Directory the metadata enricher caches downloaded artwork under (default
    /// `metadata/` next to the DB; the container sets `/data/metadata`).
    pub metadata_path: String,
    /// Directory the Leptos WASM web client (`dist/`) is served from at `/web/`
    /// (`RUSTYFIN_WEB_ROOT`, default `/web` — where the container copies the
    /// built UI). A missing dir just 404s; the server still runs without a UI.
    pub web_root: String,
    /// OIDC SSO ("Sign in with Sulkta") config, from `RUSTYFIN_OIDC_*`. `None`
    /// when not fully configured — the `/sso/*` routes then return 404, so the
    /// media API is unaffected. SSO is purely additive: local accounts and
    /// app-tokens keep working with or without it.
    pub oidc: Option<OidcConfig>,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Show only whether a secret is set, never its value.
        let redact = |o: &Option<String>| o.as_ref().map(|_| "<redacted>");
        f.debug_struct("Config")
            .field("bind", &self.bind)
            .field("port", &self.port)
            .field("db_path", &self.db_path)
            .field("server_name", &self.server_name)
            .field("reported_version", &self.reported_version)
            .field("product_name", &self.product_name)
            .field("admin_username", &self.admin_username)
            .field("admin_password", &redact(&self.admin_password))
            .field("ffprobe", &self.ffprobe)
            .field("ffmpeg", &self.ffmpeg)
            .field("transcode_path", &self.transcode_path)
            .field("enable_nvenc", &self.enable_nvenc)
            .field("max_transcodes", &self.max_transcodes)
            .field("libraries", &self.libraries)
            .field("tmdb_api_key", &redact(&self.tmdb_api_key))
            .field("metadata_path", &self.metadata_path)
            .field("web_root", &self.web_root)
            .field("oidc", &self.oidc)
            .finish()
    }
}

/// OIDC client config for the standalone web-login surface. Built
/// from `RUSTYFIN_OIDC_*` only when the issuer, client id, client secret, and
/// redirect URI are ALL present — a partial config disables SSO rather than
/// half-enabling a broken flow. The `client_secret` is read from the environment
/// at runtime and never compiled in or logged (its `Debug` is redacted).
#[derive(Clone)]
pub struct OidcConfig {
    /// IdP issuer URL (e.g. `https://auth.sulkta.com/application/o/rustyfin/`).
    /// Discovery is fetched from `{issuer}/.well-known/openid-configuration` and
    /// the discovered `issuer` must match this exactly; the ID-token `iss` is then
    /// validated against it.
    pub issuer: String,
    /// OAuth2 client id registered at the IdP.
    pub client_id: String,
    /// OAuth2 client secret (confidential client; sent only server→IdP at the
    /// token endpoint, never to the browser).
    pub client_secret: String,
    /// The exact redirect URI registered at the IdP — sent on both the authorize
    /// request and the token exchange (they must match byte-for-byte).
    pub redirect_uri: String,
    /// IdP group whose members are provisioned as rustyfin admins. `None` ⇒ no
    /// group grants admin (everyone provisions as a regular user).
    pub admin_group: Option<String>,
}

impl std::fmt::Debug for OidcConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcConfig")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .field("redirect_uri", &self.redirect_uri)
            .field("admin_group", &self.admin_group)
            .finish()
    }
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

/// Parse a numeric env var, logging a warning (rather than silently falling back
/// to the default) when the var is set but can't be parsed — a typo'd
/// `RUSTYFIN_PORT=80x6` is otherwise invisible.
fn parse_env<T: std::str::FromStr>(key: &str) -> Option<T> {
    match std::env::var(key) {
        Ok(raw) => match raw.parse() {
            Ok(v) => Some(v),
            Err(_) => {
                tracing::warn!(%key, value = %raw, "ignoring unparseable env var; using default");
                None
            }
        },
        Err(_) => None,
    }
}

impl Config {
    pub fn from_env() -> Self {
        let port = parse_env("RUSTYFIN_PORT").unwrap_or(8096);
        let db_path = env_or("RUSTYFIN_DB_PATH", "rustyfin.db");
        Config {
            bind: env_or("RUSTYFIN_BIND", "0.0.0.0"),
            port,
            db_path: db_path.clone(),
            server_name: env_or("RUSTYFIN_SERVER_NAME", "rustyfin"),
            reported_version: env_or("RUSTYFIN_REPORTED_VERSION", "10.11.11"),
            product_name: env_or("RUSTYFIN_PRODUCT_NAME", "Jellyfin Server"),
            admin_username: std::env::var("RUSTYFIN_ADMIN_USERNAME")
                .ok()
                .filter(|s| !s.is_empty()),
            admin_password: std::env::var("RUSTYFIN_ADMIN_PASSWORD").ok(),
            ffprobe: env_or("RUSTYFIN_FFPROBE", "ffprobe"),
            ffmpeg: env_or("RUSTYFIN_FFMPEG", "ffmpeg"),
            transcode_path: std::env::var("RUSTYFIN_TRANSCODE_PATH")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| default_sibling_path(&db_path, "transcodes")),
            enable_nvenc: std::env::var("RUSTYFIN_ENABLE_NVENC")
                .ok()
                .map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no"))
                .unwrap_or(true),
            max_transcodes: parse_env("RUSTYFIN_MAX_TRANSCODES")
                .filter(|n| *n > 0)
                .unwrap_or(8),
            libraries: parse_libraries(&std::env::var("RUSTYFIN_LIBRARIES").unwrap_or_default()),
            tmdb_api_key: std::env::var("RUSTYFIN_TMDB_API_KEY")
                .ok()
                .filter(|s| !s.trim().is_empty()),
            metadata_path: std::env::var("RUSTYFIN_METADATA_PATH")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| default_metadata_path(&db_path)),
            web_root: std::env::var("RUSTYFIN_WEB_ROOT")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "/web".to_string()),
            oidc: OidcConfig::from_env(),
        }
    }
}

/// Whether an OIDC endpoint URL is transport-safe to use. Production IdPs are
/// HTTPS; plain HTTP is allowed only for loopback (a dev/test mock IdP). A
/// non-secure remote issuer/endpoint would let a network attacker MITM the
/// discovery / JWKS / token-exchange flow.
pub(crate) fn is_secure_oidc_url(url: &str) -> bool {
    let u = url.trim();
    if u.starts_with("https://") {
        return true;
    }
    // Plain http is allowed ONLY for genuine loopback (a dev/test mock IdP). Match
    // the host on a boundary — the char after the loopback literal must be a port
    // (`:`), path (`/`), or end-of-string — so `http://localhost.evil.com` and
    // `http://127.0.0.1.evil.com` do NOT slip through a bare prefix match.
    for host in ["http://localhost", "http://127.0.0.1", "http://[::1]"] {
        if let Some(rest) = u.strip_prefix(host) {
            if rest.is_empty() || rest.starts_with(':') || rest.starts_with('/') {
                return true;
            }
        }
    }
    false
}

impl OidcConfig {
    /// Assemble from `RUSTYFIN_OIDC_*`. Returns `None` (SSO disabled) unless the
    /// issuer, client id, client secret, and redirect are all set and non-empty.
    fn from_env() -> Option<OidcConfig> {
        let req = |key: &str| {
            std::env::var(key)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        let issuer = req("RUSTYFIN_OIDC_ISSUER");
        let client_id = req("RUSTYFIN_OIDC_CLIENT_ID");
        let client_secret = req("RUSTYFIN_OIDC_CLIENT_SECRET");
        let redirect_uri = req("RUSTYFIN_OIDC_REDIRECT");
        match (issuer, client_id, client_secret, redirect_uri) {
            (Some(issuer), Some(client_id), Some(client_secret), Some(redirect_uri)) => {
                if !is_secure_oidc_url(&issuer) {
                    tracing::warn!(
                        %issuer,
                        "RUSTYFIN_OIDC_ISSUER is not https (and not loopback) — SSO disabled"
                    );
                    return None;
                }
                tracing::info!(%issuer, "OIDC SSO enabled (/sso/login)");
                Some(OidcConfig {
                    issuer,
                    client_id,
                    client_secret,
                    redirect_uri,
                    admin_group: req("RUSTYFIN_OIDC_ADMIN_GROUP"),
                })
            }
            (None, None, None, None) => {
                tracing::info!("OIDC SSO not configured (set RUSTYFIN_OIDC_*); /sso/* disabled");
                None
            }
            // Partially set — likely a deploy typo. Disable rather than half-enable.
            _ => {
                tracing::warn!(
                    "RUSTYFIN_OIDC_* is partially set (need ISSUER, CLIENT_ID, \
                     CLIENT_SECRET, REDIRECT) — SSO disabled"
                );
                None
            }
        }
    }
}

/// Default sibling dir of the database file (e.g. `metadata/`, `transcodes/`) so
/// the container's `/data` bind-mount holds the DB and its working dirs together.
fn default_sibling_path(db_path: &str, name: &str) -> String {
    std::path::Path::new(db_path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.join(name))
        .unwrap_or_else(|| std::path::PathBuf::from(name))
        .to_string_lossy()
        .into_owned()
}

fn default_metadata_path(db_path: &str) -> String {
    default_sibling_path(db_path, "metadata")
}

/// Parse the `RUSTYFIN_LIBRARIES` spec: `;`-separated libraries, each
/// `name|kind|path1,path2` (kind = `movies` / `tvshows`). `|` is the field
/// separator so paths keep their slashes; malformed or unknown-kind entries are
/// skipped.
fn parse_libraries(spec: &str) -> Vec<crate::scan::Library> {
    spec.split(';')
        .filter(|s| !s.trim().is_empty())
        .filter_map(|entry| {
            let mut parts = entry.splitn(3, '|');
            let name = parts.next()?.trim().to_string();
            let kind = crate::scan::LibraryKind::parse(parts.next()?)?;
            let paths: Vec<String> = parts
                .next()?
                .split(',')
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty())
                .collect();
            if name.is_empty() || paths.is_empty() {
                return None;
            }
            Some(crate::scan::Library { name, kind, paths })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::LibraryKind;

    #[test]
    fn parses_library_spec() {
        let libs = parse_libraries("Movies|movies|/data/movies;Shows|tvshows|/data/tv,/data/tv2");
        assert_eq!(libs.len(), 2);
        assert_eq!(libs[0].name, "Movies");
        assert_eq!(libs[0].kind, LibraryKind::Movies);
        assert_eq!(libs[0].paths, vec!["/data/movies".to_string()]);
        assert_eq!(libs[1].kind, LibraryKind::TvShows);
        assert_eq!(libs[1].paths.len(), 2);
    }

    #[test]
    fn skips_malformed_and_unknown() {
        assert!(parse_libraries("").is_empty());
        assert!(parse_libraries("nokind").is_empty());
        assert!(parse_libraries("Name|boguskind|/p").is_empty());
        assert!(parse_libraries("Name|movies|").is_empty());
    }

    #[test]
    fn secure_oidc_url_accepts_https_and_real_loopback_only() {
        // https anywhere is fine.
        assert!(is_secure_oidc_url(
            "https://auth.sulkta.com/application/o/rustyfin/"
        ));
        // Genuine loopback over plain http (dev/test mock IdP).
        assert!(is_secure_oidc_url("http://localhost/o"));
        assert!(is_secure_oidc_url("http://localhost:9000/o"));
        assert!(is_secure_oidc_url("http://127.0.0.1:8080"));
        assert!(is_secure_oidc_url("http://[::1]:8080/x"));
        // Plain-http remote is refused.
        assert!(!is_secure_oidc_url("http://auth.sulkta.com/"));
        // The loopback carve-out is a host-boundary match, NOT a bare prefix —
        // a look-alike host must NOT slip through.
        assert!(!is_secure_oidc_url("http://localhost.evil.com/o"));
        assert!(!is_secure_oidc_url("http://127.0.0.1.evil.com/o"));
        assert!(!is_secure_oidc_url("ftp://localhost/o"));
    }
}
