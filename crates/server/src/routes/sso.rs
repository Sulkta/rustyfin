//! `/sso/*` — the standalone "Sign in with Sulkta" web surface.
//!
//! NOT a Jellyfin port. The flow:
//!
//! 1. `GET /sso/login` — PKCE + state + nonce, redirect to Authentik.
//! 2. `GET /sso/callback` — verify state, exchange code, validate the ID token,
//!    provision/return a local user keyed on (iss, sub), mint a server-side web
//!    session, set the cookie.
//! 3. `GET /sso` — the OIDC-gated "Devices" page: mint / list / revoke the
//!    per-device app-tokens (routes::apptokens) a user pastes into native
//!    clients, so the real Authentik password never lands on a device.
//!
//! All state-changing POSTs (`/sso/tokens`, `…/revoke`, `/sso/logout`) carry a
//! per-session CSRF token; the session cookie is `SameSite=Lax` so a cross-site
//! request can't drive them anyway (CSRF is the defence-in-depth second layer).
//! When SSO isn't configured (`Config::oidc == None`) every route 404s.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::{Form, Json};
use serde::{Deserialize, Serialize};

use crate::db;
use crate::error::AppError;
use crate::models::{jellyfin_datetime, jellyfin_now};
use crate::routes::apptokens;
use crate::sso::{cookies, oidc, OidcClient, SsoError};
use crate::state::AppState;

/// Web-session lifetime (12 hours), shared by the cookie `Max-Age` and the DB
/// `expires_at`.
const SESSION_TTL_SECS: i64 = 12 * 60 * 60;
/// The in-flight login flow cookie is short-lived (10 min) — long enough to enter
/// Authentik credentials, short enough that a stale flow can't linger.
const FLOW_TTL_SECS: i64 = 10 * 60;

/// The OIDC client, or 404 when SSO isn't configured.
fn client(state: &AppState) -> Result<Arc<OidcClient>, AppError> {
    state.oidc.clone().ok_or(AppError::NotFound)
}

/// IdP-unreachable ⇒ 503 (retryable); bad code/token ⇒ 401.
fn map_sso(e: SsoError) -> AppError {
    match e {
        SsoError::Upstream => AppError::ServiceUnavailable("identity provider unavailable".into()),
        SsoError::InvalidToken => AppError::Unauthorized,
    }
}

/// `GET /sso/login` — start a fresh auth-code+PKCE flow.
pub async fn login(State(state): State<AppState>) -> Result<Response, AppError> {
    let client = client(&state)?;
    let flow = cookies::FlowState {
        state: oidc::random_token(32),
        verifier: oidc::random_token(32),
        nonce: oidc::random_token(32),
    };
    let challenge = oidc::pkce_challenge(&flow.verifier);
    let url = client
        .authorize_url(&flow.state, &flow.nonce, &challenge)
        .await
        .map_err(map_sso)?;
    let set_flow = cookies::set(cookies::FLOW_COOKIE, &flow.encode(), FLOW_TTL_SECS);
    Ok(see_other(&url, &[set_flow]))
}

/// `GET /sso/callback?code=&state=` — the IdP redirect target.
#[derive(Debug, Deserialize)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

pub async fn callback(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Result<Response, AppError> {
    let client = client(&state)?;
    let clear_flow = cookies::clear(cookies::FLOW_COOKIE);

    // The IdP can redirect back with an error (user denied consent, etc.). Show a
    // friendly page rather than a raw 400, and drop the flow cookie.
    if let Some(err) = q.error.as_deref() {
        tracing::info!(error = %err, "OIDC callback returned an error");
        return Ok(message_page(
            "Sign-in didn't complete",
            "The sign-in was cancelled or denied.",
            &clear_flow,
        ));
    }

    let flow = cookies::read(&headers, cookies::FLOW_COOKIE)
        .and_then(|raw| cookies::FlowState::decode(&raw))
        .ok_or_else(|| AppError::BadRequest("missing or malformed sso flow".into()))?;
    let code = q
        .code
        .ok_or_else(|| AppError::BadRequest("missing authorization code".into()))?;
    let returned_state = q
        .state
        .ok_or_else(|| AppError::BadRequest("missing state".into()))?;
    // CSRF / flow-binding: the IdP echoes the `state` we set; it must match the
    // one stashed in the (HttpOnly) flow cookie.
    if !oidc::ct_eq(&returned_state, &flow.state) {
        return Err(AppError::Forbidden);
    }

    let tokens = client
        .exchange_code(&code, &flow.verifier)
        .await
        .map_err(map_sso)?;
    let claims = client
        .validate_id_token(&tokens.id_token, &flow.nonce)
        .await
        .map_err(map_sso)?;

    let is_admin = oidc::groups_grant_admin(&claims.groups, client.config().admin_group.as_deref());
    let user = db::provision_or_get_sso_user(
        &state.db,
        &claims.iss,
        &claims.sub,
        claims.preferred_username.as_deref(),
        is_admin,
    )
    .await?;
    if user.is_disabled() {
        // A linked account an admin later disabled doesn't get a session.
        return Err(AppError::Forbidden);
    }

    // Mint a server-side web session; the cookie carries only the opaque value.
    let now = jellyfin_now();
    let _ = db::prune_expired_web_sessions(&state.db, &now).await;
    let cookie_value = oidc::random_token(32);
    let token_hash = db::sha256_hex(&cookie_value);
    let csrf = oidc::random_token(32);
    let expires =
        jellyfin_datetime(chrono::Utc::now() + chrono::Duration::seconds(SESSION_TTL_SECS));
    db::create_web_session(
        &state.db,
        &db::new_id(),
        &token_hash,
        &user.id,
        &csrf,
        &now,
        &expires,
    )
    .await?;

    let set_session = cookies::set(cookies::SESSION_COOKIE, &cookie_value, SESSION_TTL_SECS);
    // Land in the Leptos web client; it reads /sso/api/session to confirm
    // auth and renders the Devices page. The server-rendered /sso page remains as
    // a no-JS fallback reachable directly.
    Ok(see_other("/web/", &[set_session, clear_flow]))
}

/// `GET /sso` — the OIDC-gated Devices page. Redirects to `/sso/login` when there
/// is no live session.
pub async fn devices(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> Result<Response, AppError> {
    client(&state)?; // 404 if SSO disabled
    let (session, user) = match current_session(&state, &headers).await? {
        Some(t) => t,
        None => return Ok(see_other("/sso/login", &[])),
    };
    let tokens = db::list_app_tokens(&state.db, &user.id).await?;
    Ok(html_response(render_devices(
        &user.username,
        &session.csrf,
        &tokens,
        None,
    )))
}

#[derive(Debug, Default, Deserialize)]
pub struct MintForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    name: String,
}

/// `POST /sso/tokens` — mint a new app-token for the signed-in user. The
/// plaintext is shown exactly once, on the page that this returns.
pub async fn mint(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Form(form): Form<MintForm>,
) -> Result<Response, AppError> {
    client(&state)?;
    let (session, user) = current_session(&state, &headers)
        .await?
        .ok_or(AppError::Unauthorized)?;
    require_csrf(&session.csrf, &form.csrf)?;

    let name = form.name.trim();
    if name.is_empty() {
        let tokens = db::list_app_tokens(&state.db, &user.id).await?;
        return Ok(html_response(render_devices(
            &user.username,
            &session.csrf,
            &tokens,
            Some(Banner::Error("Give the device a name.")),
        )));
    }

    let token = apptokens::generate_token();
    db::create_app_token(
        &state.db,
        &db::new_id(),
        &user.id,
        &db::sha256_hex(&token),
        name,
        &jellyfin_now(),
    )
    .await?;

    let tokens = db::list_app_tokens(&state.db, &user.id).await?;
    Ok(html_response(render_devices(
        &user.username,
        &session.csrf,
        &tokens,
        Some(Banner::Created {
            name: name.to_string(),
            token,
            username: user.username.clone(),
        }),
    )))
}

#[derive(Debug, Default, Deserialize)]
pub struct CsrfForm {
    #[serde(default)]
    csrf: String,
}

/// `POST /sso/tokens/{id}/revoke` — revoke one of the signed-in user's tokens.
pub async fn revoke(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<CsrfForm>,
) -> Result<Response, AppError> {
    client(&state)?;
    let (session, user) = current_session(&state, &headers)
        .await?
        .ok_or(AppError::Unauthorized)?;
    require_csrf(&session.csrf, &form.csrf)?;
    // Scoped to the caller, so a foreign/missing id just affects no rows — no 404
    // that would leak which ids exist.
    let _ = db::revoke_app_token(&state.db, &user.id, &id).await?;
    Ok(see_other("/sso", &[]))
}

/// `POST /sso/logout` — destroy the web session and clear the cookie.
pub async fn logout(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Form(form): Form<CsrfForm>,
) -> Result<Response, AppError> {
    client(&state)?;
    if let Some((session, _user)) = current_session(&state, &headers).await? {
        require_csrf(&session.csrf, &form.csrf)?;
        if let Some(value) = cookies::read(&headers, cookies::SESSION_COOKIE) {
            let _ = db::delete_web_session(&state.db, &db::sha256_hex(&value)).await;
        }
    }
    Ok(see_other(
        "/sso/login",
        &[cookies::clear(cookies::SESSION_COOKIE)],
    ))
}

// ── JSON API (consumed by the Leptos web client at /web/) ────────────────────
//
// Same cookie-gated surface as the server-rendered pages above, but JSON so the
// SPA can drive it. State-changing calls (`POST`/`DELETE`) require the
// per-session CSRF token in an `X-CSRF-Token` header — a custom header forces a
// CORS preflight cross-origin, and `/sso/*` is deliberately not under the
// permissive CORS layer, so a cross-site page can neither read the CSRF token
// (SameSite=Lax + no CORS) nor send it. The server-rendered pages remain as a
// no-JS fallback.

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
struct SessionInfo {
    username: String,
    is_admin: bool,
    /// The per-session CSRF token the SPA echoes back in `X-CSRF-Token`.
    csrf: String,
}

/// `GET /sso/api/session` — who am I (+ the CSRF token), or 401.
pub async fn api_session(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    client(&state)?;
    let (session, user) = current_session(&state, &headers)
        .await?
        .ok_or(AppError::Unauthorized)?;
    let body = SessionInfo {
        is_admin: user.is_admin(),
        username: user.username,
        csrf: session.csrf,
    };
    Ok(json_response(Json(body)))
}

/// `GET /sso/api/tokens` — the caller's live app-tokens (no plaintext/hash).
pub async fn api_list_tokens(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    client(&state)?;
    let (_session, user) = current_session(&state, &headers)
        .await?
        .ok_or(AppError::Unauthorized)?;
    let out: Vec<apptokens::AppTokenInfo> = db::list_app_tokens(&state.db, &user.id)
        .await?
        .into_iter()
        .map(|r| apptokens::AppTokenInfo {
            id: r.id,
            name: r.name,
            date_created: r.created_at,
            last_used: r.last_used_at,
        })
        .collect();
    Ok(json_response(Json(out)))
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct ApiMintBody {
    name: String,
}

/// `POST /sso/api/tokens` — mint an app-token; plaintext returned ONCE here.
pub async fn api_mint_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ApiMintBody>,
) -> Result<Response, AppError> {
    client(&state)?;
    let (session, user) = current_session(&state, &headers)
        .await?
        .ok_or(AppError::Unauthorized)?;
    require_csrf_header(&session.csrf, &headers)?;
    let name = body.name.trim();
    if name.is_empty() {
        return Err(AppError::BadRequest("device name is required".into()));
    }
    let id = db::new_id();
    let token = apptokens::generate_token();
    let created_at = jellyfin_now();
    db::create_app_token(
        &state.db,
        &id,
        &user.id,
        &db::sha256_hex(&token),
        name,
        &created_at,
    )
    .await?;
    Ok(json_response(Json(apptokens::CreatedAppToken {
        id,
        name: name.to_string(),
        token,
        date_created: created_at,
    })))
}

/// `DELETE /sso/api/tokens/{id}` — revoke one of the caller's tokens (204; a
/// foreign/missing id affects no rows — no existence leak).
pub async fn api_revoke_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, AppError> {
    client(&state)?;
    let (session, user) = current_session(&state, &headers)
        .await?
        .ok_or(AppError::Unauthorized)?;
    require_csrf_header(&session.csrf, &headers)?;
    let _ = db::revoke_app_token(&state.db, &user.id, &id).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `POST /sso/api/logout` — destroy the web session (204 + clears the cookie).
pub async fn api_logout(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    client(&state)?;
    if let Some((session, _user)) = current_session(&state, &headers).await? {
        require_csrf_header(&session.csrf, &headers)?;
        if let Some(value) = cookies::read(&headers, cookies::SESSION_COOKIE) {
            let _ = db::delete_web_session(&state.db, &db::sha256_hex(&value)).await;
        }
    }
    let mut resp = StatusCode::NO_CONTENT.into_response();
    if let Ok(v) = HeaderValue::from_str(&cookies::clear(cookies::SESSION_COOKIE)) {
        resp.headers_mut().append(header::SET_COOKIE, v);
    }
    Ok(resp)
}

// ── helpers ──────────────────────────────────────────────────────────────────

/// Require the per-session CSRF token in the `X-CSRF-Token` header (else 403).
fn require_csrf_header(session_csrf: &str, headers: &HeaderMap) -> Result<(), AppError> {
    let provided = headers
        .get("X-CSRF-Token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    require_csrf(session_csrf, provided)
}

/// Wrap a JSON body with the `/sso` hardening headers (no-store etc.) — these
/// responses can carry the CSRF token or a one-time token plaintext.
fn json_response<T: IntoResponse>(json: T) -> Response {
    let mut resp = json.into_response();
    harden(&mut resp);
    resp
}

/// Resolve the live web session AND its owner from the request's session cookie.
/// Returns `None` when there's no cookie, the session is expired/unknown, or the
/// owning user is missing or disabled — so a disabled/deleted account can't keep
/// using a still-unexpired cookie for the rest of the session window (the login
/// path's `is_disabled` gate would otherwise only apply at login time).
async fn current_session(
    state: &AppState,
    headers: &axum::http::HeaderMap,
) -> Result<Option<(db::WebSession, db::User)>, AppError> {
    let Some(value) = cookies::read(headers, cookies::SESSION_COOKIE) else {
        return Ok(None);
    };
    let hash = db::sha256_hex(&value);
    let Some(session) = db::find_web_session(&state.db, &hash, &jellyfin_now()).await? else {
        return Ok(None);
    };
    match db::find_user_by_id(&state.db, &session.user_id).await? {
        Some(user) if !user.is_disabled() => Ok(Some((session, user))),
        _ => Ok(None),
    }
}

/// Require a non-empty, constant-time-matching CSRF token; else 403.
fn require_csrf(expected: &str, provided: &str) -> Result<(), AppError> {
    if !provided.is_empty() && oidc::ct_eq(expected, provided) {
        Ok(())
    } else {
        Err(AppError::Forbidden)
    }
}

/// Apply the standard hardening headers for every `/sso/*` response: never cache
/// (the Devices page renders a one-time token plaintext + CSRF token), never
/// frame (clickjacking), and don't leak the URL as a referrer.
fn harden(resp: &mut Response) {
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    // The `/sso` pages are server-rendered HTML with an inline `<style>` and NO
    // script — so a strict CSP with `script-src 'none'` is a clean fit and a
    // backstop behind the existing `html_escape` (even an injected `<script>`
    // can't execute). `style-src 'unsafe-inline'` admits the one inline stylesheet.
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'none'; style-src 'self' 'unsafe-inline'; \
             img-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; \
             form-action 'self'",
        ),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
}

/// Wrap rendered HTML with the `/sso` hardening headers.
fn html_response(html: Html<String>) -> Response {
    let mut resp = html.into_response();
    harden(&mut resp);
    resp
}

/// A `303 See Other` redirect that also sets the given `Set-Cookie` headers.
fn see_other(location: &str, set_cookies: &[String]) -> Response {
    let mut builder = Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(header::LOCATION, location);
    for c in set_cookies {
        if let Ok(v) = HeaderValue::from_str(c) {
            builder = builder.header(header::SET_COOKIE, v);
        }
    }
    let mut resp = builder
        .body(axum::body::Body::empty())
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    harden(&mut resp);
    resp
}

/// A standalone informational page (e.g. cancelled sign-in) that also clears a
/// cookie.
fn message_page(title: &str, body: &str, set_cookie: &str) -> Response {
    let html = page_shell(
        title,
        &format!(
            "<h1>{}</h1><p>{}</p><p><a href=\"/sso/login\">Try again</a></p>",
            html_escape(title),
            html_escape(body)
        ),
    );
    let mut resp = Html(html).into_response();
    if let Ok(v) = HeaderValue::from_str(set_cookie) {
        resp.headers_mut().append(header::SET_COOKIE, v);
    }
    harden(&mut resp);
    resp
}

/// A one-time banner rendered above the Devices form.
enum Banner {
    /// A freshly minted token — its plaintext is shown ONCE here.
    Created {
        name: String,
        token: String,
        username: String,
    },
    /// A validation message (e.g. empty name).
    Error(&'static str),
}

/// Render the Devices page.
fn render_devices(
    username: &str,
    csrf: &str,
    tokens: &[db::AppTokenRow],
    banner: Option<Banner>,
) -> Html<String> {
    let mut body = String::new();
    body.push_str(&format!(
        "<div class=\"bar\"><span>Signed in as <strong>{}</strong></span>\
         <form method=\"post\" action=\"/sso/logout\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
         <button class=\"linkbtn\" type=\"submit\">Sign out</button></form></div>",
        html_escape(username),
        html_escape(csrf),
    ));
    body.push_str("<h1>Devices &amp; API keys</h1>");

    match banner {
        Some(Banner::Created {
            name,
            token,
            username,
        }) => {
            body.push_str(&format!(
                "<div class=\"new\"><p><strong>New token for \"{}\"</strong> — copy it now, \
                 it won't be shown again.</p><code class=\"tok\">{}</code>\
                 <p class=\"hint\">In your media app, sign in with username \
                 <strong>{}</strong> and paste this token as the password.</p></div>",
                html_escape(&name),
                html_escape(&token),
                html_escape(&username),
            ));
        }
        Some(Banner::Error(msg)) => {
            body.push_str(&format!("<div class=\"err\">{}</div>", html_escape(msg)));
        }
        None => {}
    }

    body.push_str(&format!(
        "<form class=\"mint\" method=\"post\" action=\"/sso/tokens\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
         <input type=\"text\" name=\"name\" placeholder=\"Device name (e.g. Living room TV)\" \
         maxlength=\"96\" autocomplete=\"off\">\
         <button type=\"submit\">Create token</button></form>",
        html_escape(csrf),
    ));

    if tokens.is_empty() {
        body.push_str("<p class=\"hint\">No devices yet.</p>");
    } else {
        body.push_str("<table><thead><tr><th>Name</th><th>Created</th><th>Last used</th><th></th></tr></thead><tbody>");
        for t in tokens {
            body.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td>\
                 <td><form method=\"post\" action=\"/sso/tokens/{}/revoke\">\
                 <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
                 <button class=\"danger\" type=\"submit\">Revoke</button></form></td></tr>",
                html_escape(&t.name),
                html_escape(short_date(&t.created_at)),
                html_escape(t.last_used_at.as_deref().map(short_date).unwrap_or("—")),
                html_escape(&t.id),
                html_escape(csrf),
            ));
        }
        body.push_str("</tbody></table>");
    }

    Html(page_shell("Devices — rustyfin", &body))
}

/// Trim an ISO timestamp to its date for display (`2026-06-24T…Z` → `2026-06-24`).
fn short_date(ts: &str) -> &str {
    ts.split('T').next().unwrap_or(ts)
}

/// The HTML document shell + inline styling (no external assets).
fn page_shell(title: &str, body: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <meta name=\"robots\" content=\"noindex\"><title>{}</title><style>{}</style></head>\
         <body><main>{}</main></body></html>",
        html_escape(title),
        STYLE,
        body
    )
}

const STYLE: &str = "\
:root{color-scheme:dark}\
body{margin:0;background:#0c0f14;color:#e6e8eb;font:16px/1.5 system-ui,sans-serif}\
main{max-width:720px;margin:0 auto;padding:32px 20px}\
h1{font-size:1.5rem;margin:.2em 0 .8em}\
.bar{display:flex;justify-content:space-between;align-items:center;color:#9aa4af;font-size:.9rem}\
.linkbtn{background:none;border:none;color:#7fb2ff;cursor:pointer;font:inherit;padding:0}\
.mint{display:flex;gap:8px;margin:16px 0 24px}\
.mint input[type=text]{flex:1;padding:10px;border:1px solid #2a313b;border-radius:8px;background:#11151c;color:inherit}\
button{padding:10px 14px;border:0;border-radius:8px;background:#2563eb;color:#fff;cursor:pointer;font:inherit}\
button.danger{background:#3a1d1d;color:#ffb4b4}\
table{width:100%;border-collapse:collapse;margin-top:8px}\
th,td{text-align:left;padding:8px 6px;border-bottom:1px solid #1c222b;font-size:.92rem}\
th{color:#9aa4af;font-weight:600}\
.hint{color:#9aa4af;font-size:.9rem}\
.new{background:#0f2417;border:1px solid #1f5135;border-radius:10px;padding:14px 16px;margin:8px 0 20px}\
.err{background:#2a1414;border:1px solid #5b2222;border-radius:10px;padding:10px 14px;margin:8px 0}\
code.tok{display:block;word-break:break-all;background:#0a0d12;border:1px solid #2a313b;border-radius:8px;padding:10px;margin:8px 0;color:#7fffbf}\
";

/// HTML-escape user-controlled text before interpolating into the page.
fn html_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#x27;"),
            _ => o.push(c),
        }
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, OidcConfig};
    use crate::sso::oidc::{testkit, OidcMetadata};
    use axum::body::Body;
    use axum::http::Request;
    use axum::routing::{delete, get, post};
    use axum::Router;
    use http_body_util::BodyExt;
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
    use sqlx::SqlitePool;
    use std::sync::Arc;
    use tower::ServiceExt;

    async fn pool() -> SqlitePool {
        let opts = SqliteConnectOptions::new()
            .filename(":memory:")
            .create_if_missing(true)
            .foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            // A single shared connection so the in-memory DB persists across calls.
            .max_connections(1)
            .connect_with(opts)
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        pool
    }

    fn test_oidc_config(token_endpoint_host: &str) -> (OidcConfig, OidcMetadata) {
        let cfg = OidcConfig {
            issuer: testkit::ISS.to_string(),
            client_id: testkit::AUD.to_string(),
            client_secret: "test-secret".to_string(),
            redirect_uri: "https://rfin.sulkta.com/sso/callback".to_string(),
            admin_group: Some("Sulkta Admin".to_string()),
        };
        let meta = OidcMetadata {
            issuer: testkit::ISS.to_string(),
            authorization_endpoint: "https://auth.example.test/application/o/authorize/"
                .to_string(),
            token_endpoint: format!("{token_endpoint_host}/token"),
            jwks_uri: "https://auth.example.test/jwks/".to_string(),
        };
        (cfg, meta)
    }

    async fn state_with_oidc(pool: SqlitePool, client: Option<Arc<OidcClient>>) -> AppState {
        AppState {
            db: pool,
            config: Arc::new(Config::from_env()),
            transcode: Arc::new(crate::transcode::TranscodeManager::new(
                "no-ffmpeg".into(),
                "/tmp/rfin-sso-test".into(),
                1,
            )),
            sessions: Arc::new(crate::session::SessionManager::new()),
            syncplay: {
                let s = Arc::new(crate::session::SessionManager::new());
                Arc::new(crate::syncplay::SyncPlayManager::new(s))
            },
            oidc: client,
            server_id: "srv000000000000000000000000000sso".into(),
            started_at: chrono::Utc::now(),
            scan_lock: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    fn sso_router(state: AppState) -> Router {
        Router::new()
            .route("/sso/login", get(login))
            .route("/sso/callback", get(callback))
            .route("/sso", get(devices))
            .route("/sso/tokens", post(mint))
            .route("/sso/tokens/:id/revoke", post(revoke))
            .route("/sso/logout", post(logout))
            .route("/sso/api/session", get(api_session))
            .route("/sso/api/tokens", get(api_list_tokens).post(api_mint_token))
            .route("/sso/api/tokens/:id", delete(api_revoke_token))
            .route("/sso/api/logout", post(api_logout))
            .with_state(state)
    }

    /// A throwaway HTTP server that returns a fixed token response at `/token`,
    /// standing in for the IdP token endpoint.
    async fn mock_token_server(id_token: String) -> String {
        let app =
            Router::new().route(
                "/token",
                post(move || {
                    let t = id_token.clone();
                    async move {
                        axum::Json(serde_json::json!({ "id_token": t, "token_type": "Bearer" }))
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    fn set_cookie_value(resp: &Response, name: &str) -> Option<String> {
        resp.headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find_map(|c| {
                let c = c.split(';').next()?;
                let (k, v) = c.split_once('=')?;
                (k == name).then(|| v.to_string())
            })
    }

    async fn body_text(resp: Response) -> String {
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    #[tokio::test]
    async fn login_redirects_to_idp_and_sets_flow_cookie() {
        let (cfg, meta) = test_oidc_config("http://unused");
        let client = Arc::new(OidcClient::with_seeded(cfg, meta, testkit::test_jwks()));
        let app = sso_router(state_with_oidc(pool().await, Some(client)).await);

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/sso/login")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let loc = resp
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(loc.starts_with("https://auth.example.test/application/o/authorize/"));
        assert!(loc.contains("code_challenge_method=S256"));
        let flow = set_cookie_value(&resp, cookies::FLOW_COOKIE).unwrap();
        // The flow cookie decodes to state.verifier.nonce.
        assert!(cookies::FlowState::decode(&flow).is_some());
    }

    #[tokio::test]
    async fn sso_routes_404_when_disabled() {
        let app = sso_router(state_with_oidc(pool().await, None).await);
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/sso/login")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn devices_without_session_redirects_to_login() {
        let (cfg, meta) = test_oidc_config("http://unused");
        let client = Arc::new(OidcClient::with_seeded(cfg, meta, testkit::test_jwks()));
        let app = sso_router(state_with_oidc(pool().await, Some(client)).await);
        let resp = app
            .oneshot(Request::builder().uri("/sso").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            resp.headers()
                .get(header::LOCATION)
                .unwrap()
                .to_str()
                .unwrap(),
            "/sso/login"
        );
    }

    #[tokio::test]
    async fn callback_rejects_state_mismatch() {
        let (cfg, meta) = test_oidc_config("http://unused");
        let client = Arc::new(OidcClient::with_seeded(cfg, meta, testkit::test_jwks()));
        let app = sso_router(state_with_oidc(pool().await, Some(client)).await);
        let flow = cookies::FlowState {
            state: "real-state".into(),
            verifier: "v".into(),
            nonce: "n".into(),
        };
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/sso/callback?code=abc&state=attacker-state")
                    .header(
                        header::COOKIE,
                        format!("{}={}", cookies::FLOW_COOKIE, flow.encode()),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    // Full happy-path: craft the flow, sign a matching ID token, run the callback
    // against a mock token endpoint, then drive mint/list/revoke over the cookie
    // session.
    #[tokio::test]
    async fn full_flow_callback_provisions_and_manages_tokens() {
        let st = "the-state-value";
        let nonce = "the-nonce-value";
        let id_token = testkit::sign(
            serde_json::json!({
                "iss": testkit::ISS,
                "sub": "ak-sub-001",
                "aud": testkit::AUD,
                "exp": testkit::now() + 300,
                "iat": testkit::now(),
                "nonce": nonce,
                "preferred_username": "cobb",
                "groups": ["Sulkta Admin"],
            }),
            Some(testkit::KID),
        );
        let host = mock_token_server(id_token).await;
        let (cfg, meta) = test_oidc_config(&host);
        let client = Arc::new(OidcClient::with_seeded(cfg, meta, testkit::test_jwks()));
        let pool = pool().await;
        let app = sso_router(state_with_oidc(pool.clone(), Some(client)).await);

        // 1. Callback → 303 to /sso + a session cookie + a provisioned admin user.
        let flow = cookies::FlowState {
            state: st.into(),
            verifier: "verifier-value".into(),
            nonce: nonce.into(),
        };
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/sso/callback?code=any-code&state={st}"))
                    .header(
                        header::COOKIE,
                        format!("{}={}", cookies::FLOW_COOKIE, flow.encode()),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::SEE_OTHER,
            "callback redirects to the web client"
        );
        assert_eq!(resp.headers().get(header::LOCATION).unwrap(), "/web/");
        let session_cookie = set_cookie_value(&resp, cookies::SESSION_COOKIE).unwrap();
        assert!(!session_cookie.is_empty());

        let user = db::find_user_by_username(&pool, "cobb")
            .await
            .unwrap()
            .unwrap();
        assert!(user.is_admin(), "Sulkta Admin group → admin");
        // The provisioned account has a real (unguessable) password hash, so it
        // can't be logged into with an empty password.
        assert!(user.has_password());

        let cookie_hdr = format!("{}={}", cookies::SESSION_COOKIE, session_cookie);

        // 2. Devices page lists zero tokens. Pull the CSRF from the session row.
        let session =
            db::find_web_session(&pool, &db::sha256_hex(&session_cookie), &jellyfin_now())
                .await
                .unwrap()
                .unwrap();
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sso")
                    .header(header::COOKIE, &cookie_hdr)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let html = body_text(resp).await;
        assert!(html.contains("Signed in as <strong>cobb</strong>"));
        assert!(html.contains("No devices yet."));

        // 3. Mint a token → the plaintext is shown once.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/sso/tokens")
                    .header(header::COOKIE, &cookie_hdr)
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "csrf={}&name=Living+room+TV",
                        session.csrf
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let html = body_text(resp).await;
        assert!(
            html.contains("rfat_"),
            "the minted plaintext token is shown once"
        );
        assert!(html.contains("Living room TV"));

        // 4. The token is now in the list.
        let toks = db::list_app_tokens(&pool, &user.id).await.unwrap();
        assert_eq!(toks.len(), 1);
        let token_id = toks[0].id.clone();

        // 5. A CSRF mismatch is refused.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/sso/tokens/{token_id}/revoke"))
                    .header(header::COOKIE, &cookie_hdr)
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from("csrf=wrong"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "bad CSRF rejected");

        // 6. Revoke with the right CSRF → 303, and the token is gone.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/sso/tokens/{token_id}/revoke"))
                    .header(header::COOKIE, &cookie_hdr)
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!("csrf={}", session.csrf)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert!(db::list_app_tokens(&pool, &user.id)
            .await
            .unwrap()
            .is_empty());

        // 7. Logout destroys the session; the Devices page then bounces to login.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/sso/logout")
                    .header(header::COOKIE, &cookie_hdr)
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!("csrf={}", session.csrf)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert!(
            db::find_web_session(&pool, &db::sha256_hex(&session_cookie), &jellyfin_now())
                .await
                .unwrap()
                .is_none()
        );
    }

    // The JSON surface the Leptos web client drives: cookie-gated, CSRF-via-header
    // on mutations.
    #[tokio::test]
    async fn json_api_session_tokens_and_csrf() {
        let (cfg, meta) = test_oidc_config("http://unused");
        let client = Arc::new(OidcClient::with_seeded(cfg, meta, testkit::test_jwks()));
        let pool = pool().await;
        let app = sso_router(state_with_oidc(pool.clone(), Some(client)).await);

        // Seed a user + a live web session directly (skip the OIDC round-trip).
        let user = db::create_user(&pool, "webuser", db::hash_password("pw"), false)
            .await
            .unwrap();
        let cookie_value = "json-api-cookie-value";
        let csrf = "json-api-csrf-token";
        let expires = jellyfin_datetime(chrono::Utc::now() + chrono::Duration::hours(1));
        db::create_web_session(
            &pool,
            &db::new_id(),
            &db::sha256_hex(cookie_value),
            &user.id,
            csrf,
            &jellyfin_now(),
            &expires,
        )
        .await
        .unwrap();
        let cookie_hdr = format!("{}={}", cookies::SESSION_COOKIE, cookie_value);

        async fn json(resp: Response) -> serde_json::Value {
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            serde_json::from_slice(&bytes).unwrap()
        }

        // No cookie → 401.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sso/api/session")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // With cookie → 200 + username + the CSRF token.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sso/api/session")
                    .header(header::COOKIE, &cookie_hdr)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = json(resp).await;
        assert_eq!(body["Username"], "webuser");
        assert_eq!(body["Csrf"], csrf);
        assert_eq!(body["IsAdmin"], false);

        // Mint WITHOUT the CSRF header → 403.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/sso/api/tokens")
                    .header(header::COOKIE, &cookie_hdr)
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"Name":"My TV"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "mint requires CSRF header"
        );

        // Mint WITH the CSRF header → 200 + a one-time rfat_ token.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/sso/api/tokens")
                    .header(header::COOKIE, &cookie_hdr)
                    .header("content-type", "application/json")
                    .header("X-CSRF-Token", csrf)
                    .body(Body::from(r#"{"Name":"My TV"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = json(resp).await;
        assert!(body["Token"].as_str().unwrap().starts_with("rfat_"));

        // List → exactly one (no plaintext leaks in the list).
        let toks = db::list_app_tokens(&pool, &user.id).await.unwrap();
        assert_eq!(toks.len(), 1);
        let id = toks[0].id.clone();

        // Revoke without CSRF → 403; with CSRF → 204 + gone.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/sso/api/tokens/{id}"))
                    .header(header::COOKIE, &cookie_hdr)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/sso/api/tokens/{id}"))
                    .header(header::COOKIE, &cookie_hdr)
                    .header("X-CSRF-Token", csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        assert!(db::list_app_tokens(&pool, &user.id)
            .await
            .unwrap()
            .is_empty());

        // Logout (CSRF) destroys the session.
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/sso/api/logout")
                    .header(header::COOKIE, &cookie_hdr)
                    .header("X-CSRF-Token", csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        assert!(
            db::find_web_session(&pool, &db::sha256_hex(cookie_value), &jellyfin_now())
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn html_escape_blocks_injection() {
        assert_eq!(
            html_escape("<script>alert('x')</script>&\""),
            "&lt;script&gt;alert(&#x27;x&#x27;)&lt;/script&gt;&amp;&quot;"
        );
    }
}
