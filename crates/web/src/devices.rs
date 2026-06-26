//! The OIDC-gated Devices / API-keys page.
//!
//! This is the *management* surface: it is gated by the SSO session cookie
//! (`__Host-rfin_session`), NOT the media access token. On entry it asks the
//! server who it is (`GET /sso/api/session`): not signed in → a "Sign in with
//! Sulkta" card that sends the browser through the OIDC flow (`/sso/login`);
//! signed in → mint / list / revoke the per-device app-tokens a user pastes into
//! native clients. Every state-changing call carries the per-session CSRF token
//! in an `X-CSRF-Token` header. Leptos escapes text nodes by default, so
//! interpolated values (token names, usernames) are XSS-safe.

use leptos::prelude::*;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize)]
struct SessionResp {
    #[serde(rename = "Username")]
    username: String,
    #[serde(rename = "Csrf")]
    csrf: String,
}

#[derive(Clone, Debug, Deserialize)]
struct TokenInfo {
    #[serde(rename = "Id")]
    id: String,
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "DateCreated")]
    date_created: String,
    #[serde(rename = "LastUsed")]
    last_used: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
struct CreatedResp {
    #[serde(rename = "Token")]
    token: String,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct MintBody {
    name: String,
}

#[derive(Clone)]
enum DevicesAuth {
    Loading,
    Anon,
    Authed(SessionResp),
}

/// The Devices page, with a "back to library" affordance that returns to the
/// media client. `on_back` lets the parent decide where back goes (library if
/// the user has a media session, the media login otherwise).
#[component]
pub fn DevicesPage(on_back: Callback<()>) -> impl IntoView {
    let auth = RwSignal::new(DevicesAuth::Loading);
    // Ask the server who we are on entry.
    wasm_bindgen_futures::spawn_local(async move {
        auth.set(match get_session().await {
            Ok(Some(s)) => DevicesAuth::Authed(s),
            // Treat a fetch error like "not signed in" — the worst case is showing
            // the sign-in card, which re-runs the check after login.
            _ => DevicesAuth::Anon,
        });
    });

    view! {
        <div class="topbar">
            <button class="backbtn" on:click=move |_| on_back.run(())>"\u{2190} Back"</button>
        </div>
        {move || match auth.get() {
            DevicesAuth::Loading => view! {
                <h1>"Devices & API keys"</h1>
                <p class="muted">"Loading\u{2026}"</p>
            }
            .into_any(),
            DevicesAuth::Anon => view! { <SignIn/> }.into_any(),
            DevicesAuth::Authed(session) => view! { <DeviceList session auth/> }.into_any(),
        }}
    }
}

#[component]
fn SignIn() -> impl IntoView {
    view! {
        <h1>"Devices & API keys"</h1>
        <p class="muted">"Sign in to manage your devices and API keys."</p>
        <p><a class="btnlink" href="/sso/login">"Sign in with Sulkta"</a></p>
    }
}

#[component]
fn DeviceList(session: SessionResp, auth: RwSignal<DevicesAuth>) -> impl IntoView {
    let csrf = session.csrf;
    let username = session.username;
    let tokens = RwSignal::new(Vec::<TokenInfo>::new());
    let new_token = RwSignal::new(None::<String>);
    let name = RwSignal::new(String::new());
    let error = RwSignal::new(None::<String>);

    // Initial token list.
    wasm_bindgen_futures::spawn_local(async move {
        if let Ok(list) = get_tokens().await {
            tokens.set(list);
        }
    });

    let mint_csrf = csrf.clone();
    let on_mint = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        let n = name.get().trim().to_string();
        if n.is_empty() {
            error.set(Some("Give the device a name.".to_string()));
            return;
        }
        error.set(None);
        let csrf = mint_csrf.clone();
        wasm_bindgen_futures::spawn_local(async move {
            match mint_token(&csrf, &n).await {
                Ok(token) => {
                    new_token.set(Some(token));
                    name.set(String::new());
                    if let Ok(list) = get_tokens().await {
                        tokens.set(list);
                    }
                }
                Err(e) => error.set(Some(e)),
            }
        });
    };

    let logout_csrf = csrf.clone();
    let on_logout = move |_| {
        let csrf = logout_csrf.clone();
        wasm_bindgen_futures::spawn_local(async move {
            let _ = logout(&csrf).await;
            auth.set(DevicesAuth::Anon);
        });
    };

    let row_csrf = csrf;
    view! {
        <div class="bar">
            <span>"Signed in as " <strong>{username}</strong></span>
            <button class="linkbtn" on:click=on_logout>"Sign out"</button>
        </div>
        <h1>"Devices & API keys"</h1>

        {move || new_token.get().map(|token| view! {
            <div class="new">
                <p><strong>"New token"</strong> " \u{2014} copy it now, it won't be shown again."</p>
                <code class="tok">{token}</code>
                <p class="hint">
                    "In your media app, sign in with your username and paste this token as the password."
                </p>
            </div>
        })}

        {move || error.get().map(|e| view! { <div class="err">{e}</div> })}

        <form class="mint" on:submit=on_mint>
            <input
                type="text"
                placeholder="Device name (e.g. Living room TV)"
                maxlength="96"
                autocomplete="off"
                prop:value=move || name.get()
                on:input=move |ev| name.set(event_target_value(&ev))
            />
            <button type="submit">"Create token"</button>
        </form>

        {move || {
            let list = tokens.get();
            if list.is_empty() {
                view! { <p class="hint">"No devices yet."</p> }.into_any()
            } else {
                let rows = list
                    .into_iter()
                    .map(|t| {
                        let id = t.id.clone();
                        let csrf = row_csrf.clone();
                        let on_revoke = move |_| {
                            let id = id.clone();
                            let csrf = csrf.clone();
                            wasm_bindgen_futures::spawn_local(async move {
                                let _ = revoke_token(&csrf, &id).await;
                                if let Ok(list) = get_tokens().await {
                                    tokens.set(list);
                                }
                            });
                        };
                        let last = t.last_used.map(|d| short_date(&d)).unwrap_or_else(|| "\u{2014}".to_string());
                        view! {
                            <tr>
                                <td>{t.name}</td>
                                <td>{short_date(&t.date_created)}</td>
                                <td>{last}</td>
                                <td><button class="danger" on:click=on_revoke>"Revoke"</button></td>
                            </tr>
                        }
                    })
                    .collect_view();
                view! {
                    <table>
                        <thead>
                            <tr><th>"Name"</th><th>"Created"</th><th>"Last used"</th><th></th></tr>
                        </thead>
                        <tbody>{rows}</tbody>
                    </table>
                }
                .into_any()
            }
        }}
    }
}

/// Date portion of an ISO timestamp (`2026-06-24T\u{2026}Z` -> `2026-06-24`).
fn short_date(ts: &str) -> String {
    ts.split('T').next().unwrap_or(ts).to_string()
}

// -- SSO management API (cookie-gated; the session cookie rides automatically) --

async fn get_session() -> Result<Option<SessionResp>, String> {
    let resp = gloo_net::http::Request::get("/sso/api/session")
        .send()
        .await
        .map_err(|e| e.to_string())?;
    match resp.status() {
        200 => resp
            .json::<SessionResp>()
            .await
            .map(Some)
            .map_err(|e| e.to_string()),
        401 => Ok(None),
        s => Err(format!("HTTP {s}")),
    }
}

async fn get_tokens() -> Result<Vec<TokenInfo>, String> {
    let resp = gloo_net::http::Request::get("/sso/api/tokens")
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if resp.status() != 200 {
        return Err(format!("HTTP {}", resp.status()));
    }
    resp.json::<Vec<TokenInfo>>()
        .await
        .map_err(|e| e.to_string())
}

async fn mint_token(csrf: &str, name: &str) -> Result<String, String> {
    let req = gloo_net::http::Request::post("/sso/api/tokens")
        .header("X-CSRF-Token", csrf)
        .json(&MintBody {
            name: name.to_string(),
        })
        .map_err(|e| e.to_string())?;
    let resp = req.send().await.map_err(|e| e.to_string())?;
    if resp.status() != 200 {
        return Err(format!("Could not create token (HTTP {})", resp.status()));
    }
    resp.json::<CreatedResp>()
        .await
        .map(|c| c.token)
        .map_err(|e| e.to_string())
}

async fn revoke_token(csrf: &str, id: &str) -> Result<(), String> {
    let resp = gloo_net::http::Request::delete(&format!("/sso/api/tokens/{id}"))
        .header("X-CSRF-Token", csrf)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if resp.status() == 204 {
        Ok(())
    } else {
        Err(format!("HTTP {}", resp.status()))
    }
}

async fn logout(csrf: &str) -> Result<(), String> {
    let resp = gloo_net::http::Request::post("/sso/api/logout")
        .header("X-CSRF-Token", csrf)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if resp.status() == 204 {
        Ok(())
    } else {
        Err(format!("HTTP {}", resp.status()))
    }
}
