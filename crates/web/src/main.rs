//! rustyfin web client — the media client SPA.
//!
//! A Leptos CSR (WASM) app served at `/web/`. On boot it restores and
//! re-validates any persisted media session; from there it shows a sign-in
//! screen, the media library (browse + drill), or the SSO-gated Devices /
//! API-keys page.
//!
//! Two distinct auth surfaces meet here:
//! - the **media** client (`media.rs`) authenticates with a username + password
//!   (or an app-token) and carries a MediaBrowser access token — this is the
//!   library/playback path;
//! - the **Devices** page (`devices.rs`) is gated by the SSO session cookie and
//!   is where a user mints the app-tokens they paste into native clients.

mod devices;
mod media;

use leptos::prelude::*;
use media::{MediaDetail, MediaItem, Session};
use serde::{Deserialize, Serialize};
use wasm_bindgen::closure::Closure;
use wasm_bindgen::{JsCast, JsValue};

fn main() {
    console_error_panic_hook::set_once();
    leptos::mount::mount_to_body(App);
}

/// Which top-level screen is showing. `Browse`/`Detail` carry the target id so a
/// navigation is just a signal set. The folder path for back/up navigation lives
/// in a separate `crumbs` signal.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
enum View {
    Loading,
    Login,
    Library,
    Browse { parent_id: String, title: String },
    Detail(String),
    Player(String),
    Devices,
}

/// The folder path currently shown by `Browse` — each entry is `(id, title)` of
/// a container we've drilled into. Empty means we're at the library root.
type Crumbs = RwSignal<Vec<(String, String)>>;

/// Serialize the full navigable state (current view + folder crumb stack) into
/// the JSON we stash in each browser history entry, so `popstate` can restore
/// it exactly. Symmetric with the `(View, Vec<(String, String)>)` decode in the
/// `popstate` handler.
fn nav_json(view: &View, crumbs: &[(String, String)]) -> String {
    serde_json::to_string(&(view, crumbs)).unwrap_or_default()
}

#[component]
fn App() -> impl IntoView {
    let session = RwSignal::new(None::<Session>);
    let view = RwSignal::new(View::Loading);
    let crumbs: Crumbs = RwSignal::new(Vec::new());

    // --- Browser history integration ------------------------------------
    // The SPA navigates by flipping `view`/`crumbs`; without this, the browser
    // Back button has no in-app history to pop and exits `/web` entirely. We
    // mirror every nav into a history entry and restore on Back/Forward.
    // `last_state` is the JSON we last synced; it lets the push-effect tell a
    // genuine navigation apart from a `popstate` restore (which sets it first)
    // so a restore is never re-pushed.
    let last_state = StoredValue::new(None::<String>);

    // Back/Forward -> restore the saved (view, crumbs).
    {
        let cb =
            Closure::<dyn FnMut(web_sys::PopStateEvent)>::new(move |e: web_sys::PopStateEvent| {
                if let Some(json) = e.state().as_string() {
                    last_state.set_value(Some(json.clone()));
                    if let Ok((v, c)) = serde_json::from_str::<(View, Vec<(String, String)>)>(&json)
                    {
                        crumbs.set(c);
                        view.set(v);
                    }
                }
                // A null state means we popped past our first entry — let the
                // browser leave `/web` naturally (root-level Back).
            });
        if let Some(w) = web_sys::window() {
            let _ = w.add_event_listener_with_callback("popstate", cb.as_ref().unchecked_ref());
        }
        cb.forget();
    }

    // Any (view, crumbs) change -> sync a history entry. The first real view
    // replaces the base entry; later ones push. Skipped while Loading and when
    // the state is unchanged (the no-op right after a popstate restore).
    Effect::new(move |_| {
        let v = view.get();
        let c = crumbs.get();
        if matches!(v, View::Loading) {
            return;
        }
        let json = nav_json(&v, &c);
        if last_state.get_value().as_deref() == Some(json.as_str()) {
            return;
        }
        let first = last_state.get_value().is_none();
        last_state.set_value(Some(json.clone()));
        if let Some(h) = web_sys::window().and_then(|w| w.history().ok()) {
            let data = JsValue::from_str(&json);
            let _ = if first {
                h.replace_state_with_url(&data, "", Some("/web/"))
            } else {
                h.push_state_with_url(&data, "", Some("/web/"))
            };
        }
    });

    // Boot: restore + re-validate any persisted media session.
    wasm_bindgen_futures::spawn_local(async move {
        match Session::load() {
            Some(s) => match media::validate(&s).await {
                Ok(true) => {
                    session.set(Some(s));
                    view.set(View::Library);
                }
                Ok(false) => {
                    Session::clear();
                    view.set(View::Login);
                }
                // Network hiccup: keep the stored session and show the library. A
                // genuinely-dead token surfaces as a 401 on the first real call
                // rather than bouncing the user to login on a transient blip.
                Err(_) => {
                    session.set(Some(s));
                    view.set(View::Library);
                }
            },
            None => view.set(View::Login),
        }
    });

    // Where "back" from the Devices page returns to.
    let on_back = Callback::new(move |_: ()| {
        view.set(if session.get_untracked().is_some() {
            View::Library
        } else {
            View::Login
        });
    });

    view! {
        <main>
            {move || match view.get() {
                View::Loading => view! {
                    <div class="splash">
                        <div class="brandmark"><span class="dot"></span>"rustyfin"</div>
                        <div class="spinner"></div>
                    </div>
                }
                .into_any(),
                View::Login => view! { <Login session view/> }.into_any(),
                View::Library => view! { <Library session view crumbs/> }.into_any(),
                View::Browse { parent_id, title } => {
                    view! { <Browse session view crumbs parent_id title/> }.into_any()
                }
                View::Detail(id) => view! { <Detail session view crumbs id/> }.into_any(),
                View::Player(id) => view! { <Player session view id/> }.into_any(),
                View::Devices => view! { <devices::DevicesPage on_back/> }.into_any(),
            }}
        </main>
    }
}

/// Show whatever the top of the crumb stack points at — the deepest open folder,
/// or the library root when the stack is empty. Used for back/up navigation.
fn show_current(view: RwSignal<View>, crumbs: Crumbs) {
    match crumbs.get_untracked().last().cloned() {
        Some((parent_id, title)) => view.set(View::Browse { parent_id, title }),
        None => view.set(View::Library),
    }
}

#[component]
fn Login(session: RwSignal<Option<Session>>, view: RwSignal<View>) -> impl IntoView {
    let username = RwSignal::new(String::new());
    let password = RwSignal::new(String::new());
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);

    let on_submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if busy.get() {
            return;
        }
        let u = username.get();
        let p = password.get();
        if u.trim().is_empty() {
            error.set(Some("Enter your username.".to_string()));
            return;
        }
        error.set(None);
        busy.set(true);
        wasm_bindgen_futures::spawn_local(async move {
            match media::authenticate(u.trim(), &p).await {
                Ok(s) => {
                    session.set(Some(s));
                    view.set(View::Library);
                }
                Err(e) => {
                    error.set(Some(e));
                    busy.set(false);
                }
            }
        });
    };

    view! {
        <div class="auth">
            <div class="auth-card">
                <div class="brandmark"><span class="dot"></span>"rustyfin"</div>
                <p class="muted">"Sign in to your media library."</p>
                {move || error.get().map(|e| view! { <div class="err">{e}</div> })}
                <form on:submit=on_submit>
                    <input
                        class="field"
                        type="text"
                        placeholder="Username"
                        autocomplete="username"
                        prop:value=move || username.get()
                        on:input=move |ev| username.set(event_target_value(&ev))
                    />
                    <input
                        class="field"
                        type="password"
                        placeholder="Password"
                        autocomplete="current-password"
                        prop:value=move || password.get()
                        on:input=move |ev| password.set(event_target_value(&ev))
                    />
                    <button class="full" type="submit" prop:disabled=move || busy.get()>
                        {move || if busy.get() { "Signing in\u{2026}" } else { "Sign in" }}
                    </button>
                </form>
                <p class="linkrow">
                    <button class="linkbtn" on:click=move |_| view.set(View::Devices)>
                        "Manage devices & API keys \u{2192}"
                    </button>
                </p>
            </div>
        </div>
    }
}

/// Top bar shown on every signed-in view: brand (-> library home), a link to the
/// Devices page, the username, and sign out.
#[component]
fn Header(
    session: RwSignal<Option<Session>>,
    view: RwSignal<View>,
    crumbs: Crumbs,
) -> impl IntoView {
    let username = session
        .get_untracked()
        .map(|s| s.username)
        .unwrap_or_default();

    let on_home = move |_| {
        crumbs.set(Vec::new());
        view.set(View::Library);
    };
    let on_logout = move |_| {
        Session::clear();
        session.set(None);
        crumbs.set(Vec::new());
        view.set(View::Login);
    };
    let on_devices = move |_| view.set(View::Devices);

    view! {
        <div class="bar">
            <button class="brand" on:click=on_home><span class="dot"></span>"rustyfin"</button>
            <span class="navactions">
                <button class="linkbtn" on:click=on_devices>"Devices"</button>
                <span class="sep">"\u{00b7}"</span>
                <strong>{username}</strong>
                <button class="linkbtn" on:click=on_logout>"Sign out"</button>
            </span>
        </div>
    }
}

/// TMDB attribution. Required wherever artwork/metadata is shown, per the TMDB
/// API terms. The official TMDB logo SVG should be vendored into the static
/// assets; the attribution statement and link below are the required notice.
#[component]
fn Tmdb() -> impl IntoView {
    view! {
        <footer class="attrib">
            "This product uses the "
            <a href="https://www.themoviedb.org/" target="_blank" rel="noopener noreferrer">
                "TMDB"
            </a>
            " API but is not endorsed or certified by TMDB."
        </footer>
    }
}

/// Render a browse result as a poster grid. `on_open` is invoked with the
/// clicked item so the caller decides whether to drill (folder) or open a detail
/// (leaf).
fn render_grid<F>(state: Option<Result<Vec<MediaItem>, String>>, on_open: F) -> AnyView
where
    F: Fn(MediaItem) + Clone + 'static,
{
    match state {
        None => {
            // Skeleton grid while the fetch is in flight — shimmer placeholders
            // instead of a bare "Loading…" line.
            let cards = (0..12)
                .map(|_| {
                    view! {
                        <div class="card">
                            <div class="poster-wrap sk"></div>
                            <div class="sk sk-line"></div>
                        </div>
                    }
                })
                .collect_view();
            view! { <div class="grid">{cards}</div> }.into_any()
        }
        Some(Err(e)) => view! { <div class="err">{e}</div> }.into_any(),
        Some(Ok(items)) if items.is_empty() => {
            view! { <p class="hint">"Nothing here yet."</p> }.into_any()
        }
        Some(Ok(items)) => {
            let cards = items
                .into_iter()
                .map(|item| {
                    let on_open = on_open.clone();
                    let clicked = item.clone();
                    let label = item.display_name();
                    let poster = match item.poster_url(480) {
                        Some(url) => view! {
                            <div class="poster-wrap">
                                <img class="poster" src=url loading="lazy" alt=label.clone()/>
                            </div>
                        }
                        .into_any(),
                        None => {
                            view! { <div class="poster-wrap ph">{label.clone()}</div> }.into_any()
                        }
                    };
                    let sub = item.subtitle();
                    view! {
                        <div class="card" on:click=move |_| on_open(clicked.clone())>
                            {poster}
                            <div class="label">{label}</div>
                            <div class="sub">{sub}</div>
                        </div>
                    }
                })
                .collect_view();
            view! { <div class="grid">{cards}</div> }.into_any()
        }
    }
}

/// Home/landing. Rather than show the bare library FOLDER tiles (which have no
/// artwork), render each library as a titled section of its actual items so the
/// front page is cover-art-forward. The section header drills into the full
/// library; a card opens a detail (leaf) or drills into a series (folder).
#[component]
fn Library(
    session: RwSignal<Option<Session>>,
    view: RwSignal<View>,
    crumbs: Crumbs,
) -> impl IntoView {
    // (library view, its items) per user view.
    let sections = RwSignal::new(None::<Result<Vec<(MediaItem, Vec<MediaItem>)>, String>>);
    wasm_bindgen_futures::spawn_local(async move {
        if let Some(s) = session.get_untracked() {
            match media::get_user_views(&s).await {
                Err(e) => sections.set(Some(Err(e))),
                Ok(views) => {
                    let mut out = Vec::with_capacity(views.len());
                    for v in views {
                        let items = media::get_items(&s, &v.id).await.unwrap_or_default();
                        out.push((v, items));
                    }
                    sections.set(Some(Ok(out)));
                }
            }
        }
    });

    view! {
        <Header session view crumbs/>
        <h1>"Your library"</h1>
        {move || match sections.get() {
            None => render_grid(None, |_: MediaItem| {}),
            Some(Err(e)) => view! { <div class="err">{e}</div> }.into_any(),
            Some(Ok(secs)) if secs.iter().all(|(_, i)| i.is_empty()) => {
                view! { <p class="hint">"Nothing here yet."</p> }.into_any()
            }
            Some(Ok(secs)) => {
                let blocks = secs
                    .into_iter()
                    .filter(|(_, items)| !items.is_empty())
                    .map(|(lib, items)| {
                        let head_id = lib.id.clone();
                        let head_title = lib.display_name();
                        let label = lib.display_name();
                        let shown: Vec<MediaItem> = items.into_iter().take(18).collect();
                        let on_open = move |item: MediaItem| {
                            if item.is_folder {
                                let name = item.display_name();
                                crumbs.set(vec![(item.id.clone(), name.clone())]);
                                view.set(View::Browse { parent_id: item.id, title: name });
                            } else {
                                view.set(View::Detail(item.id));
                            }
                        };
                        view! {
                            <section class="lib-section">
                                <button
                                    class="section-head"
                                    on:click=move |_| {
                                        crumbs.set(vec![(head_id.clone(), head_title.clone())]);
                                        view.set(View::Browse {
                                            parent_id: head_id.clone(),
                                            title: head_title.clone(),
                                        });
                                    }
                                >
                                    {label} " \u{2192}"
                                </button>
                                {render_grid(Some(Ok(shown)), on_open)}
                            </section>
                        }
                    })
                    .collect_view();
                view! { {blocks} }.into_any()
            }
        }}
        <Tmdb/>
    }
}

/// Render a season's children as an episode LIST (16:9 still + "N · Title"),
/// the Jellyfin episode-list shape, instead of poster cards.
fn render_episode_list<F>(items: Vec<MediaItem>, on_open: F) -> AnyView
where
    F: Fn(MediaItem) + Clone + 'static,
{
    let rows = items
        .into_iter()
        .map(|ep| {
            let on_open = on_open.clone();
            let clicked = ep.clone();
            let title = ep.display_name();
            let num = ep.index_number.map(|n| n.to_string()).unwrap_or_default();
            let still = match ep.poster_url(240) {
                Some(url) => {
                    view! { <img class="ep-still" src=url loading="lazy" alt=""/> }.into_any()
                }
                None => view! { <div class="ep-still ph"></div> }.into_any(),
            };
            view! {
                <button class="ep-row" on:click=move |_| on_open(clicked.clone())>
                    <div class="ep-still-wrap">{still}<span class="ep-play">"\u{25b6}"</span></div>
                    <div class="ep-info">
                        <span class="ep-num">{num}</span>
                        <span class="ep-name">{title}</span>
                    </div>
                </button>
            }
        })
        .collect_view();
    view! { <div class="ep-list">{rows}</div> }.into_any()
}

#[component]
fn Browse(
    session: RwSignal<Option<Session>>,
    view: RwSignal<View>,
    crumbs: Crumbs,
    parent_id: String,
    title: String,
) -> impl IntoView {
    let items = RwSignal::new(None::<Result<Vec<MediaItem>, String>>);
    let pid = parent_id.clone();
    wasm_bindgen_futures::spawn_local(async move {
        if let Some(s) = session.get_untracked() {
            items.set(Some(media::get_items(&s, &pid).await));
        }
    });

    let on_back = move |_| {
        crumbs.update(|c| {
            c.pop();
        });
        show_current(view, crumbs);
    };

    let open = move |item: MediaItem| {
        if item.is_folder {
            let crumb = (item.id.clone(), item.display_name());
            crumbs.update(|c| c.push(crumb.clone()));
            view.set(View::Browse {
                parent_id: crumb.0,
                title: crumb.1,
            });
        } else {
            view.set(View::Detail(item.id.clone()));
        }
    };

    view! {
        <Header session view crumbs/>
        <div class="crumbs">
            <button class="linkbtn" on:click=on_back>"\u{2190} Back"</button>
        </div>
        <h1>{title}</h1>
        {move || match items.get() {
            None => render_grid(None, |_: MediaItem| {}),
            Some(Err(e)) => view! { <div class="err">{e}</div> }.into_any(),
            // A season's children are episodes -> list view, not poster cards.
            Some(Ok(its)) if its.iter().any(|i| i.item_type == "Episode") => {
                render_episode_list(its, open)
            }
            Some(Ok(its)) => render_grid(Some(Ok(its)), open),
        }}
        <Tmdb/>
    }
}

#[component]
fn Detail(
    session: RwSignal<Option<Session>>,
    view: RwSignal<View>,
    crumbs: Crumbs,
    id: String,
) -> impl IntoView {
    let detail = RwSignal::new(None::<Result<MediaDetail, String>>);
    let fetch_id = id.clone();
    wasm_bindgen_futures::spawn_local(async move {
        if let Some(s) = session.get_untracked() {
            detail.set(Some(media::get_item(&s, &fetch_id).await));
        }
    });

    let on_back = move |_| show_current(view, crumbs);
    let play_id = id;

    view! {
        <Header session view crumbs/>
        <div class="crumbs">
            <button class="linkbtn" on:click=on_back>"\u{2190} Back"</button>
        </div>
        {move || match detail.get() {
            None => view! { <p class="muted">"Loading\u{2026}"</p> }.into_any(),
            Some(Err(e)) => view! { <div class="err">{e}</div> }.into_any(),
            Some(Ok(d)) => render_detail(d, view, play_id.clone()),
        }}
        <Tmdb/>
    }
}

/// Render a single item's detail: backdrop, poster, title + metadata line,
/// genres, a Play button, the overview, and the cast.
fn render_detail(d: MediaDetail, view: RwSignal<View>, play_id: String) -> AnyView {
    let title = d.display_name();
    let meta = d.meta_line();

    let backdrop = d
        .backdrop_url()
        .map(|url| view! { <img class="hero-bg" src=url alt=""/> });

    let poster = match d.poster_url(480) {
        Some(url) => {
            view! { <div class="poster-wrap"><img class="poster" src=url alt=title.clone()/></div> }
                .into_any()
        }
        None => view! { <div class="poster-wrap ph">{title.clone()}</div> }.into_any(),
    };

    let genres = (!d.genres.is_empty()).then(|| {
        let chips = d
            .genres
            .iter()
            .map(|g| view! { <span class="chip">{g.clone()}</span> })
            .collect_view();
        view! { <div class="genres">{chips}</div> }
    });

    let overview = d
        .overview
        .clone()
        .filter(|o| !o.is_empty())
        .map(|o| view! { <p class="overview">{o}</p> });

    let cast = {
        let actors: Vec<_> = d
            .people
            .iter()
            .filter(|p| p.person_type == "Actor" && !p.name.is_empty())
            .take(12)
            .cloned()
            .collect();
        (!actors.is_empty()).then(|| {
            let people = actors
                .into_iter()
                .map(|p| {
                    let role =
                        (!p.role.is_empty()).then(|| view! { <div class="role">{p.role}</div> });
                    view! { <div class="person"><div>{p.name}</div>{role}</div> }
                })
                .collect_view();
            view! { <h2>"Cast"</h2><div class="cast">{people}</div> }
        })
    };

    view! {
        <div class="detail">
            <section class="hero">
                {backdrop}
                <div class="hero-scrim"></div>
                <div class="hero-body">
                    {poster}
                    <div class="detail-info">
                        <h1>{title}</h1>
                        <p class="meta">{meta}</p>
                        {genres}
                        <button
                            class="play"
                            on:click=move |_| view.set(View::Player(play_id.clone()))
                        >
                            "\u{25b6} Play"
                        </button>
                    </div>
                </div>
            </section>
            // Overview + cast live BELOW the hero so a long synopsis can never push
            // the poster / Play button off-screen (the hero stays a fixed-ish band).
            {overview}
            {cast}
        </div>
    }
    .into_any()
}

/// Call a `window.<name>(video, arg)` shim function (used for `rfinAttachHls`).
fn call_shim1(name: &str, video: &web_sys::HtmlVideoElement, arg: &str) {
    if let Some(win) = web_sys::window() {
        if let Ok(func) = js_sys::Reflect::get(&win, &JsValue::from_str(name)) {
            if let Ok(func) = func.dyn_into::<js_sys::Function>() {
                let _ = func.call2(&JsValue::NULL, video.as_ref(), &JsValue::from_str(arg));
            }
        }
    }
}

/// Call a `window.<name>(video)` shim function (used for `rfinDetachHls`).
fn call_shim0(name: &str, video: &web_sys::HtmlVideoElement) {
    if let Some(win) = web_sys::window() {
        if let Ok(func) = js_sys::Reflect::get(&win, &JsValue::from_str(name)) {
            if let Ok(func) = func.dyn_into::<js_sys::Function>() {
                let _ = func.call1(&JsValue::NULL, video.as_ref());
            }
        }
    }
}

/// `currentTime` (seconds) -> .NET position ticks (1s = 10,000,000 ticks).
fn ticks_of(video: &web_sys::HtmlVideoElement) -> i64 {
    let secs = video.current_time();
    if secs.is_finite() && secs >= 0.0 {
        (secs * 10_000_000.0) as i64
    } else {
        0
    }
}

#[derive(Clone)]
enum PlayState {
    Loading,
    Error(String),
    Ready(media::Playback),
}

#[component]
fn Player(session: RwSignal<Option<Session>>, view: RwSignal<View>, id: String) -> impl IntoView {
    let video_ref = NodeRef::<leptos::html::Video>::new();
    let state = RwSignal::new(PlayState::Loading);
    // Attach exactly once; the periodic progress reporter cancels on drop.
    let attached = StoredValue::new(false);
    // `Interval` holds a non-Send JS closure, so it needs local (non-sync) storage.
    let interval = StoredValue::new_local(None::<gloo_timers::callback::Interval>);

    // PlaybackInfo handshake -> resolved URL (direct-play or transcode HLS).
    let fetch_id = id.clone();
    wasm_bindgen_futures::spawn_local(async move {
        if let Some(s) = session.get_untracked() {
            state.set(match media::post_playback_info(&s, &fetch_id).await {
                Ok(pb) => PlayState::Ready(pb),
                Err(e) => PlayState::Error(e),
            });
        }
    });

    // Once both the source is resolved and the <video> is in the DOM, attach the
    // source (native for direct-play, hls.js for HLS), start playback, and begin
    // reporting playstate. Guarded so it runs only once.
    Effect::new(move |_| {
        let PlayState::Ready(pb) = state.get() else {
            return;
        };
        let Some(video) = video_ref.get() else {
            return;
        };
        if attached.get_value() {
            return;
        }
        attached.set_value(true);

        if pb.is_hls {
            call_shim1("rfinAttachHls", &video, &pb.url);
        } else {
            video.set_src(&pb.url);
        }
        // Best-effort autoplay; the element has `controls`, so a blocked autoplay
        // just leaves the user to press play.
        let _ = video.play();

        if let Some(s) = session.get_untracked() {
            media::report_playstate(&s, &pb, 0, false, media::Report::Start);
        }

        let v = video.clone();
        let pb_iv = pb.clone();
        let iv = gloo_timers::callback::Interval::new(10_000, move || {
            if let Some(s) = session.get_untracked() {
                media::report_playstate(
                    &s,
                    &pb_iv,
                    ticks_of(&v),
                    v.paused(),
                    media::Report::Progress,
                );
            }
        });
        interval.set_value(Some(iv));
    });

    // Leaving the player: cancel the reporter, report Stopped with the final
    // position, tear down hls.js, and pause the element. Only report Stopped if
    // we actually attached (sent a Start) — leaving in the gap between the source
    // resolving and the attach must not emit a Stop with no matching Start.
    on_cleanup(move || {
        interval.set_value(None);
        if !attached.get_value() {
            return;
        }
        if let Some(video) = video_ref.get_untracked() {
            if let (PlayState::Ready(pb), Some(s)) =
                (state.get_untracked(), session.get_untracked())
            {
                media::report_playstate(&s, &pb, ticks_of(&video), false, media::Report::Stop);
                if pb.is_hls {
                    call_shim0("rfinDetachHls", &video);
                }
            }
            let _ = video.pause();
        }
    });

    let on_back = move |_| view.set(View::Detail(id.clone()));

    view! {
        <div class="crumbs">
            <button class="linkbtn" on:click=on_back>"\u{2190} Back to details"</button>
        </div>
        {move || {
            if let PlayState::Error(e) = state.get() {
                Some(view! { <div class="err">{e}</div> })
            } else {
                None
            }
        }}
        <video node_ref=video_ref class="player" controls=true autoplay=true playsinline=true></video>
    }
}
