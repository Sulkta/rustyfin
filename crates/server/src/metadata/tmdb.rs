//! Minimal TMDB v3 HTTP client for the metadata enricher.
//!
//! TMDB is not part of Jellyfin core (it ships as a plugin); we write our own
//! small client. Scope is minimal: movie + TV lookup, details with credits
//! and image paths, and the artwork download base. No write endpoints.
//!
//! TMDB API ToS notes (verified 2026-06-22): the free license is *non-commercial*
//! — "commercial" means deriving revenue (paid app, ads, selling, LLM training),
//! NOT whether the code is open source. Our deployment is a private household
//! server (no revenue) → register the key as Personal/non-commercial. The key is
//! env-only (`RUSTYFIN_TMDB_API_KEY`), never baked in, so each self-hoster brings
//! their own (respects ToS §1.E no-transfer). Two standing obligations: the UI
//! must show the TMDB attribution notice + logo; never feed TMDB content
//! into an LLM/training set (§2).
//!
//! Auth is a TMDB **v4 Read Access Token** sent as `Authorization: Bearer …`
//! (works against the v3 endpoints we call). The token lives ONLY inside the
//! client's default header, marked sensitive so reqwest won't log it, and never
//! rides in a URL. `.without_url()` scrubbing on every send stays as defense for
//! the image-CDN paths (and any future query-credential).

use serde::Deserialize;

/// Default TMDB v3 API base. Overridable (the test mock points it elsewhere).
const DEFAULT_API_BASE: &str = "https://api.themoviedb.org/3";
/// TMDB artwork CDN base; `original` is the full-size bucket (we resize on
/// serve). Documented-stable for years, so we skip the `/configuration` probe.
const DEFAULT_IMAGE_BASE: &str = "https://image.tmdb.org/t/p/original";

/// A unified, provider-agnostic metadata result mapped from a TMDB movie or TV
/// detail response — what the enricher writes into the DB.
#[derive(Debug, Clone, Default)]
pub struct Details {
    pub tmdb_id: String,
    pub imdb_id: Option<String>,
    pub tvdb_id: Option<String>,
    pub title: Option<String>,
    pub original_title: Option<String>,
    pub overview: Option<String>,
    /// RFC3339 (Jellyfin shape: `YYYY-MM-DDT00:00:00.0000000Z`).
    pub premiere_date: Option<String>,
    pub production_year: Option<i32>,
    pub community_rating: Option<f64>,
    pub official_rating: Option<String>,
    pub genres: Vec<String>,
    pub studios: Vec<String>,
    /// TMDB-relative image paths (e.g. `/abc.jpg`); turn into URLs via `image_url`.
    pub poster_path: Option<String>,
    pub backdrop_path: Option<String>,
    pub logo_path: Option<String>,
    pub people: Vec<Person>,
}

/// One cast/crew member. (Person profile *images* are a deferred follow-up — it
/// needs people to be servable items, so we ship cast as name/role/type only.)
#[derive(Debug, Clone)]
pub struct Person {
    pub name: String,
    pub role: String,
    /// "Actor" / "Director" / "Writer" / "Producer".
    pub person_type: String,
}

/// One episode's metadata for a (series, season, episode) tuple.
#[derive(Debug, Clone, Default)]
pub struct EpisodeMeta {
    pub episode_number: i32,
    pub tmdb_id: Option<i64>,
    pub name: Option<String>,
    pub overview: Option<String>,
    pub air_date: Option<String>,
    pub community_rating: Option<f64>,
    pub still_path: Option<String>,
}

pub struct Tmdb {
    client: reqwest::Client,
    api_base: String,
    image_base: String,
}

impl Tmdb {
    pub fn new(token: String) -> Self {
        Tmdb::with_bases(token, DEFAULT_API_BASE.into(), DEFAULT_IMAGE_BASE.into())
    }

    pub fn with_bases(token: String, api_base: String, image_base: String) -> Self {
        // The bearer token lives only in the client's default header, marked
        // sensitive so reqwest never logs it (and it's out of every URL).
        let mut headers = reqwest::header::HeaderMap::new();
        if !token.trim().is_empty() {
            if let Ok(mut v) = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}")) {
                v.set_sensitive(true);
                headers.insert(reqwest::header::AUTHORIZATION, v);
            }
        }
        let client = reqwest::Client::builder()
            .user_agent("rustyfin/0.1 (+https://git.sulkta.com/Sulkta-Coop/rustyfin)")
            .timeout(std::time::Duration::from_secs(20))
            .default_headers(headers)
            // SSRF defense-in-depth (L1): the artwork downloader shares this
            // client and would otherwise follow reqwest's default of up to 10
            // redirects with no internal-IP guard, so a redirect could aim a
            // fetch at an internal host. TMDB's API + `image.tmdb.org` CDN serve
            // directly; a couple of hops is ample headroom without leaving the
            // door open to a long redirect chain into the LAN.
            .redirect(reqwest::redirect::Policy::limited(2))
            .build()
            .unwrap_or_default();
        Tmdb {
            client,
            api_base: api_base.trim_end_matches('/').to_string(),
            image_base: image_base.trim_end_matches('/').to_string(),
        }
    }

    /// Absolute artwork URL for a TMDB-relative image path.
    pub fn image_url(&self, path: &str) -> String {
        format!("{}{}", self.image_base, path)
    }

    /// The configured CDN base (used by the downloader to fetch person images).
    pub fn raw_client(&self) -> &reqwest::Client {
        &self.client
    }

    async fn get_json<T: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        query: &[(&str, &str)],
    ) -> anyhow::Result<T> {
        let url = format!("{}{}", self.api_base, path);
        // Auth is the Bearer default header on the client; only the per-request
        // query params (if any) are added here.
        let mut req = self.client.get(&url);
        if !query.is_empty() {
            req = req.query(query);
        }
        let resp = req.send().await.map_err(scrub)?;
        let resp = resp.error_for_status().map_err(scrub)?;
        let body = resp.json::<T>().await.map_err(scrub)?;
        Ok(body)
    }

    /// Search movies, returning the best (most popular) match's TMDB id.
    pub async fn search_movie(
        &self,
        title: &str,
        year: Option<i32>,
    ) -> anyhow::Result<Option<i64>> {
        let mut q: Vec<(&str, &str)> = vec![("query", title), ("include_adult", "false")];
        let year_s = year.map(|y| y.to_string());
        if let Some(y) = &year_s {
            q.push(("year", y));
        }
        let r: SearchResults<Hit> = self.get_json("/search/movie", &q).await?;
        Ok(best_hit(r.results, title))
    }

    /// Search TV series, returning the best match's TMDB id.
    pub async fn search_tv(&self, title: &str, year: Option<i32>) -> anyhow::Result<Option<i64>> {
        let mut q: Vec<(&str, &str)> = vec![("query", title), ("include_adult", "false")];
        let year_s = year.map(|y| y.to_string());
        if let Some(y) = &year_s {
            q.push(("first_air_date_year", y));
        }
        let r: SearchResults<Hit> = self.get_json("/search/tv", &q).await?;
        Ok(best_hit(r.results, title))
    }

    /// Full movie details (credits + images + external ids + US certification).
    pub async fn movie_details(&self, id: i64) -> anyhow::Result<Details> {
        let raw: MovieDetail = self
            .get_json(
                &format!("/movie/{id}"),
                &[
                    (
                        "append_to_response",
                        "credits,images,external_ids,release_dates",
                    ),
                    ("include_image_language", "en,null"),
                ],
            )
            .await?;
        Ok(raw.into_details())
    }

    /// Full TV details (credits + images + external ids + content ratings).
    pub async fn tv_details(&self, id: i64) -> anyhow::Result<Details> {
        let raw: TvDetail = self
            .get_json(
                &format!("/tv/{id}"),
                &[
                    (
                        "append_to_response",
                        "credits,images,external_ids,content_ratings",
                    ),
                    ("include_image_language", "en,null"),
                ],
            )
            .await?;
        Ok(raw.into_details())
    }

    /// Episodes of one TV season (names/overviews/stills), keyed by episode number.
    pub async fn season_episodes(
        &self,
        series_tmdb_id: i64,
        season_number: i32,
    ) -> anyhow::Result<Vec<EpisodeMeta>> {
        let raw: SeasonDetail = self
            .get_json(&format!("/tv/{series_tmdb_id}/season/{season_number}"), &[])
            .await?;
        Ok(raw
            .episodes
            .into_iter()
            .map(|e| EpisodeMeta {
                episode_number: e.episode_number,
                tmdb_id: (e.id > 0).then_some(e.id),
                name: non_empty(e.name),
                overview: non_empty(e.overview),
                air_date: e.air_date.and_then(non_empty).map(to_jellyfin_date),
                community_rating: positive(e.vote_average),
                still_path: e.still_path,
            })
            .collect())
    }
}

/// Scrub a `reqwest::Error` of its embedded URL (which carries `?api_key=`)
/// before it reaches any log or error chain.
fn scrub(e: reqwest::Error) -> anyhow::Error {
    anyhow::anyhow!("tmdb request failed: {}", e.without_url())
}

/// Pick the best search hit for `query`: prefer a case-insensitive exact title
/// match (so short common titles like "Up"/"It"/"Cars" don't resolve to a more
/// *popular* unrelated film), and use popularity only as the tiebreak among the
/// preferred set. The year was already constrained server-side via the query.
fn best_hit(results: Vec<Hit>, query: &str) -> Option<i64> {
    let q = query.trim().to_lowercase();
    let has_exact = results
        .iter()
        .any(|h| h.label().map(|l| l.to_lowercase() == q).unwrap_or(false));
    results
        .into_iter()
        .filter(|h| !has_exact || h.label().map(|l| l.to_lowercase() == q).unwrap_or(false))
        .max_by(|a, b| {
            a.popularity
                .partial_cmp(&b.popularity)
                .unwrap_or(std::cmp::Ordering::Equal)
        })
        .map(|h| h.id)
}

fn non_empty(s: String) -> Option<String> {
    let t = s.trim();
    (!t.is_empty()).then(|| t.to_string())
}

fn positive(v: f64) -> Option<f64> {
    (v > 0.0).then_some(v)
}

/// TMDB dates are `YYYY-MM-DD`; Jellyfin emits `YYYY-MM-DDT00:00:00.0000000Z`.
fn to_jellyfin_date(d: String) -> String {
    if d.len() == 10 && d.as_bytes()[4] == b'-' {
        format!("{d}T00:00:00.0000000Z")
    } else {
        d
    }
}

fn year_of(date: &Option<String>) -> Option<i32> {
    date.as_ref()
        .and_then(|d| d.get(0..4))
        .and_then(|y| y.parse().ok())
        .filter(|y| *y > 1800)
}

// ── TMDB wire structs (only the fields we consume) ──────────────────────────

#[derive(Debug, Deserialize)]
struct SearchResults<T> {
    #[serde(default = "Vec::new")]
    results: Vec<T>,
}

#[derive(Debug, Deserialize)]
struct Hit {
    id: i64,
    #[serde(default)]
    popularity: f64,
    /// Movie hits carry `title`, TV hits carry `name` — either is the label.
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

impl Hit {
    fn label(&self) -> Option<&str> {
        self.title.as_deref().or(self.name.as_deref())
    }
}

#[derive(Debug, Deserialize)]
struct Genre {
    #[serde(default)]
    name: String,
}

#[derive(Debug, Deserialize)]
struct Company {
    #[serde(default)]
    name: String,
}

#[derive(Debug, Default, Deserialize)]
struct Credits {
    #[serde(default)]
    cast: Vec<CastMember>,
    #[serde(default)]
    crew: Vec<CrewMember>,
}

#[derive(Debug, Deserialize)]
struct CastMember {
    #[serde(default)]
    name: String,
    #[serde(default)]
    character: String,
    #[serde(default)]
    order: i64,
}

#[derive(Debug, Deserialize)]
struct CrewMember {
    #[serde(default)]
    name: String,
    #[serde(default)]
    job: String,
}

#[derive(Debug, Default, Deserialize)]
struct Images {
    #[serde(default)]
    logos: Vec<ImageRef>,
}

#[derive(Debug, Deserialize)]
struct ImageRef {
    #[serde(default)]
    file_path: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct ExternalIds {
    #[serde(default)]
    imdb_id: Option<String>,
    /// TMDB returns this as a number for TV; accept either via `serde_json::Value`.
    #[serde(default)]
    tvdb_id: Option<serde_json::Value>,
}

impl ExternalIds {
    fn tvdb_string(&self) -> Option<String> {
        match &self.tvdb_id {
            Some(serde_json::Value::Number(n)) => Some(n.to_string()),
            Some(serde_json::Value::String(s)) if !s.is_empty() => Some(s.clone()),
            _ => None,
        }
    }
}

#[derive(Debug, Deserialize)]
struct MovieDetail {
    id: i64,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    original_title: Option<String>,
    #[serde(default)]
    overview: Option<String>,
    #[serde(default)]
    release_date: Option<String>,
    #[serde(default)]
    vote_average: f64,
    #[serde(default)]
    genres: Vec<Genre>,
    #[serde(default)]
    production_companies: Vec<Company>,
    #[serde(default)]
    poster_path: Option<String>,
    #[serde(default)]
    backdrop_path: Option<String>,
    #[serde(default)]
    credits: Credits,
    #[serde(default)]
    images: Images,
    #[serde(default)]
    external_ids: ExternalIds,
    #[serde(default)]
    release_dates: ReleaseDates,
}

#[derive(Debug, Default, Deserialize)]
struct ReleaseDates {
    #[serde(default)]
    results: Vec<ReleaseCountry>,
}

#[derive(Debug, Deserialize)]
struct ReleaseCountry {
    #[serde(default)]
    iso_3166_1: String,
    #[serde(default)]
    release_dates: Vec<ReleaseEntry>,
}

#[derive(Debug, Deserialize)]
struct ReleaseEntry {
    #[serde(default)]
    certification: String,
    /// TMDB release type: 3 = theatrical (the cert we want; festival/premiere
    /// entries can carry a different/blank rating).
    #[serde(rename = "type", default)]
    release_type: i32,
}

#[derive(Debug, Deserialize)]
struct TvDetail {
    id: i64,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    original_name: Option<String>,
    #[serde(default)]
    overview: Option<String>,
    #[serde(default)]
    first_air_date: Option<String>,
    #[serde(default)]
    vote_average: f64,
    #[serde(default)]
    genres: Vec<Genre>,
    #[serde(default)]
    production_companies: Vec<Company>,
    #[serde(default)]
    poster_path: Option<String>,
    #[serde(default)]
    backdrop_path: Option<String>,
    #[serde(default)]
    credits: Credits,
    #[serde(default)]
    images: Images,
    #[serde(default)]
    external_ids: ExternalIds,
    #[serde(default)]
    content_ratings: ContentRatings,
}

#[derive(Debug, Default, Deserialize)]
struct ContentRatings {
    #[serde(default)]
    results: Vec<ContentRating>,
}

#[derive(Debug, Deserialize)]
struct ContentRating {
    #[serde(default)]
    iso_3166_1: String,
    #[serde(default)]
    rating: String,
}

#[derive(Debug, Default, Deserialize)]
struct SeasonDetail {
    #[serde(default)]
    episodes: Vec<EpisodeRaw>,
}

#[derive(Debug, Deserialize)]
struct EpisodeRaw {
    #[serde(default)]
    id: i64,
    #[serde(default)]
    episode_number: i32,
    #[serde(default)]
    name: String,
    #[serde(default)]
    overview: String,
    #[serde(default)]
    air_date: Option<String>,
    #[serde(default)]
    vote_average: f64,
    #[serde(default)]
    still_path: Option<String>,
}

/// Cap on people we keep per item (top cast by billing + key crew). Bounds the
/// number of profile-image downloads and the DTO size.
const MAX_CAST: usize = 20;
/// Cap on key crew kept per item (bounds People for films with many producers).
const MAX_CREW: usize = 12;

fn collect_people(mut credits: Credits) -> Vec<Person> {
    let mut out = Vec::new();
    // Key crew first (Director/Writer/Producer), in TMDB order — capped, since a
    // big film lists dozens of producers and we don't want People to balloon.
    let mut crew_kept = 0usize;
    for c in &credits.crew {
        if crew_kept >= MAX_CREW {
            break;
        }
        let person_type = match c.job.as_str() {
            "Director" => "Director",
            "Writer" | "Screenplay" | "Author" => "Writer",
            "Producer" | "Executive Producer" => "Producer",
            _ => continue,
        };
        crew_kept += 1;
        out.push(Person {
            name: c.name.clone(),
            role: c.job.clone(),
            person_type: person_type.to_string(),
        });
    }
    // Top-billed cast.
    credits.cast.sort_by_key(|c| c.order);
    for c in credits.cast.into_iter().take(MAX_CAST) {
        out.push(Person {
            name: c.name,
            role: c.character,
            person_type: "Actor".to_string(),
        });
    }
    out.retain(|p| !p.name.trim().is_empty());
    out
}

fn us_cert<'a, I: IntoIterator<Item = (&'a str, &'a str)>>(entries: I) -> Option<String> {
    let mut first: Option<String> = None;
    for (country, cert) in entries {
        if cert.is_empty() {
            continue;
        }
        if country == "US" {
            return Some(cert.to_string());
        }
        first.get_or_insert_with(|| cert.to_string());
    }
    first
}

impl MovieDetail {
    fn into_details(self) -> Details {
        let production_year = year_of(&self.release_date);
        let cert = us_cert(self.release_dates.results.iter().filter_map(|c| {
            // Prefer the theatrical (type 3) certification; a country lists
            // several release types and only one carries the rating we want.
            c.release_dates
                .iter()
                .filter(|e| !e.certification.trim().is_empty())
                .min_by_key(|e| if e.release_type == 3 { 0 } else { 1 })
                .map(|e| (c.iso_3166_1.as_str(), e.certification.trim()))
        }));
        Details {
            tmdb_id: self.id.to_string(),
            imdb_id: self.external_ids.imdb_id.clone().filter(|s| !s.is_empty()),
            tvdb_id: self.external_ids.tvdb_string(),
            title: self.title,
            original_title: self.original_title,
            overview: self.overview.and_then(non_empty),
            premiere_date: self.release_date.and_then(non_empty).map(to_jellyfin_date),
            production_year,
            community_rating: positive(self.vote_average),
            official_rating: cert,
            genres: self
                .genres
                .into_iter()
                .map(|g| g.name)
                .filter(|n| !n.is_empty())
                .collect(),
            studios: self
                .production_companies
                .into_iter()
                .map(|c| c.name)
                .filter(|n| !n.is_empty())
                .collect(),
            poster_path: self.poster_path,
            backdrop_path: self.backdrop_path,
            logo_path: self.images.logos.into_iter().find_map(|l| l.file_path),
            people: collect_people(self.credits),
        }
    }
}

impl TvDetail {
    fn into_details(self) -> Details {
        let production_year = year_of(&self.first_air_date);
        let cert = us_cert(
            self.content_ratings
                .results
                .iter()
                .map(|r| (r.iso_3166_1.as_str(), r.rating.trim())),
        );
        Details {
            tmdb_id: self.id.to_string(),
            imdb_id: self.external_ids.imdb_id.clone().filter(|s| !s.is_empty()),
            tvdb_id: self.external_ids.tvdb_string(),
            title: self.name,
            original_title: self.original_name,
            overview: self.overview.and_then(non_empty),
            premiere_date: self
                .first_air_date
                .and_then(non_empty)
                .map(to_jellyfin_date),
            production_year,
            community_rating: positive(self.vote_average),
            official_rating: cert,
            genres: self
                .genres
                .into_iter()
                .map(|g| g.name)
                .filter(|n| !n.is_empty())
                .collect(),
            studios: self
                .production_companies
                .into_iter()
                .map(|c| c.name)
                .filter(|n| !n.is_empty())
                .collect(),
            poster_path: self.poster_path,
            backdrop_path: self.backdrop_path,
            logo_path: self.images.logos.into_iter().find_map(|l| l.file_path),
            people: collect_people(self.credits),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jellyfin_date_format() {
        assert_eq!(
            to_jellyfin_date("2008-04-10".into()),
            "2008-04-10T00:00:00.0000000Z"
        );
        assert_eq!(to_jellyfin_date("".into()), "");
        assert_eq!(to_jellyfin_date("garbage".into()), "garbage");
    }

    #[test]
    fn year_extraction() {
        assert_eq!(year_of(&Some("2008-04-10".into())), Some(2008));
        assert_eq!(year_of(&Some("".into())), None);
        assert_eq!(year_of(&None), None);
    }

    #[test]
    fn best_hit_prefers_exact_title_then_popularity() {
        let hit = |id, pop, title: &str| Hit {
            id,
            popularity: pop,
            title: Some(title.to_string()),
            name: None,
        };
        // No exact title match → most popular wins.
        let hits = vec![hit(1, 2.0, "A"), hit(2, 9.0, "B"), hit(3, 5.0, "C")];
        assert_eq!(best_hit(hits, "zzz"), Some(2));
        // Exact title match beats a far-more-popular wrong film.
        let hits = vec![hit(10, 99.0, "Up and Away"), hit(11, 3.0, "Up")];
        assert_eq!(
            best_hit(hits, "Up"),
            Some(11),
            "exact title beats popularity"
        );
        assert_eq!(best_hit(Vec::new(), "x"), None);
    }

    #[test]
    fn us_certification_preferred() {
        let entries = vec![("GB", "12"), ("US", "PG-13"), ("DE", "12")];
        assert_eq!(us_cert(entries), Some("PG-13".to_string()));
        // No US → first non-empty.
        assert_eq!(
            us_cert(vec![("GB", "12"), ("DE", "16")]),
            Some("12".to_string())
        );
        assert_eq!(us_cert(vec![("GB", "")]), None);
    }

    // Spin a tiny in-process TMDB stand-in and confirm search + detail parsing
    // (the wire-format risk area) maps to our `Details` shape — no live network.
    #[tokio::test]
    async fn search_and_details_against_mock() {
        use axum::{routing::get, Json, Router};
        use serde_json::json;

        let app = Router::new()
            .route("/search/movie", get(|| async {
                Json(json!({"results": [
                    {"id": 11, "popularity": 5.0},
                    {"id": 603, "popularity": 88.0}
                ]}))
            }))
            .route("/movie/603", get(|| async {
                Json(json!({
                    "id": 603,
                    "title": "The Matrix",
                    "original_title": "The Matrix",
                    "overview": "A hacker learns the truth.",
                    "release_date": "1999-03-30",
                    "vote_average": 8.2,
                    "genres": [{"id": 28, "name": "Action"}, {"id": 878, "name": "Science Fiction"}],
                    "production_companies": [{"id": 1, "name": "Warner Bros."}],
                    "poster_path": "/poster.jpg",
                    "backdrop_path": "/backdrop.jpg",
                    "credits": {
                        "cast": [
                            {"name": "Keanu Reeves", "character": "Neo", "order": 0},
                            {"name": "Carrie-Anne Moss", "character": "Trinity", "order": 1}
                        ],
                        "crew": [
                            {"name": "Lana Wachowski", "job": "Director"},
                            {"name": "Lighting Tech", "job": "Gaffer"}
                        ]
                    },
                    "images": {"logos": [{"file_path": "/logo.png"}]},
                    "external_ids": {"imdb_id": "tt0133093", "tvdb_id": 1234},
                    "release_dates": {"results": [
                        {"iso_3166_1": "GB", "release_dates": [{"certification": "15"}]},
                        {"iso_3166_1": "US", "release_dates": [{"certification": "R"}]}
                    ]}
                }))
            }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let base = format!("http://{addr}");
        let tmdb = Tmdb::with_bases("k".into(), base, "http://img".into());

        let id = tmdb.search_movie("The Matrix", Some(1999)).await.unwrap();
        assert_eq!(id, Some(603), "best (most-popular) hit");

        let d = tmdb.movie_details(603).await.unwrap();
        assert_eq!(d.tmdb_id, "603");
        assert_eq!(d.title.as_deref(), Some("The Matrix"));
        assert_eq!(d.production_year, Some(1999));
        assert_eq!(
            d.premiere_date.as_deref(),
            Some("1999-03-30T00:00:00.0000000Z")
        );
        assert_eq!(d.community_rating, Some(8.2));
        assert_eq!(d.official_rating.as_deref(), Some("R"), "US cert preferred");
        assert_eq!(d.imdb_id.as_deref(), Some("tt0133093"));
        assert_eq!(
            d.tvdb_id.as_deref(),
            Some("1234"),
            "numeric tvdb_id stringified"
        );
        assert_eq!(d.genres, vec!["Action", "Science Fiction"]);
        assert_eq!(d.studios, vec!["Warner Bros."]);
        assert_eq!(d.poster_path.as_deref(), Some("/poster.jpg"));
        assert_eq!(d.logo_path.as_deref(), Some("/logo.png"));
        // Director (crew, filtered) precedes cast; the Gaffer is dropped.
        assert_eq!(
            d.people.first().map(|p| p.person_type.as_str()),
            Some("Director")
        );
        assert!(d
            .people
            .iter()
            .any(|p| p.name == "Keanu Reeves" && p.person_type == "Actor"));
        assert!(
            !d.people.iter().any(|p| p.role == "Gaffer"),
            "non-key crew dropped"
        );
    }
}
