//! Library management routes.

use axum::extract::State;
use axum::http::StatusCode;

use crate::auth::AuthUser;
use crate::error::AppError;
use crate::metadata::{self, tmdb::Tmdb};
use crate::scan;
use crate::state::AppState;

/// `POST /Library/Refresh` — kick a full rescan of all configured libraries.
///
/// Admin-only. Jellyfin returns 204 immediately and scans in the background, so
/// we spawn the scan and return at once.
pub async fn refresh(
    State(state): State<AppState>,
    user: AuthUser,
) -> Result<StatusCode, AppError> {
    if !user.user.is_admin() {
        return Err(AppError::Forbidden);
    }
    if state.config.libraries.is_empty() {
        tracing::warn!("Library/Refresh requested but no libraries are configured");
        return Ok(StatusCode::NO_CONTENT);
    }

    let state = state.clone();
    tokio::spawn(async move {
        // Serialize scans: if one is already running, skip rather than race its
        // prune (which could transiently delete still-valid items).
        let _guard = match state.scan_lock.try_lock() {
            Ok(g) => g,
            Err(_) => {
                tracing::info!("Library/Refresh skipped — a scan is already in progress");
                return;
            }
        };
        // A TMDB client is built once if a key is configured; without one the
        // metadata phase is skipped entirely (structure-only scan, still browsable).
        let tmdb = state
            .config
            .tmdb_api_key
            .as_ref()
            .map(|k| Tmdb::new(k.clone()));
        if tmdb.is_none() {
            tracing::info!(
                "metadata enrichment skipped — RUSTYFIN_TMDB_API_KEY unset (structure-only scan)"
            );
        }

        for lib in &state.config.libraries {
            match scan::scan_library(&state.db, &state.config.ffprobe, lib).await {
                Ok(rep) => tracing::info!(
                    library = %lib.name,
                    upserted = rep.upserted,
                    pruned = rep.pruned,
                    "library scan complete"
                ),
                Err(e) => {
                    tracing::error!(library = %lib.name, error = %e, "library scan failed");
                    continue;
                }
            }

            if let Some(tmdb) = &tmdb {
                let rep = metadata::enrich_library(
                    &state.db,
                    tmdb,
                    &state.config.metadata_path,
                    &lib.id(),
                    lib.kind,
                    false,
                )
                .await;
                tracing::info!(
                    library = %lib.name,
                    enriched = rep.enriched,
                    skipped = rep.skipped,
                    failed = rep.failed,
                    "library metadata enrichment complete"
                );
            }
        }
    });

    Ok(StatusCode::NO_CONTENT)
}
