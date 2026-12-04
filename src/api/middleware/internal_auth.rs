use axum::extract::Request;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Json, Response};
use serde_json::json;
use std::sync::Arc;

use crate::api::app::AppState;
use crate::api::middleware::dashboard_auth;
use crate::utils::crypto::verify_secret;

/// Paths served without any credential: liveness probes, the injected beacon
/// script and browser-side telemetry callbacks. Matched by suffix so the same
/// routes stay exempt when nested under `dashboard_path`.
const PUBLIC_PATH_SUFFIXES: &[&str] = &[
    "/health",
    "/ready",
    "/scripts/biubo/beacon.js",
    "/handle/biubo/greeting",
    "/handle/biubo/screen",
];

fn is_public_path(path: &str) -> bool {
    PUBLIC_PATH_SUFFIXES.iter().any(|suffix| path.ends_with(suffix))
}

pub async fn internal_api_auth_middleware(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    request: Request,
    next: Next,
) -> Response {
    if is_public_path(request.uri().path()) {
        return next.run(request).await;
    }

    // Data endpoints accept either the internal API key (machine-to-machine)
    // or a valid dashboard session cookie (the browser dashboard).
    if let Some(provided_key) = headers
        .get("X-Internal-API-Key")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
    {
        let is_valid = {
            let settings = state.settings.read();
            verify_secret(&provided_key, &settings.internal_api_key)
        };
        if is_valid {
            return next.run(request).await;
        }
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "status": "error",
                "message": "Invalid internal API key."
            })),
        )
            .into_response();
    }

    if dashboard_auth::check_session_cookie(&headers, &state) {
        return next.run(request).await;
    }

    (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "status": "error",
            "message": "Missing X-Internal-API-Key header or dashboard session."
        })),
    )
        .into_response()
}
