use crate::api::app::AppState;
use crate::api::response::ApiResponse;
use crate::core::metrics::METRICS;
use crate::data::storage::manager::get_db;
use crate::utils::compression::decompress_json;
use crate::utils::query_parser::{evaluate, parse};
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use axum::Router;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

static DRAINING: AtomicBool = AtomicBool::new(false);

pub fn mark_draining() {
    DRAINING.store(true, Ordering::SeqCst);
}

#[derive(Debug, Deserialize)]
struct GreetingRequest {
    ip: Option<String>,
    visitor_id: Option<String>,
    browser_info: Option<Value>,
    request_id: Option<String>,
    host: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ScreenRequest {
    events: Option<Vec<Value>>,
    request_id: Option<String>,
    host: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SearchQuery {
    statement: Option<String>,
    host: Option<String>,
}

#[derive(Debug, Deserialize)]
struct HostQuery {
    host: Option<String>,
    ip: Option<String>,
}

#[derive(Debug, Deserialize)]
struct IpQuery {
    ip: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GeocodeQuery {
    city: Option<String>,
    country: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DateQuery {
    host: Option<String>,
    date: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
    #[serde(rename = "type")]
    log_type: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RrwebQuery {
    host: Option<String>,
    id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct WhitelistRequest {
    host: Option<String>,
    ip: Option<String>,
    remark: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BanRequest {
    host: Option<String>,
    ip: Option<String>,
    reason: Option<String>,
    expire: Option<u32>,
}

/// Endpoints that must be reachable without any credential: liveness/readiness
/// probes, the injected beacon script and browser-side telemetry callbacks
/// (keyed by unguessable request_id, no secrets exposed).
pub fn public_router(_state: Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new()
        .route("/health", get(health_check))
        .route("/ready", get(ready_check))
        .route("/scripts/biubo/beacon.js", get(beacon))
        .route("/handle/biubo/greeting", post(greeting))
        .route("/handle/biubo/screen", post(receive_screen_data))
}

/// Data and management endpoints. Served both at the root path and nested
/// under `dashboard_path`; the auth middleware accepts either the internal
/// API key or a dashboard session cookie.
pub fn data_router(_state: Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new()
        .route("/runtime", get(runtime_status))
        .route("/metrics", get(metrics_handler))
        .route("/info/biubo/system", get(system_info))
        .route("/info/biubo/waf", get(waf_info))
        .route("/info/biubo/setting", post(waf_setting))
        .route("/info/biubo/location", get(server_location))
        .route("/api/biubo/ipinfo", get(ipinfo))
        .route("/api/biubo/geocode", get(geocode))
        .route("/info/biubo/log", get(waf_log))
        .route("/info/biubo/log/files", get(waf_log_files))
        .route("/info/biubo/rrweb", get(waf_rrweb))
        .route("/info/biubo/search", get(waf_search))
        .route("/info/biubo/blacklist", get(waf_blacklist))
        .route("/info/biubo/unban", get(waf_unban))
        .route("/info/biubo/whitelist", get(waf_whitelist))
        .route("/info/biubo/remove_whitelist", get(waf_remove_whitelist))
        .route("/info/biubo/add_whitelist", post(add_whitelist))
        .route("/info/biubo/ban", post(add_blacklist))
}

async fn health_check() -> Response {
    Json(json!({
        "status": "ok",
        "service": "biubo-waf"
    }))
    .into_response()
}

async fn ready_check(State(state): State<Arc<AppState>>) -> Response {
    let s = state.settings.read();
    let mut checks = serde_json::Map::new();
    checks.insert("service".into(), json!("biubo-waf"));

    // Check API key for LLM if configured
    let llm_configured = s.has_llm_api_key();
    checks.insert("llm_configured".into(), json!(llm_configured));

    // Check proxy_map is not empty (at least one upstream configured)
    let proxies_configured = !s.proxy_map.is_empty();
    checks.insert("proxies_configured".into(), json!(proxies_configured));

    // Check initialized
    let initialized = s.initialized;
    checks.insert("initialized".into(), json!(initialized));

    let detection_queue_full = state
        .async_detection_queue
        .as_ref()
        .map(|queue| {
            let snapshot = queue.snapshot();
            snapshot.capacity > 0 && snapshot.queued >= snapshot.capacity
        })
        .unwrap_or(false);
    checks.insert("detection_queue_full".into(), json!(detection_queue_full));

    let draining = DRAINING.load(Ordering::SeqCst);
    checks.insert("draining".into(), json!(draining));

    let all_ready = (llm_configured || !proxies_configured || initialized) && !detection_queue_full;
    let status = if draining {
        "draining"
    } else if all_ready {
        "ok"
    } else {
        "degraded"
    };
    checks.insert("status".into(), json!(status));

    let http_status = if all_ready && !draining {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };

    (http_status, Json(json!(checks))).into_response()
}

async fn runtime_status(State(state): State<Arc<AppState>>) -> Response {
    let detection = state
        .async_detection_queue
        .as_ref()
        .map(|queue| queue.snapshot());
    let metrics = METRICS.snapshot();
    Json(json!({
        "status": "ok",
        "detection_queue": detection,
        "log_queue": {
            "capacity": metrics.log_queue_capacity,
            "depth": metrics.log_queue_depth,
            "submitted": metrics.log_queue_submitted,
            "written": metrics.log_written,
            "dropped": metrics.log_queue_dropped,
            "security_dropped": metrics.log_queue_security_dropped,
            "write_errors": metrics.log_write_errors,
        }
    }))
    .into_response()
}

async fn beacon(State(state): State<Arc<AppState>>) -> Response {
    let path = state.settings.read().template_root.join("beacon.js");
    match std::fs::read_to_string(&path) {
        Ok(content) => (
            StatusCode::OK,
            [("Content-Type", "application/javascript")],
            content,
        )
            .into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "console.error('Beacon JS missing')").into_response(),
    }
}

async fn greeting(
    State(_state): State<Arc<AppState>>,
    axum::Json(payload): axum::Json<GreetingRequest>,
) -> Response {
    let request_id = match &payload.request_id {
        Some(id) if !id.is_empty() => id.clone(),
        _ => return Json(ApiResponse::<()>::error("request_id required")).into_response(),
    };
    let host = match &payload.host {
        Some(h) if !h.is_empty() => h.clone(),
        _ => return Json(ApiResponse::<()>::error("host required")).into_response(),
    };

    let mut updates = std::collections::HashMap::new();

    if let Some(ip) = &payload.ip {
        let info = crate::utils::http_utils::get_ip_info(ip).await;
        if let Some(country) = info
            .get("country")
            .or(info.get("countryName"))
            .and_then(|v| v.as_str())
        {
            updates.insert("country".to_string(), serde_json::json!(country));
        }
        if let Some(city) = info
            .get("city")
            .or(info.get("cityName"))
            .and_then(|v| v.as_str())
        {
            updates.insert("city".to_string(), serde_json::json!(city));
        }
        updates.insert("cdn_ip".to_string(), serde_json::json!(ip));
    }

    if let Some(vid) = &payload.visitor_id {
        updates.insert("fingerprint".to_string(), serde_json::json!(vid));
    }

    if let Some(bi) = &payload.browser_info {
        updates.insert("browser_info".to_string(), bi.clone());
    }

    if !updates.is_empty() {
        crate::core::session::manager::update_session_log(&request_id, &host, updates);
    }

    Json(ApiResponse::<()>::ok()).into_response()
}

async fn receive_screen_data(
    State(_state): State<Arc<AppState>>,
    axum::Json(payload): axum::Json<ScreenRequest>,
) -> Response {
    let request_id = match &payload.request_id {
        Some(id) if !id.is_empty() => id.clone(),
        _ => return Json(ApiResponse::<()>::error("request_id required")).into_response(),
    };
    let host = match &payload.host {
        Some(h) if !h.is_empty() => h.clone(),
        _ => return Json(ApiResponse::<()>::error("host required")).into_response(),
    };
    let events = payload.events.unwrap_or_default();

    if !events.is_empty() {
        crate::core::session::manager::update_rrweb_events(&request_id, &host, events);
    }

    Json(ApiResponse::<()>::ok()).into_response()
}

async fn system_info(State(_state): State<Arc<AppState>>) -> Response {
    use sysinfo::System;
    let mut sys = System::new_all();
    sys.refresh_all();

    let cpu_percent = sys.global_cpu_usage();
    let cpu_cores = sys.cpus().len();

    let total_mem_gb = sys.total_memory() as f64 / (1024.0_f64.powi(3));
    let used_mem_gb = sys.used_memory() as f64 / (1024.0_f64.powi(3));
    let mem_percent = if sys.total_memory() > 0 {
        (sys.used_memory() as f64 / sys.total_memory() as f64) * 100.0
    } else {
        0.0
    };

    Json(ApiResponse::success(serde_json::json!({
        "os": format!("{} {}", System::name().unwrap_or_default(), System::os_version().unwrap_or_default()),
        "cpu": {
            "percent": cpu_percent,
            "cores": cpu_cores,
        },
        "memory": {
            "total_gb": (total_mem_gb * 100.0).round() / 100.0,
            "used_gb": (used_mem_gb * 100.0).round() / 100.0,
            "percent": (mem_percent * 100.0).round() / 100.0,
        },
    })))
    .into_response()
}

async fn waf_info(State(_state): State<Arc<AppState>>, Query(query): Query<HostQuery>) -> Response {
    let host = query.host.unwrap_or_default();
    if host.is_empty() {
        return Json(ApiResponse::<()>::error("host required")).into_response();
    }

    let db = get_db(&host);
    let ram_data: serde_json::Map<String, Value> = {
        let security = db.ram_get("security").unwrap_or(json!({}));
        let site = db.ram_get("site").unwrap_or(json!({}));
        let analytics = db.ram_get("analytics").unwrap_or(json!({}));
        let mut map = serde_json::Map::new();
        map.insert("security".into(), security);
        map.insert("site".into(), site);
        map.insert("analytics".into(), analytics);
        map
    };

    Json(ApiResponse::success(serde_json::Value::Object(ram_data))).into_response()
}

async fn waf_setting(
    State(_state): State<Arc<AppState>>,
    axum::Json(payload): axum::Json<Value>,
) -> Response {
    let host = payload.get("host").and_then(|v| v.as_str()).unwrap_or("");
    if host.is_empty() {
        return Json(ApiResponse::<()>::error("host required")).into_response();
    }

    let db = get_db(host);

    let mut site = db
        .ram_get("site")
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();

    if let Some(description) = payload.get("description").and_then(|v| v.as_str()) {
        site.insert("description".into(), json!(description));
    }

    if let Some(domain) = payload.get("domain").and_then(|v| v.as_str()) {
        site.insert("domain".into(), json!(domain));
    }

    if let Some(status) = payload.get("status").and_then(|v| v.as_str()) {
        if !matches!(status, "on" | "off" | "pass") {
            return Json(ApiResponse::<()>::error(
                "status must be one of: on, off, pass",
            ))
            .into_response();
        }
        site.insert("status".into(), json!(status));
    }

    db.ram_set("site", Value::Object(site));

    Json(ApiResponse::<()>::ok()).into_response()
}

async fn server_location(State(_state): State<Arc<AppState>>) -> Response {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap_or_default();

    let ip_info: Value = match client.get("https://ipinfo.io/json").send().await {
        Ok(resp) => resp.json().await.unwrap_or(json!({})),
        Err(_) => json!({}),
    };

    let ip = ip_info
        .get("ip")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let country = ip_info
        .get("country")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let city = ip_info
        .get("city")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let region = ip_info
        .get("region")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");

    Json(ApiResponse::success(serde_json::json!({
        "ip": ip,
        "country": country,
        "city": city,
        "region": region,
    })))
    .into_response()
}

async fn ipinfo(Query(query): Query<IpQuery>) -> Response {
    let ip = query.ip.unwrap_or_default();
    if ip.is_empty() {
        return Json(ApiResponse::<()>::error("ip required")).into_response();
    }

    let info = crate::utils::http_utils::get_ip_info(&ip).await;
    Json(ApiResponse::success(info)).into_response()
}

async fn geocode(Query(query): Query<GeocodeQuery>) -> Response {
    let city = query.city.unwrap_or_default();
    let country = query.country.unwrap_or_default();

    if city.is_empty() && country.is_empty() {
        return Json(ApiResponse::<()>::error("city or country required")).into_response();
    }

    let info = crate::utils::http_utils::get_geo_info(&city, &country).await;
    Json(ApiResponse::success(info)).into_response()
}

async fn waf_log(State(_state): State<Arc<AppState>>, Query(query): Query<DateQuery>) -> Response {
    let host = query.host.unwrap_or_default();
    let _date = query
        .date
        .unwrap_or_else(|| chrono::Utc::now().format("%Y-%m-%d").to_string());

    if host.is_empty() {
        return Json(ApiResponse::<()>::error("host required")).into_response();
    }

    let db = get_db(&host);
    let overview = db
        .get_log_db()
        .and_then(|ldb| ldb.get("overview"))
        .unwrap_or(json!({}));

    if let Some(limit) = query.limit {
        const MAX_LOG_PAGE_SIZE: usize = 200;
        let limit = limit.clamp(1, MAX_LOG_PAGE_SIZE);
        let requested_offset = query.offset.unwrap_or(0);
        let (logs, total) = db.get_logs_page(requested_offset, limit, |log| {
            query
                .log_type
                .as_deref()
                .map(|filter| log_matches_type(log, filter))
                .unwrap_or(true)
        });
        let offset = requested_offset.min(total);

        return Json(ApiResponse::success(serde_json::json!({
            "logs": logs,
            "total": total,
            "limit": limit,
            "offset": offset,
            "has_more": offset.saturating_add(limit) < total,
            "overview": overview,
        })))
        .into_response();
    }

    let logs = db.get_logs();
    Json(ApiResponse::success(serde_json::json!({
        "logs": logs,
        "overview": overview,
    })))
    .into_response()
}

async fn waf_log_files(
    State(_state): State<Arc<AppState>>,
    Query(query): Query<HostQuery>,
) -> Response {
    let host = query.host.unwrap_or_default();
    if host.is_empty() {
        return Json(ApiResponse::<()>::error("host required")).into_response();
    }

    let db = get_db(&host);
    Json(ApiResponse::success(serde_json::json!({
        "dates": db.list_log_dates(),
    })))
    .into_response()
}

fn log_matches_type(log: &Value, filter: &str) -> bool {    let log_type = log
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_ascii_lowercase();
    let has_attack = log
        .get("attack_types")
        .and_then(Value::as_array)
        .map(|types| !types.is_empty())
        .unwrap_or(false);

    match filter.to_ascii_lowercase().as_str() {
        "all" => true,
        "hacker" => log_type == "hacker" || has_attack,
        "challenge" => matches!(log_type.as_str(), "challenge" | "challenged"),
        "normal" => log_type == "normal" && !has_attack,
        _ => true,
    }
}

async fn waf_rrweb(
    State(_state): State<Arc<AppState>>,
    Query(query): Query<RrwebQuery>,
) -> Response {
    let host = query.host.unwrap_or_default();
    let id = query.id.unwrap_or_default();

    if host.is_empty() || id.is_empty() {
        return Json(ApiResponse::<()>::error("host and id required")).into_response();
    }

    let db = get_db(&host);
    let entry = db.find_log_by_request_id(&id);

    let rrweb = entry
        .and_then(|e| e.get("rrweb").cloned())
        .unwrap_or(json!(null));

    let events = if rrweb.is_string() {
        let bytes = rrweb.as_str().unwrap_or("").as_bytes();
        let decoded = decompress_json(bytes);
        decoded.get("events").cloned().unwrap_or(json!([]))
    } else if rrweb.is_object() {
        rrweb.get("events").cloned().unwrap_or(json!([]))
    } else {
        json!([])
    };

    Json(ApiResponse::success(events)).into_response()
}

async fn waf_search(
    State(_state): State<Arc<AppState>>,
    Query(query): Query<SearchQuery>,
) -> Response {
    let host = query.host.unwrap_or_default();
    let statement = query.statement.unwrap_or_default();

    if host.is_empty() {
        return Json(ApiResponse::<()>::error("host required")).into_response();
    }

    let db = get_db(&host);
    let logs = db.get_logs();

    if statement.is_empty() {
        return Json(ApiResponse::success(logs)).into_response();
    }

    let ast = match parse(&statement) {
        Ok(a) => a,
        Err(e) => {
            return Json(ApiResponse::<()>::error(format!("Parse error: {}", e))).into_response();
        }
    };

    let results: Vec<Value> = logs.iter().filter(|r| evaluate(&ast, r)).cloned().collect();

    Json(ApiResponse::success(results)).into_response()
}

async fn waf_blacklist(
    State(_state): State<Arc<AppState>>,
    Query(query): Query<HostQuery>,
) -> Response {
    let host = query.host.unwrap_or_default();
    if host.is_empty() {
        return Json(ApiResponse::<()>::error("host required")).into_response();
    }

    let db = get_db(&host);
    let blacklist = db
        .ram_get("security")
        .and_then(|v| v.get("blacklist").cloned())
        .unwrap_or(json!({}));

    Json(ApiResponse::success(blacklist)).into_response()
}

async fn waf_unban(
    State(_state): State<Arc<AppState>>,
    Query(query): Query<HostQuery>,
) -> Response {
    let host = query.host.unwrap_or_default();
    let ip = query.ip.unwrap_or_default();

    if host.is_empty() || ip.is_empty() {
        return Json(ApiResponse::<()>::error("host and ip required")).into_response();
    }

    let db = get_db(&host);
    let removed = db.unban_ip(&ip);

    if removed {
        Json(ApiResponse::<()>::ok()).into_response()
    } else {
        Json(ApiResponse::<()>::error("IP not in blacklist")).into_response()
    }
}

async fn waf_whitelist(
    State(_state): State<Arc<AppState>>,
    Query(query): Query<HostQuery>,
) -> Response {
    let host = query.host.unwrap_or_default();
    if host.is_empty() {
        return Json(ApiResponse::<()>::error("host required")).into_response();
    }

    let db = get_db(&host);
    let whitelist = db
        .ram_get("security")
        .and_then(|v| v.get("whitelist").cloned())
        .unwrap_or(json!({}));

    Json(ApiResponse::success(whitelist)).into_response()
}

async fn waf_remove_whitelist(
    State(_state): State<Arc<AppState>>,
    Query(query): Query<HostQuery>,
) -> Response {
    let host = query.host.unwrap_or_default();
    let ip = query.ip.unwrap_or_default();

    if host.is_empty() || ip.is_empty() {
        return Json(ApiResponse::<()>::error("host and ip required")).into_response();
    }

    let db = get_db(&host);
    let removed = db.remove_whitelist(&ip);

    if removed {
        Json(ApiResponse::<()>::ok()).into_response()
    } else {
        Json(ApiResponse::<()>::error("IP not in whitelist")).into_response()
    }
}

async fn add_whitelist(
    State(_state): State<Arc<AppState>>,
    axum::Json(payload): axum::Json<WhitelistRequest>,
) -> Response {
    let host = payload.host.unwrap_or_default();
    let ip = payload.ip.unwrap_or_default();
    let remark = payload.remark.unwrap_or_else(|| "manual".to_string());

    if host.is_empty() || ip.is_empty() {
        return Json(ApiResponse::<()>::error("host and ip required")).into_response();
    }

    let db = get_db(&host);
    db.add_whitelist(&ip, &remark);

    Json(ApiResponse::<()>::ok()).into_response()
}

async fn add_blacklist(
    State(_state): State<Arc<AppState>>,
    axum::Json(payload): axum::Json<BanRequest>,
) -> Response {
    let host = payload.host.unwrap_or_default();
    let ip = payload.ip.unwrap_or_default();
    let reason = payload.reason.unwrap_or_else(|| "manual".to_string());

    if host.is_empty() || ip.is_empty() {
        return Json(ApiResponse::<()>::error("host and ip required")).into_response();
    }

    let db = get_db(&host);
    db.ban_ip(&ip, &reason, payload.expire).await;

    Json(ApiResponse::<()>::ok()).into_response()
}

async fn metrics_handler() -> Response {
    let output = METRICS.prometheus_output();
    (
        StatusCode::OK,
        [("Content-Type", "text/plain; charset=utf-8")],
        output,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::app::AppState;
    use crate::config::settings::Settings;
    use crate::core::reputation::aggregator::ReputationAggregator;
    use crate::core::reputation::manager::ReputationManager;
    use axum::body::to_bytes;
    use std::sync::atomic::Ordering;

    fn test_state() -> Arc<AppState> {
        Arc::new(AppState {
            settings: Arc::new(parking_lot::RwLock::new(Arc::new(Settings::default()))),
            error_pages: Default::default(),
            async_detection_queue: None,
            event_broadcaster: crate::api::routes::waf_events::EventBroadcaster::new(),
            reputation_aggregator: ReputationAggregator::with_defaults(),
            reputation_manager: ReputationManager::new(&[]),
        })
    }

    #[test]
    fn paginated_log_filters_match_dashboard_types() {
        assert!(log_matches_type(
            &json!({"type":"HACKER", "attack_types":[]}),
            "hacker"
        ));
        assert!(log_matches_type(
            &json!({"type":"normal", "attack_types":["xss"]}),
            "hacker"
        ));
        assert!(log_matches_type(
            &json!({"type":"challenged", "attack_types":[]}),
            "challenge"
        ));
        assert!(!log_matches_type(
            &json!({"type":"normal", "attack_types":[]}),
            "hacker"
        ));
        assert!(log_matches_type(&json!({"type":"normal"}), "unknown"));
    }

    #[tokio::test]
    async fn draining_marks_unready_but_keeps_health_alive() {
        DRAINING.store(false, Ordering::SeqCst);
        let state = test_state();

        let ready = ready_check(State(state.clone())).await;
        assert_eq!(ready.status(), StatusCode::OK);
        let body = to_bytes(ready.into_body(), usize::MAX).await.unwrap();
        let payload: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(payload["draining"], false);
        assert_eq!(payload["status"], "ok");

        mark_draining();
        let ready = ready_check(State(state)).await;
        assert_eq!(ready.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = to_bytes(ready.into_body(), usize::MAX).await.unwrap();
        let payload: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(payload["draining"], true);
        assert_eq!(payload["status"], "draining");

        let health = health_check().await;
        assert_eq!(health.status(), StatusCode::OK);
        let body = to_bytes(health.into_body(), usize::MAX).await.unwrap();
        let payload: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(payload["status"], "ok");

        DRAINING.store(false, Ordering::SeqCst);
    }
}
