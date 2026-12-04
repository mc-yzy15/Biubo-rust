use crate::api::app::AppState;
use crate::core::engine::async_detection_queue::DetectionTask;
use crate::core::engine::waf_engine::quick_detect_request;
use crate::core::metrics::METRICS;
use crate::core::security::challenge::{
    get_challenge_token, verify_challenge_token, ChallengeStatus,
};
use crate::core::security::rate_limit::{check_cc_attack, check_rate_limit, BlockReason};
use crate::core::session::manager::{build_log_entry, create_session};
use crate::data::storage::manager::get_db;
use crate::services::proxy::forwarder::{forward_request, ForwardBody};
use crate::utils::http_utils::{get_client_ip_with_trust, is_static_resource};
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::get;
use axum::Router;
use dashmap::DashMap;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use url::form_urlencoded;

static STRIKE_COUNTER: once_cell::sync::Lazy<DashMap<String, (u32, std::time::Instant)>> =
    once_cell::sync::Lazy::new(DashMap::new);

pub fn router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    // Forward common application methods through the same WAF inspection path.
    // TRACE and CONNECT are intentionally not exposed by the proxy.
    let methods = get(reverse_proxy)
        .head(reverse_proxy)
        .post(reverse_proxy)
        .put(reverse_proxy)
        .patch(reverse_proxy)
        .delete(reverse_proxy)
        .options(reverse_proxy);

    Router::new()
        .route("/{*path}", methods.clone())
        .route("/", methods)
        .with_state(state)
}

async fn reverse_proxy(
    State(state): State<Arc<AppState>>,
    req: axum::extract::Request,
) -> Response {
    let _request_start = std::time::Instant::now();
    METRICS
        .requests_total
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

    let (
        host,
        target_base,
        client_ip,
        user_agent,
        request_id,
        proxy_status,
        is_whitelisted,
        path,
        query_string,
        method,
        headers,
        cookies,
        raw_cookie_header,
        upload_max_size,
        upload_allowed_extensions,
        challenge_secret,
        content_encoding,
        dashboard_path,
    ) = {
        let settings = state.settings.read();

        // Setup gate: until the instance is initialized, everything except the
        // init page/api and static assets is redirected to the init wizard.
        // Runs before host lookup so a fresh install (empty proxy_map) still
        // reaches the setup UI.
        if !settings.is_initialized() {
            let p = req.uri().path().to_string();
            if !p.starts_with("/init")
                && !is_static_resource(&req.uri().to_string(), &settings.static_extensions)
            {
                METRICS.record_latency(_request_start.elapsed());
                return Redirect::temporary("/init").into_response();
            }
        }

        let host = req
            .headers()
            .get("host")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();

        let target_base = match settings.proxy_map.get(&host) {
            Some(t) => t.clone(),
            None => {
                METRICS.record_latency(_request_start.elapsed());
                return (
                    StatusCode::NOT_FOUND,
                    Html(state.error_pages.get("404").cloned().unwrap_or_default()),
                )
                    .into_response();
            }
        };

        let remote_addr = req
            .extensions()
            .get::<axum::extract::ConnectInfo<SocketAddr>>()
            .map(|ci| ci.0.ip().to_string())
            .unwrap_or_default();

        let client_ip =
            get_client_ip_with_trust(req.headers(), &settings.get_ip_from_headers, &remote_addr);
        let user_agent = req
            .headers()
            .get("user-agent")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let request_id = uuid::Uuid::new_v4().to_string();

        let proxy_status = {
            let db = get_db(&host);
            db.ram_get("site")
                .and_then(|v| v.get("status").cloned())
                .and_then(|v| v.as_str().map(String::from))
                .unwrap_or_else(|| "on".to_string())
        };

        let is_whitelisted = {
            let db = get_db(&host);
            db.is_whitelisted(&client_ip)
        };

        let path = req.uri().path().to_string();
        let query_string = req.uri().query().map(String::from);
        let method = req.method().clone();
        let headers = extract_headers(req.headers());
        let cookies = extract_cookies(req.headers());
        let raw_cookie_header = req
            .headers()
            .get("cookie")
            .and_then(|v| v.to_str().ok())
            .map(String::from);

        let content_encoding = req
            .headers()
            .get("content-encoding")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();

        let upload_max_size = settings.upload_max_size;
        let upload_allowed_extensions = settings.upload_allowed_extensions.clone();
        let challenge_secret = settings.challenge_secret.clone();
        let dashboard_path = settings
            .dashboard_path
            .trim_end_matches('/')
            .to_string();

        drop(settings);

        (
            host,
            target_base,
            client_ip,
            user_agent,
            request_id,
            proxy_status,
            is_whitelisted,
            path,
            query_string,
            method,
            headers,
            cookies,
            raw_cookie_header,
            upload_max_size,
            upload_allowed_extensions,
            challenge_secret,
            content_encoding,
            dashboard_path,
        )
    };

    let decoded_body = {
        // Bound both the encoded request and its decompressed representation.
        // Read one byte beyond the configured limit so an oversized stream is
        // rejected instead of silently treated as an empty request.
        let body_result =
            axum::body::to_bytes(req.into_body(), upload_max_size.saturating_add(1)).await;
        let body_bytes = match body_result {
            Ok(bytes) if bytes.len() <= upload_max_size => bytes,
            Ok(_) => {
                tracing::warn!("Request body exceeded configured limit from {}", client_ip);
                METRICS
                    .request_body_rejections
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return (StatusCode::PAYLOAD_TOO_LARGE, "Request body too large").into_response();
            }
            Err(e) => {
                tracing::warn!(
                    "Request body read failed (possible oversized payload): {} from {}",
                    e,
                    client_ip
                );
                METRICS
                    .request_body_rejections
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return (StatusCode::PAYLOAD_TOO_LARGE, "Request body too large").into_response();
            }
        };

        match crate::utils::compression::decode_content_with_limit(
            &body_bytes,
            &content_encoding,
            upload_max_size,
        ) {
            Ok(body) => body,
            Err(reason) => {
                tracing::warn!(
                    "Rejected oversized request body from {}: {}",
                    client_ip,
                    reason
                );
                METRICS
                    .request_body_rejections
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return (StatusCode::PAYLOAD_TOO_LARGE, "Request body too large").into_response();
            }
        }
    };

    if proxy_status == "off" {
        METRICS.record_latency(_request_start.elapsed());
        return (
            StatusCode::NOT_FOUND,
            Html(state.error_pages.get("404").cloned().unwrap_or_default()),
        )
            .into_response();
    }

    if proxy_status != "pass" && !is_whitelisted {
        let settings_arc = {
            let guard = state.settings.read();
            Arc::clone(&*guard)
        };
        let rate_result = check_rate_limit(&client_ip, &host, &settings_arc).await;

        if rate_result.blocked {
            let challenge_cookie = raw_cookie_header
                .as_deref()
                .and_then(|c| extract_cookie_value(c, "bw_challenge"));

            let status = verify_challenge_token(
                challenge_cookie.as_deref(),
                &client_ip,
                &user_agent,
                &challenge_secret,
            );
            match status {
                ChallengeStatus::Invalid | ChallengeStatus::Replayed => {
                    let db = get_db(&host);
                    let _ = db.ban_ip(&client_ip, "forged_challenge_token", None).await;
                    return build_forbidden_response(&state, "403", _request_start);
                }
                ChallengeStatus::Expired | ChallengeStatus::Missing => {
                    let db = get_db(&host);
                    if db.is_banned(&client_ip) {
                        if db.is_temporary_banned(&client_ip) {
                            let captcha_cookie = raw_cookie_header
                                .as_deref()
                                .and_then(|c| extract_cookie_value(c, "bw_captcha"));

                            if captcha_cookie.is_none() {
                                METRICS
                                    .requests_challenged
                                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                METRICS.record_latency(_request_start.elapsed());
                                return build_captcha_response(&state, &challenge_secret);
                            }
                        }
                        return build_forbidden_response(&state, "403", _request_start);
                    }

                    let mut strikes = STRIKE_COUNTER
                        .entry(client_ip.clone())
                        .or_insert_with(|| (0, std::time::Instant::now()));
                    let current = strikes.value().0;
                    if current >= 3 {
                        let db = get_db(&host);
                        let reason = match rate_result.reason {
                            Some(BlockReason::Banned) => "banned",
                            Some(BlockReason::TemporaryBanned) => "temporary_banned",
                            Some(BlockReason::RateLimit) => "rate_limit",
                            Some(BlockReason::GrayZoneBan) => "gray_zone_ban",
                            None => "unknown",
                        };
                        let _ = db.ban_ip_temporary(&client_ip, reason).await;
                        METRICS
                            .requests_challenged
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        METRICS.record_latency(_request_start.elapsed());
                        return build_captcha_response(&state, &challenge_secret);
                    }
                    strikes.value_mut().0 += 1;
                    strikes.value_mut().1 = std::time::Instant::now();
                    METRICS
                        .requests_challenged
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    METRICS.record_latency(_request_start.elapsed());
                    return build_challenge_response(
                        &state,
                        &client_ip,
                        &user_agent,
                        &challenge_secret,
                    );
                }
                ChallengeStatus::Valid => {}
            }
        }

        let reputation_score = state
            .reputation_aggregator
            .aggregate(&client_ip, &state.reputation_manager)
            .await;

        let normalized_score = reputation_score.score * 100.0;
        if normalized_score > 70.0 {
            let db = get_db(&host);
            let _ = db.ban_ip(&client_ip, "bad_ip_reputation", None).await;
            return build_forbidden_response(&state, "403", _request_start);
        }

        let mut headers_with_reputation = headers.clone();
        headers_with_reputation.insert(
            "x-ip-reputation-score".to_string(),
            normalized_score.to_string(),
        );

        // CC attack detection (independent from rate limiting).
        // Snapshot settings via Arc clone: lock released immediately, never held across await.
        let cc_settings = {
            let guard = state.settings.read();
            Arc::clone(&*guard)
        };
        let cc_result = check_cc_attack(&client_ip, &path, &user_agent, &cc_settings);
        if cc_result.is_attack {
            let db = get_db(&host);
            let reason_str = match cc_result.reason {
                Some(BlockReason::GrayZoneBan) => "gray_zone_ban",
                Some(BlockReason::Banned) => "cc_attack",
                _ => "cc_attack",
            };
            if cc_result.should_ban {
                let _ = db.ban_ip(&client_ip, reason_str, Some(10)).await;
                tracing::warn!(
                    "[CC] {} blocked for CC attack pattern (strike_count={}, reason={:?})",
                    client_ip,
                    cc_result.strike_count,
                    cc_result.reason
                );
                return build_forbidden_response(&state, "403", _request_start);
            }
            tracing::info!(
                "[CC] {} CC feature strike {} recorded (below strike limit)",
                client_ip,
                cc_result.strike_count
            );
        }

        let (file_safe, file_msg) = check_file_security(
            &decoded_body,
            &headers,
            upload_max_size,
            &upload_allowed_extensions,
        );
        if !file_safe {
            let db = get_db(&host);
            let _ = db.ban_ip(&client_ip, &file_msg, None).await;
            return build_forbidden_response(&state, "403", _request_start);
        }

        let mut args_map = HashMap::new();
        if let Some(ref qs) = query_string {
            for (key, value) in form_urlencoded::parse(qs.as_bytes()) {
                args_map.insert(key.into_owned(), value.into_owned());
            }
        }

        let detection = {
            let s = state.settings.read();
            quick_detect_request(
                &path,
                method.as_str(),
                &headers_with_reputation,
                &cookies,
                &decoded_body,
                &args_map,
                &s,
                &host,
            )
        };

        if detection.detection_type == "normal" {
            if let Some(queue) = state.async_detection_queue.as_ref() {
                let task = DetectionTask {
                    request_id: request_id.clone(),
                    host: host.clone(),
                    url: path.clone(),
                    method: method.as_str().to_string(),
                    headers: Arc::new(headers.clone()),
                    cookies: Arc::new(cookies.clone()),
                    body: Arc::new(decoded_body.clone()),
                    // Detection has finished reading args_map, so transfer ownership
                    // into the task rather than cloning every query key and value.
                    args: Arc::new(args_map),
                };

                let _ = queue.submit(task).await;
            }
        }

        if detection.detection_type != "normal" {
            let log_entry = build_log_entry(
                &request_id,
                &build_snapshot(
                    &client_ip,
                    method.as_str(),
                    &path,
                    &headers,
                    &cookies,
                    &decoded_body,
                    &query_string,
                ),
                &detection,
                403,
            );
            create_session(&request_id, &host, log_entry);

            if proxy_status == "on" {
                METRICS
                    .requests_blocked
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return build_forbidden_response(&state, "403", _request_start);
            }
        }
    }

    let settings_arc = {
        let guard = state.settings.read();
        Arc::clone(&*guard)
    };
    let forward_result = forward_request(
        &target_base,
        &path,
        method.as_str(),
        &headers,
        &decoded_body,
        &cookies,
        query_string.as_deref(),
        &settings_arc,
    )
    .await;

    let forward_result = match forward_result {
        Ok(result) => result,
        Err(e) => {
            tracing::error!("Forward error: {}", e);
            METRICS.record_latency(_request_start.elapsed());
            return (
                StatusCode::BAD_GATEWAY,
                Html(state.error_pages.get("500").cloned().unwrap_or_default()),
            )
                .into_response();
        }
    };

    if proxy_status != "pass" {
        let log_entry = build_log_entry(
            &request_id,
            &build_snapshot(
                &client_ip,
                method.as_str(),
                &path,
                &headers,
                &cookies,
                &decoded_body,
                &query_string,
            ),
            &crate::core::engine::waf_engine::DetectionResult::normal(),
            forward_result.status,
        );
        create_session(&request_id, &host, log_entry);
    }

    let content_type = forward_result
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.clone())
        .unwrap_or_default();

    let mut response = Response::builder().status(forward_result.status);
    for (key, value) in &forward_result.headers {
        // content-length is always wrong after WAF processing (body may be
        // re-compressed by the CompressionLayer); content-encoding is kept so
        // encodings reqwest did not decode pass through decodable.
        if key.eq_ignore_ascii_case("content-length") {
            continue;
        }
        response = response.header(key.as_str(), value.as_str());
    }

    let body_result = match forward_result.body {
        ForwardBody::Buffered(content) => {
            let mut final_content = content;
            if content_type.contains("text/html") {
                final_content = inject_beacon(&final_content, &request_id, &dashboard_path);
            }
            response.body(Body::from(final_content))
        }
        ForwardBody::Streaming(upstream) => {
            // Large or non-HTML responses stream through unbuffered.
            response.body(Body::from_stream(upstream.bytes_stream()))
        }
    };

    METRICS
        .requests_passed
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    METRICS.record_latency(_request_start.elapsed());

    match body_result {
        Ok(resp) => resp,
        Err(e) => {
            tracing::error!("Failed to build response: {}", e);
            Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(Body::from("Internal Server Error"))
                .expect("Failed to build error response")
        }
    }
}

fn extract_headers(headers: &HeaderMap) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for (key, value) in headers.iter() {
        if let Ok(v) = value.to_str() {
            map.insert(key.as_str().to_string(), v.to_string());
        }
    }
    map
}

fn extract_cookies(headers: &HeaderMap) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Some(cookie_header) = headers.get("cookie").and_then(|v| v.to_str().ok()) {
        for pair in cookie_header.split(';') {
            let pair = pair.trim();
            if let Some((key, value)) = pair.split_once('=') {
                map.insert(key.trim().to_string(), value.trim().to_string());
            }
        }
    }
    map
}

fn extract_cookie_value(cookie_str: &str, name: &str) -> Option<String> {
    for pair in cookie_str.split(';') {
        let pair = pair.trim();
        if let Some((key, value)) = pair.split_once('=') {
            if key.trim() == name {
                return Some(value.trim().to_string());
            }
        }
    }
    None
}

fn build_snapshot(
    ip: &str,
    method: &str,
    url: &str,
    headers: &HashMap<String, String>,
    cookies: &HashMap<String, String>,
    body: &[u8],
    query_string: &Option<String>,
) -> HashMap<String, serde_json::Value> {
    let mut map = HashMap::new();
    map.insert("remote_addr".to_string(), serde_json::json!(ip));
    map.insert("method".to_string(), serde_json::json!(method));
    map.insert("url".to_string(), serde_json::json!(url));
    map.insert("headers".to_string(), serde_json::json!(headers));
    map.insert("cookies".to_string(), serde_json::json!(cookies));
    map.insert(
        "data".to_string(),
        serde_json::json!(String::from_utf8_lossy(body).to_string()),
    );
    if let Some(qs) = query_string {
        map.insert("args".to_string(), serde_json::json!(qs));
    }
    map
}

fn check_file_security(
    body: &[u8],
    headers: &HashMap<String, String>,
    upload_max_size: usize,
    upload_allowed_extensions: &std::collections::HashSet<String>,
) -> (bool, String) {
    let content_type = headers
        .get("content-type")
        .map(|v| v.to_string())
        .unwrap_or_default();

    if !content_type.contains("multipart/form-data") {
        if body.len() > upload_max_size {
            return (false, "upload_size_exceeded".to_string());
        }
        return (true, String::new());
    }

    if body.len() > upload_max_size {
        return (false, "upload_size_exceeded".to_string());
    }

    let body_str = String::from_utf8_lossy(body);
    for filename in extract_filenames_from_multipart(&body_str) {
        // The allowlist stores dotted lowercase extensions (".jpg"); normalize
        // the extracted extension the same way before comparing, otherwise
        // every legitimate upload with a filename is rejected.
        let ext = std::path::Path::new(&filename)
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| format!(".{}", e.to_lowercase()))
            .unwrap_or_default();
        if !ext.is_empty() && !upload_allowed_extensions.contains(&ext) {
            return (false, format!("forbidden_extension:{}", ext));
        }
    }

    (true, String::new())
}

static FILENAME_RE: once_cell::sync::Lazy<regex::Regex> = once_cell::sync::Lazy::new(|| {
    regex::Regex::new(r#"filename="([^"]+)""#).expect("filename regex is valid")
});

fn extract_filenames_from_multipart(body: &str) -> Vec<String> {
    let mut filenames = Vec::new();
    for cap in FILENAME_RE.captures_iter(body) {
        if let Some(m) = cap.get(1) {
            filenames.push(m.as_str().to_string());
        }
    }
    filenames
}

fn inject_beacon(content: &[u8], request_id: &str, dashboard_path: &str) -> Vec<u8> {
    let html = String::from_utf8_lossy(content);
    if !html.contains("<body") {
        return content.to_vec();
    }

    // Serve the beacon through the dashboard route prefix so the browser hits
    // the WAF's own handler instead of proxying the path to the upstream.
    let beacon_script = format!(
        r#"<script src="{}/scripts/biubo/beacon.js" data-request-id="{}"></script>"#,
        dashboard_path, request_id
    );

    if let Some(pos) = html.rfind("</body>") {
        let mut result = html.into_owned();
        result.insert_str(pos, &beacon_script);
        return result.into_bytes();
    }

    content.to_vec()
}

fn build_challenge_response(
    state: &Arc<AppState>,
    ip: &str,
    ua: &str,
    challenge_secret: &str,
) -> Response {
    let token = get_challenge_token(ip, ua, challenge_secret);
    let html = state
        .error_pages
        .get("challenge")
        .cloned()
        .unwrap_or_else(|| "<h1>Challenge Required</h1>".to_string());

    (
        StatusCode::FORBIDDEN,
        [(
            "Set-Cookie",
            format!("bw_challenge={}; Path=/; HttpOnly", token),
        )],
        Html(html),
    )
        .into_response()
}

fn build_captcha_response(state: &Arc<AppState>, _challenge_secret: &str) -> Response {
    let html = state
        .error_pages
        .get("captcha")
        .cloned()
        .unwrap_or_else(|| "<h1>Captcha Required</h1>".to_string());

    (StatusCode::FORBIDDEN, Html(html)).into_response()
}

fn build_forbidden_response(
    state: &Arc<AppState>,
    code: &str,
    start: std::time::Instant,
) -> Response {
    METRICS
        .requests_blocked
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    METRICS.record_latency(start.elapsed());

    let html = state
        .error_pages
        .get(code)
        .cloned()
        .unwrap_or_else(|| format!("<h1>{} Error</h1>", code));

    let status = match code {
        "403" => StatusCode::FORBIDDEN,
        "429" => StatusCode::TOO_MANY_REQUESTS,
        _ => StatusCode::FORBIDDEN,
    };

    (status, Html(html)).into_response()
}

/// Starts a background garbage-collection worker for strike counters.
///
/// # Design rationale: why `std::thread::spawn` instead of `tokio::task::spawn`
///
/// - The worker performs only synchronous DashMap operations (`retain` with a
///   deadline comparison) -- no async calls are involved.
/// - Running on a dedicated OS thread keeps the 1-hour-long sleep cycle off the
///   tokio runtime, avoiding unnecessary task bookkeeping for maintenance work
///   that runs once per hour.
/// - This is consistent with the pattern used by all other GC workers in the
///   codebase (rate_limit, challenge token, WAF cache).
pub fn start_strike_gc_worker() {
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
        let now = std::time::Instant::now();
        STRIKE_COUNTER.retain(|_, (_, instant)| now.duration_since(*instant).as_secs() < 3600);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allowed() -> std::collections::HashSet<String> {
        ["jpg", "png", "zip", "gz"]
            .iter()
            .map(|e| format!(".{}", e))
            .collect()
    }

    fn multipart_with(filename: &str) -> Vec<u8> {
        format!(
            "--boundary\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{}\"\r\n\r\nDATA\r\n--boundary--\r\n",
            filename
        )
        .into_bytes()
    }

    #[test]
    fn upload_extension_matching_is_dotted_and_case_insensitive() {
        let allow = allowed();
        let max = 1024 * 1024;
        let multipart_headers = |ct: &str| {
            let mut h = HashMap::new();
            h.insert("content-type".to_string(), ct.to_string());
            h
        };

        // Legitimate uploads must pass (regression: dotted allowlist vs bare
        // extension comparison rejected every named file).
        assert!(check_file_security(
            &multipart_with("photo.jpg"),
            &multipart_headers("multipart/form-data; boundary=boundary"),
            max,
            &allow
        )
        .0);
        assert!(check_file_security(
            &multipart_with("PHOTO.JPG"),
            &multipart_headers("multipart/form-data; boundary=boundary"),
            max,
            &allow
        )
        .0);
        assert!(check_file_security(
            &multipart_with("a.tar.gz"),
            &multipart_headers("multipart/form-data; boundary=boundary"),
            max,
            &allow
        )
        .0);

        // Dangerous extensions must be rejected.
        let (safe, msg) = check_file_security(
            &multipart_with("evil.exe"),
            &multipart_headers("multipart/form-data; boundary=boundary"),
            max,
            &allow,
        );
        assert!(!safe);
        assert!(msg.contains("forbidden_extension:.exe"));

        // Files without an extension are not extension-blocked.
        assert!(check_file_security(
            &multipart_with("README"),
            &multipart_headers("multipart/form-data; boundary=boundary"),
            max,
            &allow
        )
        .0);

        // Oversized bodies are rejected regardless of extension.
        let big = vec![b'x'; (max + 1) as usize];
        assert!(!check_file_security(
            &big,
            &multipart_headers("multipart/form-data; boundary=boundary"),
            max,
            &allow
        )
        .0);
    }
}
