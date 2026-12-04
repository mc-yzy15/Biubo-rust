use std::collections::HashSet;

use crate::config::settings::IpHeaderConfig;
use crate::utils::url_validator::is_ip_in_range;

static HTTP_CLIENT: std::sync::LazyLock<reqwest::Client> =
    std::sync::LazyLock::new(reqwest::Client::new);

pub static STRIP_RESP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "content-length",
    // NOTE: content-encoding is intentionally NOT stripped. reqwest decodes
    // the encodings it negotiated (gzip/brotli/deflate) and removes the
    // header itself; any encoding it did not decode must reach the client
    // together with its Content-Encoding header so the browser can decode it.
    "server",
    "x-powered-by",
];

/// Resolve the client identity for rate limiting, bans and logging.
///
/// Trust model: header-based extraction (CF-Connecting-IP / X-Real-IP /
/// X-Forwarded-For) is only honored when the direct peer (`remote_addr`) is
/// inside `trusted_proxies`. With no trusted proxies configured the socket
/// address is the only accepted identity — otherwise any client could forge
/// the headers and escape rate limiting or bans entirely.
pub fn get_client_ip_with_trust(
    headers: &axum::http::HeaderMap,
    config: &IpHeaderConfig,
    remote_addr: &str,
) -> String {
    // An empty identity would collapse every request into one shared rate
    // limit/ban bucket; the socket address is always a valid fallback.
    if !config.state {
        return remote_addr.to_string();
    }

    if config.trusted_proxies.is_empty() {
        return remote_addr.to_string();
    }

    let is_trusted = config
        .trusted_proxies
        .iter()
        .any(|cidr| is_ip_in_range(remote_addr, cidr));

    if !is_trusted {
        return remote_addr.to_string();
    }

    for header_name in &config.order {
        if let Some(value) = headers.get(header_name) {
            if let Ok(v) = value.to_str() {
                if header_name == "X-Forwarded-For" {
                    if let Some(first) = v.split(',').next() {
                        return first.trim().to_string();
                    }
                }
                return v.to_string();
            }
        }
    }

    remote_addr.to_string()
}

pub fn is_static_resource(url: &str, extensions: &HashSet<String>) -> bool {
    let parsed = match url::Url::parse(url) {
        Ok(u) => u,
        Err(_) => return false,
    };

    let path = parsed.path().to_lowercase();

    let suffix = match std::path::Path::new(&path).extension() {
        Some(ext) => format!(".{}", ext.to_string_lossy()),
        None => return false,
    };

    if !extensions.contains(&suffix) {
        return false;
    }

    if !path.ends_with(&suffix) {
        return false;
    }

    if !parsed.query().map(|q| q.is_empty()).unwrap_or(true) {
        let decoded =
            percent_encoding::percent_decode_str(parsed.query().unwrap_or("")).decode_utf8_lossy();
        if ['<', '>', '\'', '"', '(', ')']
            .iter()
            .any(|c| decoded.contains(*c))
        {
            return false;
        }
    }

    true
}

pub async fn get_ip_info(ip: &str) -> serde_json::Value {
    let url = format!("https://biubo.zplb.org.cn/api/ip?ip={}", ip);
    match HTTP_CLIENT
        .get(&url)
        .timeout(std::time::Duration::from_secs(5))
        .send()
        .await
    {
        Ok(resp) => match resp.json::<serde_json::Value>().await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("get_ip_info failed for {}: {}", ip, e);
                serde_json::json!({})
            }
        },
        Err(e) => {
            tracing::warn!("get_ip_info failed for {}: {}", ip, e);
            serde_json::json!({})
        }
    }
}

pub async fn get_geo_info(city: &str, country: &str) -> serde_json::Value {
    let queries: Vec<String> = {
        let mut q = Vec::new();
        if !city.is_empty() && !country.is_empty() {
            q.push(format!("{}, {}", city, country));
        }
        if !city.is_empty() {
            q.push(city.to_string());
        }
        if !country.is_empty() {
            q.push(country.to_string());
        }
        q
    };

    for query in queries {
        let url = format!(
            "https://biubo.zplb.org.cn/api/geo?q={}",
            percent_encoding::utf8_percent_encode(&query, percent_encoding::NON_ALPHANUMERIC)
        );
        match HTTP_CLIENT
            .get(&url)
            .timeout(std::time::Duration::from_secs(5))
            .send()
            .await
        {
            Ok(resp) => {
                if let Ok(v) = resp.json::<serde_json::Value>().await {
                    if let Some(results) = v.as_array() {
                        for loc in results {
                            if loc.get("location_type").and_then(|v| v.as_str()) == Some("city") {
                                return serde_json::json!({
                                    "lat": loc.get("latitude").and_then(|v| v.as_f64()).unwrap_or(0.0),
                                    "lon": loc.get("longitude").and_then(|v| v.as_f64()).unwrap_or(0.0)
                                });
                            }
                        }
                        for loc in results {
                            if loc.get("location_type").and_then(|v| v.as_str()) == Some("country")
                            {
                                return serde_json::json!({
                                    "lat": loc.get("latitude").and_then(|v| v.as_f64()).unwrap_or(0.0),
                                    "lon": loc.get("longitude").and_then(|v| v.as_f64()).unwrap_or(0.0)
                                });
                            }
                        }
                    }
                }
            }
            Err(e) => {
                tracing::warn!("get_geo_info failed for {}, {}: {}", city, country, e);
            }
        }
    }

    serde_json::json!({})
}

#[cfg(test)]
pub async fn get_ip_reputation(ip: &str) -> bool {
    let url = format!("https://biubo.zplb.org.cn/api/ip/reputation?ip={}", ip);
    match HTTP_CLIENT
        .get(&url)
        .timeout(std::time::Duration::from_secs(5))
        .send()
        .await
    {
        Ok(resp) => match resp.json::<serde_json::Value>().await {
            Ok(v) => v.get("safe").and_then(|s| s.as_bool()).unwrap_or(false),
            Err(e) => {
                tracing::warn!("get_ip_reputation failed for {}: {}", ip, e);
                false
            }
        },
        Err(e) => {
            tracing::warn!("get_ip_reputation failed for {}: {}", ip, e);
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::settings::IpHeaderConfig;

    fn config(state: bool, trusted: &[&str]) -> IpHeaderConfig {
        IpHeaderConfig {
            state,
            order: vec![
                "CF-Connecting-IP".to_string(),
                "X-Real-IP".to_string(),
                "X-Forwarded-For".to_string(),
            ],
            trusted_proxies: trusted.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn headers(pairs: &[(&str, &str)]) -> axum::http::HeaderMap {
        let mut map = axum::http::HeaderMap::new();
        for (k, v) in pairs {
            map.insert(
                axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                axum::http::HeaderValue::from_str(v).unwrap(),
            );
        }
        map
    }

    #[test]
    fn forged_headers_are_ignored_without_trusted_proxies() {
        let cfg = config(true, &[]);
        let hdrs = headers(&[("CF-Connecting-IP", "6.6.6.6"), ("X-Real-IP", "7.7.7.7")]);
        // Regression: an empty trusted_proxies list used to trust every
        // client-supplied header, letting attackers escape rate limits.
        assert_eq!(
            get_client_ip_with_trust(&hdrs, &cfg, "203.0.113.9"),
            "203.0.113.9"
        );
    }

    #[test]
    fn headers_are_used_only_for_trusted_proxies() {
        let cfg = config(true, &["10.0.0.0/8"]);
        let hdrs = headers(&[("CF-Connecting-IP", "6.6.6.6")]);

        // Peer inside the trusted range -> honor the header.
        assert_eq!(get_client_ip_with_trust(&hdrs, &cfg, "10.1.2.3"), "6.6.6.6");
        // Peer outside the trusted range -> socket address only.
        assert_eq!(
            get_client_ip_with_trust(&hdrs, &cfg, "203.0.113.9"),
            "203.0.113.9"
        );
    }

    #[test]
    fn disabled_state_falls_back_to_socket_address() {
        let cfg = config(false, &["10.0.0.0/8"]);
        let hdrs = headers(&[("CF-Connecting-IP", "6.6.6.6")]);
        // Regression: state=false used to return an empty identity, which
        // collapsed all clients into one shared rate-limit bucket.
        assert_eq!(
            get_client_ip_with_trust(&hdrs, &cfg, "203.0.113.9"),
            "203.0.113.9"
        );
    }

    #[test]
    fn x_forwarded_for_takes_first_hop() {
        let cfg = config(true, &["10.0.0.0/8"]);
        let hdrs = headers(&[("X-Forwarded-For", "6.6.6.6, 10.1.2.3")]);
        assert_eq!(get_client_ip_with_trust(&hdrs, &cfg, "10.1.2.3"), "6.6.6.6");
    }
}
