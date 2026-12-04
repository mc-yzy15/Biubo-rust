use std::collections::HashMap;

use crate::config::settings::Settings;
use crate::utils::http_utils::STRIP_RESP_HEADERS;
use crate::utils::url_validator::{resolve_safe_target, UrlValidationResult};

static HTTP_CLIENT: once_cell::sync::Lazy<Result<reqwest::Client, String>> =
    once_cell::sync::Lazy::new(build_http_client);

static PINNED_HTTP_CLIENTS: once_cell::sync::Lazy<moka::sync::Cache<String, reqwest::Client>> =
    once_cell::sync::Lazy::new(|| {
        moka::sync::Cache::builder()
            .max_capacity(256)
            .time_to_idle(std::time::Duration::from_secs(60))
            .build()
    });

const MAX_SEND_RETRIES: usize = 2;
const RETRY_BACKOFF_BASE: std::time::Duration = std::time::Duration::from_millis(25);

fn is_idempotent_method(method: &reqwest::Method) -> bool {
    matches!(
        *method,
        reqwest::Method::GET
            | reqwest::Method::HEAD
            | reqwest::Method::OPTIONS
            | reqwest::Method::TRACE
            | reqwest::Method::PUT
            | reqwest::Method::DELETE
    )
}

fn should_retry_send_error(is_connect: bool, is_timeout: bool, idempotent: bool) -> bool {
    // A connection-establishment failure occurs before an HTTP request can be
    // delivered. A timeout is ambiguous, so retry it only for idempotent methods.
    is_connect || (is_timeout && idempotent)
}

fn build_http_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(30))
        .connect_timeout(std::time::Duration::from_secs(5))
        .pool_max_idle_per_host(20)
        .pool_idle_timeout(std::time::Duration::from_secs(90))
        .build()
        .map_err(|e| format!("Failed to build HTTP client: {}", e))
}

const WSGI_FORBIDDEN_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "content-length",
    // The WAF always forwards the decoded request body, so the original
    // body compression header must not leak upstream.
    "content-encoding",
];

/// HTML responses up to this size are buffered so the beacon injection can
/// rewrite them; anything larger (and all non-HTML responses) streams.
const INJECT_BUFFER_LIMIT: u64 = 2 * 1024 * 1024;

pub enum ForwardBody {
    /// Fully buffered body: HTML responses that may receive the beacon
    /// injection. Bounded by [`INJECT_BUFFER_LIMIT`] when the upstream
    /// declares its size.
    Buffered(Vec<u8>),
    /// Unbuffered passthrough: large files and non-HTML responses never
    /// occupy request-path memory.
    Streaming(reqwest::Response),
}

pub struct ForwardResult {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: ForwardBody,
}

#[allow(clippy::too_many_arguments)]
pub async fn forward_request(
    target_base: &str,
    path: &str,
    method: &str,
    headers: &HashMap<String, String>,
    data: &[u8],
    cookies: &HashMap<String, String>,
    query_string: Option<&str>,
    settings: &Settings,
) -> Result<ForwardResult, Box<dyn std::error::Error + Send + Sync>> {
    let trimmed_path = path.trim_start_matches('/');
    let path_segment = if trimmed_path.is_empty() {
        ""
    } else {
        trimmed_path
    };
    let separator = if path_segment.is_empty() { "" } else { "/" };
    let target_url = format!(
        "{}{}{}{}",
        target_base.trim_end_matches('/'),
        separator,
        path_segment,
        query_string.map(|q| format!("?{}", q)).unwrap_or_default()
    );

    let mut req_headers = headers.clone();

    for key in WSGI_FORBIDDEN_HEADERS {
        req_headers.remove(*key);
    }

    if !settings.host_forward {
        if let Ok(parsed) = url::Url::parse(target_base) {
            if let Some(host) = parsed.host_str() {
                req_headers.insert("Host".to_string(), host.to_string());
            }
        }
    }
    // NOTE: do not force an Accept-Encoding header. reqwest (with the
    // gzip/brotli/deflate features) negotiates compression and transparently
    // decodes responses; the client's own header flows through for encodings
    // reqwest cannot decode (they pass through with their Content-Encoding
    // header intact).

    let parsed_target = url::Url::parse(&target_url)?;
    let host = parsed_target
        .host_str()
        .ok_or_else(|| "Target URL has no host".to_string())?;

    // SSRF guard. When the operator does not trust private backends, resolve
    // and classify the target before any connection is made; the validated
    // address set then pins the outbound client against DNS rebinding.
    let client = if settings.trust_private_backends {
        HTTP_CLIENT
            .as_ref()
            .cloned()
            .map_err(|e| format!("HTTP client initialization failed: {}", e))?
    } else {
        let safe_addresses = match resolve_safe_target(&target_url).await {
            Ok(addresses) => addresses,
            Err(validation) => {
                let reason = match validation {
                    UrlValidationResult::PrivateIp => "private IP address".to_string(),
                    UrlValidationResult::Localhost => "localhost".to_string(),
                    UrlValidationResult::LinkLocal => "link-local address".to_string(),
                    UrlValidationResult::Reserved => "reserved address".to_string(),
                    UrlValidationResult::DnsResolvesToPrivate => {
                        "DNS resolves to private IP".to_string()
                    }
                    UrlValidationResult::InvalidUrl => "invalid URL".to_string(),
                };
                tracing::warn!("SSRF attempt blocked: {} -> {}", target_url, reason);
                return Err(
                    format!("SSRF attempt detected: target URL resolves to {}", reason).into(),
                );
            }
        };

        if host.parse::<std::net::IpAddr>().is_ok() {
            HTTP_CLIENT
                .as_ref()
                .cloned()
                .map_err(|e| format!("HTTP client initialization failed: {}", e))?
        } else {
            if safe_addresses.is_empty() {
                return Err("DNS target resolved to no addresses".into());
            }
            // Key the client by the exact validated DNS result set. If DNS changes,
            // the new request cannot reuse a client pinned to stale addresses.
            let cache_key = format!(
                "{}:{}:{:?}",
                host.to_ascii_lowercase(),
                parsed_target.port_or_known_default().unwrap_or_default(),
                safe_addresses
            );
            if let Some(client) = PINNED_HTTP_CLIENTS.get(&cache_key) {
                client
            } else {
                let client = reqwest::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .timeout(std::time::Duration::from_secs(30))
                    .connect_timeout(std::time::Duration::from_secs(5))
                    .pool_max_idle_per_host(20)
                    .pool_idle_timeout(std::time::Duration::from_secs(90))
                    .resolve_to_addrs(host, &safe_addresses)
                    .build()?;
                PINNED_HTTP_CLIENTS.insert(cache_key, client.clone());
                client
            }
        }
    };

    let req_method = method.parse::<reqwest::Method>()?;
    let idempotent = is_idempotent_method(&req_method);
    let cookie_header = if cookies.is_empty() {
        None
    } else {
        Some(
            cookies
                .iter()
                .map(|(key, value)| format!("{}={}", key, value))
                .collect::<Vec<_>>()
                .join("; "),
        )
    };

    let mut retries = 0;
    let resp = loop {
        let mut req_builder = client.request(req_method.clone(), &target_url);

        for (key, value) in &req_headers {
            req_builder = req_builder.header(key.as_str(), value.as_str());
        }

        if let Some(cookie_header) = &cookie_header {
            req_builder = req_builder.header("Cookie", cookie_header);
        }

        let result = req_builder.body(data.to_vec()).send().await;
        match result {
            Ok(resp) => break resp,
            Err(error)
                if retries < MAX_SEND_RETRIES
                    && should_retry_send_error(
                        error.is_connect(),
                        error.is_timeout(),
                        idempotent,
                    ) =>
            {
                let delay = RETRY_BACKOFF_BASE * (retries as u32 + 1);
                retries += 1;
                tracing::debug!(
                    target = %target_url,
                    method = %req_method,
                    retry = retries,
                    max_retries = MAX_SEND_RETRIES,
                    ?delay,
                    error = %error,
                    "Retrying upstream request after a pre-response transport error"
                );
                tokio::time::sleep(delay).await;
            }
            Err(error) => return Err(error.into()),
        }
    };

    let status = resp.status().as_u16();

    let resp_headers: Vec<(String, String)> = resp
        .headers()
        .iter()
        .filter(|(name, _)| {
            !STRIP_RESP_HEADERS
                .iter()
                .any(|s| name.as_str().eq_ignore_ascii_case(s))
        })
        .map(|(name, value)| {
            (
                name.as_str().to_string(),
                value.to_str().unwrap_or("").to_string(),
            )
        })
        .collect();

    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let content_length = resp
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());

    let body = if content_type.contains("text/html")
        && content_length.map(|l| l <= INJECT_BUFFER_LIMIT).unwrap_or(true)
    {
        ForwardBody::Buffered(resp.bytes().await?.to_vec())
    } else {
        ForwardBody::Streaming(resp)
    };

    Ok(ForwardResult {
        status,
        headers: resp_headers,
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::{is_idempotent_method, should_retry_send_error, MAX_SEND_RETRIES};

    #[test]
    fn retries_connection_failures_for_any_method() {
        assert!(should_retry_send_error(true, false, false));
        assert!(should_retry_send_error(true, true, false));
    }

    #[test]
    fn retries_timeouts_only_for_idempotent_methods() {
        assert!(should_retry_send_error(false, true, true));
        assert!(!should_retry_send_error(false, true, false));
        assert!(!should_retry_send_error(false, false, true));
    }

    #[test]
    fn identifies_http_idempotent_methods() {
        for method in ["GET", "HEAD", "OPTIONS", "TRACE", "PUT", "DELETE"] {
            assert!(is_idempotent_method(&method.parse().unwrap()), "{method}");
        }
        for method in ["POST", "PATCH"] {
            assert!(!is_idempotent_method(&method.parse().unwrap()), "{method}");
        }
    }

    #[test]
    fn retry_count_is_finite() {
        assert_eq!(MAX_SEND_RETRIES, 2);
    }
}
