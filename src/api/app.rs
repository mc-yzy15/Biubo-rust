use crate::api::middleware::api_key_auth::api_key_auth_middleware;
use crate::api::middleware::cluster_auth::cluster_api_auth_middleware;
use crate::api::middleware::dashboard_auth::dashboard_auth_middleware;
use crate::api::middleware::internal_auth::internal_api_auth_middleware;
use crate::api::routes;
use crate::api::routes::waf_events::EventBroadcaster;
#[cfg(feature = "cluster-mode")]
use crate::cluster::sync::ConfigSync;
#[cfg(feature = "cluster-mode")]
use crate::cluster::threat_share::ThreatIntelligenceShare;
use crate::config::settings::{Settings, SharedSettings};
use crate::core::engine::async_detection_queue::AsyncDetectionQueue;
use crate::core::reputation::aggregator::ReputationAggregator;
use crate::core::reputation::manager::ReputationManager;
use axum::middleware::from_fn;
use axum::Router;
use std::collections::HashMap;
use std::fs;
use std::sync::Arc;
use tower_http::compression::CompressionLayer;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;

pub type ErrorPages = HashMap<String, String>;

pub struct AppState {
    pub settings: SharedSettings,
    pub error_pages: ErrorPages,
    pub async_detection_queue: Option<AsyncDetectionQueue>,
    pub event_broadcaster: EventBroadcaster,
    pub reputation_aggregator: ReputationAggregator,
    pub reputation_manager: ReputationManager,
}

pub fn create_app_with_async_detection(
    settings: SharedSettings,
    async_detection_queue: AsyncDetectionQueue,
) -> Router {
    build_app_internal(settings, Some(async_detection_queue))
}

fn build_app_internal(
    settings: SharedSettings,
    async_detection_queue: Option<AsyncDetectionQueue>,
) -> Router {
    let error_pages = load_error_pages(&settings.read());
    let event_broadcaster = EventBroadcaster::new();
    let reputation_configs = settings.read().ip_reputation_providers.clone();
    let reputation_manager = ReputationManager::new(&reputation_configs);
    let reputation_aggregator = ReputationAggregator::with_defaults();

    let state = Arc::new(AppState {
        settings: settings.clone(),
        error_pages,
        async_detection_queue,
        event_broadcaster: event_broadcaster.clone(),
        reputation_aggregator,
        reputation_manager,
    });

    #[cfg(feature = "cluster-mode")]
    let cluster_manager = Arc::new(crate::cluster::ClusterManager::new(settings.clone()));
    #[cfg(feature = "cluster-mode")]
    let config_sync = Arc::new(ConfigSync {
        manager: cluster_manager.clone(),
        settings: settings.clone(),
        pending_acks: dashmap::DashMap::new(),
    });
    #[cfg(feature = "cluster-mode")]
    let threat_share = Arc::new(ThreatIntelligenceShare {
        local_blocklist: dashmap::DashMap::new(),
        event_log: dashmap::DashMap::new(),
        event_count: std::sync::atomic::AtomicUsize::new(0),
    });

    let cors = CorsLayer::new()
        .allow_origin(
            settings
                .read()
                .cors_origins
                .iter()
                .filter_map(|o| o.parse().ok())
                .collect::<Vec<_>>(),
        )
        .allow_methods([
            axum::http::Method::GET,
            axum::http::Method::POST,
            axum::http::Method::PUT,
            axum::http::Method::DELETE,
            axum::http::Method::OPTIONS,
            axum::http::Method::PATCH,
            axum::http::Method::HEAD,
        ])
        .allow_headers([
            axum::http::header::CONTENT_TYPE,
            axum::http::header::AUTHORIZATION,
            axum::http::header::ACCEPT,
            axum::http::header::ORIGIN,
            axum::http::HeaderName::from_static("x-requested-with"),
            axum::http::header::COOKIE,
            axum::http::HeaderName::from_static("x-api-key"),
            axum::http::HeaderName::from_static("x-internal-api-key"),
            axum::http::HeaderName::from_static("x-cluster-secret"),
            axum::http::HeaderName::from_static("x-init-token"),
        ]);

    let dashboard_public_routes = routes::dashboard::public_router(state.clone());
    let dashboard_protected_routes = routes::dashboard::protected_router(state.clone());
    let init_routes = routes::init::router(state.clone());
    let proxy_routes = routes::proxy::router(state.clone());
    let waf_api_routes = routes::waf_api::router(state.clone());
    let waf_events_route = routes::waf_events::websocket_events_handler(state.clone());

    let internal_public_routes = routes::internal::public_router(state.clone());
    let internal_data_state = state.clone();
    let internal_data_routes = Router::new()
        .merge(routes::internal::data_router(state.clone()))
        .layer(from_fn(
            move |req: axum::http::Request<axum::body::Body>, next: axum::middleware::Next| {
                let state = internal_data_state.clone();
                async move {
                    internal_api_auth_middleware(
                        axum::extract::State(state),
                        req.headers().clone(),
                        req,
                        next,
                    )
                    .await
                }
            },
        ));

    let dashboard_auth_state = state.clone();
    let dashboard_protected_with_auth = Router::new()
        .merge(dashboard_protected_routes)
        .merge(routes::plugins::router(state.clone()))
        .layer(from_fn(
            move |req: axum::http::Request<axum::body::Body>, next: axum::middleware::Next| {
                let state = dashboard_auth_state.clone();
                async move {
                    dashboard_auth_middleware(
                        axum::extract::State(state),
                        req.headers().clone(),
                        req,
                        next,
                    )
                    .await
                }
            },
        ));

    let api_key_state = state.clone();
    let waf_api_with_auth = Router::new().merge(waf_api_routes).layer(from_fn(
        move |req: axum::http::Request<axum::body::Body>, next: axum::middleware::Next| {
            let state = api_key_state.clone();
            async move {
                api_key_auth_middleware(
                    axum::extract::State(state),
                    req.headers().clone(),
                    req,
                    next,
                )
                .await
            }
        },
    ));

    #[cfg(feature = "cluster-mode")]
    let cm_clone = cluster_manager.clone();
    #[cfg(feature = "cluster-mode")]
    tokio::spawn(async move {
        cm_clone.start_heartbeat_worker().await;
        cm_clone.start_dead_node_detector().await;
        cm_clone.start_discovery_worker().await;
    });

    #[cfg(not(feature = "cluster-mode"))]
    let cluster_routes = axum::Router::new();

    #[cfg(feature = "cluster-mode")]
    let cluster_routes = {
        let cluster_auth_state = state.clone();
        Router::new()
            .merge(routes::cluster::router(
                state.clone(),
                config_sync,
                threat_share,
            ))
            .layer(from_fn(
                move |req: axum::http::Request<axum::body::Body>, next: axum::middleware::Next| {
                    let state = cluster_auth_state.clone();
                    async move {
                        cluster_api_auth_middleware(
                            axum::extract::State(state),
                            req.headers().clone(),
                            req,
                            next,
                        )
                        .await
                    }
                },
            ))
    };

    let app = Router::new()
        .merge(internal_public_routes)
        .merge(internal_data_routes.clone())
        .merge(dashboard_public_routes.clone())
        .merge(dashboard_protected_with_auth.clone())
        .merge(init_routes)
        .merge(proxy_routes)
        .merge(cluster_routes)
        .nest("/api/waf/v1", waf_api_with_auth)
        .merge(waf_events_route);

    // Mirror the dashboard-facing routes under dashboard_path (default
    // /biubo-cgi): the dashboard frontend and the injected beacon script
    // address everything through this prefix. Proxy catch-all, cluster and
    // WAF API routes stay root-only.
    let dashboard_path = {
        let p = settings.read().dashboard_path.trim_end_matches('/').to_string();
        if p.is_empty() || p == "/" {
            None
        } else {
            Some(p)
        }
    };
    let app = match dashboard_path {
        Some(path) => {
            let bundle = Router::new()
                .merge(routes::internal::public_router(state.clone()))
                .merge(internal_data_routes)
                .merge(dashboard_public_routes)
                .merge(dashboard_protected_with_auth)
                .merge(routes::init::router(state.clone()));
            app.nest(&path, bundle)
        }
        None => app,
    };

    app.layer(CompressionLayer::new())
        .layer(TraceLayer::new_for_http())
        .layer(cors)
        .layer(
            // Hard ceiling on handler processing time (upstream forwarding
            // itself is capped at 30s in the forwarder). Note this does not
            // cover slow header reads; deploy behind a proxy or use a
            // TCP-level guard against slowloris for that.
            tower_http::timeout::TimeoutLayer::with_status_code(
                axum::http::StatusCode::GATEWAY_TIMEOUT,
                std::time::Duration::from_secs(60),
            ),
        )
        .with_state(state)
}

fn load_error_pages(settings: &Settings) -> ErrorPages {
    let page_files = [
        ("404", "404.html"),
        ("400", "400.html"),
        ("403", "403.html"),
        ("429", "429.html"),
        ("500", "500.html"),
        ("challenge", "challenge.html"),
        ("captcha", "captcha.html"),
        ("loading", "loading.html"),
    ];

    let mut pages = ErrorPages::new();
    for (key, filename) in &page_files {
        let path = settings.page_root.join(filename);
        match fs::read_to_string(&path) {
            Ok(content) => {
                pages.insert(key.to_string(), content);
            }
            Err(_) => {
                pages.insert(
                    key.to_string(),
                    format!("<h1>{} Error (Template Missing)</h1>", key),
                );
            }
        }
    }
    pages
}
