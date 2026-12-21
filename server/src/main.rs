mod acme;
mod acme_limits;
mod alloc;
mod api;
mod auth;
mod ca;
mod certs;
mod cloudflare;
mod config;
mod http;
mod http3;
mod limits;
mod login_guard;
mod metrics;
mod protocols;
mod proxy;
mod state;
mod store;
#[cfg(test)]
mod test_support;
mod tls;
mod upstream;
mod util;

use std::{
    collections::HashSet,
    net::SocketAddr,
    sync::{Arc, Mutex},
};

use anyhow::{Context, Result};
use axum::{
    extract::ConnectInfo, http::header, response::IntoResponse, routing::get, Extension, Router,
};
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::{
    client::legacy::Client,
    rt::{TokioExecutor, TokioIo},
};
use tokio::net::TcpListener;
use tokio_rustls::rustls;
use tower::ServiceExt;
use tower_http::{
    compression::CompressionLayer,
    services::{ServeDir, ServeFile},
};

use crate::{
    acme::ChallengeStore,
    auth::{hash_password, Sessions},
    ca::InternalCa,
    certs as cert_manager,
    config::Config,
    proxy::RouteTable,
    state::AppState,
    store::Store,
    tls::CertStore,
};

#[tokio::main]
async fn main() -> Result<()> {
    // Antes de crear trabajo pesado: limita las arenas del allocator.
    alloc::tune();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,hyper=warn,rustls=warn".into()),
        )
        .init();

    tls::install_crypto_provider();

    let config = Arc::new(Config::from_env()?);
    config.ensure_dirs()?;

    // Recorre el catálogo de capacidades por versión HTTP (documentación viva).
    protocols::log_capabilities(config.http3);

    let store = Arc::new(Store::open(&config.state_file())?);
    bootstrap_admin(&config, &store)?;

    let ca = Arc::new(InternalCa::load_or_create(&config.ca_dir())?);
    let certs = Arc::new(CertStore::new(ca.clone()));
    let tls_configs = Arc::new(tls::TlsConfigs::new(certs.clone()));
    let routes = Arc::new(RouteTable::new());
    let sessions = Arc::new(Sessions::new());
    let challenges = Arc::new(ChallengeStore::new());
    let metrics = Arc::new(metrics::Metrics::new());
    let login_guard = Arc::new(login_guard::LoginGuard::new());
    let connection_limits =
        limits::ConnectionLimits::new(config.max_connections, config.max_connections_per_ip);

    let https_client = http::https_client();
    let proxy_connector = HttpsConnectorBuilder::new()
        .with_webpki_roots()
        .https_or_http()
        .enable_http1()
        .enable_http2()
        .build();
    let proxy_client: Client<_, axum::body::Body> =
        Client::builder(TokioExecutor::new()).build(proxy_connector);
    let proxy_client_insecure = http::insecure_proxy_client();

    let state = AppState {
        config: config.clone(),
        store: store.clone(),
        sessions: sessions.clone(),
        routes: routes.clone(),
        certs: certs.clone(),
        tls: tls_configs.clone(),
        ca: ca.clone(),
        challenges: challenges.clone(),
        metrics: metrics.clone(),
        login_guard: login_guard.clone(),
        https_client: https_client.clone(),
        proxy_client,
        proxy_client_insecure,
        issuing: Arc::new(Mutex::new(HashSet::new())),
        host_auth: Arc::new(crate::state::AuthFailures::default()),
        rate_limiter: Arc::new(crate::state::RateLimiter::default()),
        streams: Arc::new(crate::upstream::StreamManager::default()),
        connections: connection_limits.clone(),
    };

    // Levanta los listeners TCP/UDP de las reglas guardadas.
    let stream_idle = (config.body_idle_timeout_secs > 0)
        .then(|| std::time::Duration::from_secs(config.body_idle_timeout_secs));
    for (id, err) in state.streams.reload(
        state.store.list_streams(),
        state.connections.clone(),
        stream_idle,
    ) {
        tracing::warn!(stream = id, %err, "no se pudo iniciar el stream");
    }

    cert_manager::reload_all(&state).context("cargando rutas y certificados iniciales")?;
    cert_manager::reconcile_auto(&state);
    cert_manager::spawn_renewer(state.clone());

    // ---------- UI + API de administración ----------
    let ui_dir = config.ui_dir.clone();
    let index = ui_dir.join("index.html");
    let ui_service = ServeDir::new(&ui_dir).not_found_service(ServeFile::new(&index));
    let admin_app = api::router(state.clone())
        .route("/favicon.ico", get(favicon))
        .fallback_service(ui_service)
        // El wasm son ~1,2 MB: gzip/brotli lo baja a ~300-400 KB en la descarga.
        .layer(CompressionLayer::new().gzip(true).br(true));
    let admin_listener = TcpListener::bind(config.admin_addr)
        .await
        .with_context(|| format!("no se pudo escuchar en {}", config.admin_addr))?;
    let admin_addr = config.admin_addr;
    // Necesario para que el login conozca la IP del cliente (rate limit).
    let admin_service = admin_app.into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move {
        if let Err(err) = axum::serve(admin_listener, admin_service).await {
            tracing::error!(%err, "servidor de administración detenido");
        }
    });

    // ---------- proxy HTTP ----------
    let http_app = Router::new()
        .fallback(proxy::handle)
        .layer(Extension(proxy::Scheme::Http))
        .with_state(state.clone());
    let http_listener = TcpListener::bind(config.http_addr)
        .await
        .with_context(|| format!("no se pudo escuchar en {}", config.http_addr))?;
    let http_addr = config.http_addr;
    tokio::spawn(async move {
        let service = http_app.into_make_service_with_connect_info::<SocketAddr>();
        if let Err(err) = axum::serve(http_listener, service).await {
            tracing::error!(%err, "proxy HTTP detenido");
        }
    });

    // ---------- proxy HTTPS ----------
    let https_app = Router::new()
        .fallback(proxy::handle)
        .layer(Extension(proxy::Scheme::Https))
        .with_state(state.clone());
    let https_listener = TcpListener::bind(config.https_addr)
        .await
        .with_context(|| format!("no se pudo escuchar en {}", config.https_addr))?;
    let https_addr = config.https_addr;

    // HTTP/3 opcional: mismo router, otro transporte (UDP/QUIC).
    if config.http3 {
        let app = https_app.clone();
        let tls = tls_configs.default_config();
        let addr = https_addr;
        let idle = config.body_idle_timeout_secs;
        let max_body = config.http3_max_body_bytes;
        let limits = connection_limits.clone();
        tokio::spawn(async move {
            if let Err(err) = http3::serve(addr, app, tls, idle, limits, max_body).await {
                tracing::error!(%err, "HTTP/3 detenido");
            }
        });
    }

    tokio::spawn(accept_tls(
        https_listener,
        tls_configs,
        https_app,
        config.clone(),
        connection_limits,
    ));

    tracing::info!(
        admin = %admin_addr,
        http = %http_addr,
        https = %https_addr,
        data = %config.data_dir.display(),
        "FerroProxy en marcha"
    );

    tokio::signal::ctrl_c().await?;
    tracing::info!("apagando FerroProxy");
    Ok(())
}

/// Favicon del panel: el logo del proyecto (evita que /favicon.ico caiga en index.html).
/// `from_static` sirve los bytes embebidos sin copiarlos en cada petición.
async fn favicon() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "image/x-icon")],
        axum::body::Body::from(
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../ui/assets/favicon.ico"
            ))
            .as_slice(),
        ),
    )
}

fn bootstrap_admin(config: &Config, store: &Store) -> Result<()> {
    let existing = store.user(&config.admin_user);

    let password = match (&config.admin_password, &existing) {
        (Some(password), _) => Some(password.clone()),
        (None, Some(_)) => None,
        (None, None) => {
            let password = util::random_token(9);
            tracing::warn!(
                user = %config.admin_user,
                password = %password,
                "primer arranque: usuario de administración creado; guarda esta contraseña"
            );
            Some(password)
        }
    };

    if let Some(password) = password {
        let hash = hash_password(&password)?;
        store.upsert_user(&config.admin_user, hash)?;
    }
    Ok(())
}

async fn accept_tls(
    listener: TcpListener,
    tls: Arc<tls::TlsConfigs>,
    app: Router,
    config: Arc<Config>,
    limits: limits::ConnectionLimits,
) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(value) => value,
            Err(err) => {
                tracing::warn!(%err, "error aceptando conexión TLS");
                continue;
            }
        };
        // Backpressure: si se superó un tope global o por IP, se cierra ya.
        let Some(permit) = limits.try_acquire(peer.ip()) else {
            tracing::debug!(
                %peer,
                active = limits.active(),
                "conexión rechazada por límite de conexiones"
            );
            continue;
        };
        let tls = tls.clone();
        let app = app.clone();
        let config = config.clone();
        tokio::spawn(async move {
            let _permit = permit;

            // 1) Handshake TLS con timeout: un cliente lento no retiene el cupo.
            let handshake = async {
                let hello = tokio_rustls::LazyConfigAcceptor::new(
                    rustls::server::Acceptor::default(),
                    stream,
                )
                .await?;
                let config = tls.config_for(hello.client_hello().server_name());
                hello.into_stream(config).await
            };
            let tls_stream = match limits::with_timeout::<_, _, std::io::Error>(
                config.tls_handshake_secs,
                handshake,
            )
            .await
            {
                Ok(stream) => stream,
                Err(err) => {
                    tracing::debug!(%err, "handshake TLS fallido");
                    return;
                }
            };

            // ¿El handshake verificó un certificado de cliente? (solo si el SNI
            // correspondía a un host mTLS).
            let has_client_cert = tls_stream
                .get_ref()
                .1
                .peer_certificates()
                .is_some_and(|certs| !certs.is_empty());

            // 2) IO con timeout de inactividad y plazo para la primera petición.
            let idle = (config.body_idle_timeout_secs > 0)
                .then(|| std::time::Duration::from_secs(config.body_idle_timeout_secs));
            let first_request = (config.first_request_secs > 0)
                .then(|| std::time::Duration::from_secs(config.first_request_secs));
            let io = limits::IdleTimeoutIo::new(tls_stream, idle, first_request);
            let progress = io.progress();
            let io = TokioIo::new(io);

            let service = hyper::service::service_fn(
                move |mut request: hyper::Request<hyper::body::Incoming>| {
                    let app = app.clone();
                    let progress = progress.clone();
                    request.extensions_mut().insert(ConnectInfo(peer));
                    request
                        .extensions_mut()
                        .insert(crate::proxy::ClientCertPresent(has_client_cert));
                    async move {
                        let request = request.map(axum::body::Body::new);
                        let response = app.oneshot(request).await;
                        // Cabeceras ya parseadas: rige solo el idle normal.
                        progress.mark_served();
                        response
                    }
                },
            );

            // 3) Timeout de cabeceras (HTTP/1.1), keepalive y límites de HTTP/2.
            let mut builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
            if config.header_timeout_secs > 0 {
                let mut http1 = builder.http1();
                http1.timer(hyper_util::rt::TokioTimer::new());
                http1.header_read_timeout(std::time::Duration::from_secs(
                    config.header_timeout_secs,
                ));
            }
            {
                let mut http2 = builder.http2();
                http2.max_concurrent_streams(128);
                if config.max_header_bytes > 0 {
                    http2.max_header_list_size(config.max_header_bytes);
                }
                if config.h2_keepalive_secs > 0 {
                    http2.timer(hyper_util::rt::TokioTimer::new());
                    http2.keep_alive_interval(std::time::Duration::from_secs(
                        config.h2_keepalive_secs,
                    ));
                    if config.h2_keepalive_timeout_secs > 0 {
                        http2.keep_alive_timeout(std::time::Duration::from_secs(
                            config.h2_keepalive_timeout_secs,
                        ));
                    }
                }
            }
            if let Err(err) = builder.serve_connection_with_upgrades(io, service).await {
                tracing::debug!(%err, "conexión TLS finalizada");
            }
        });
    }
}
