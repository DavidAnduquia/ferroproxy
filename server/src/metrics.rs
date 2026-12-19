//! Métricas ligeras de los endpoints del panel: tiempo, errores y bytes.
//! Sin dependencias nuevas y sin buffering de respuestas: solo contadores
//! atómicos y el `size_hint` del cuerpo ya construido.

use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Instant,
};

use axum::{
    body::Body,
    extract::{MatchedPath, State},
    http::Request,
    middleware::Next,
    response::Response,
};
use http_body::Body as _;
use serde::Serialize;

#[derive(Default)]
struct RouteMetric {
    requests: AtomicU64,
    errors: AtomicU64,
    total_micros: AtomicU64,
    max_micros: AtomicU64,
    last_micros: AtomicU64,
    bytes: AtomicU64,
}

impl RouteMetric {
    fn record(&self, micros: u64, failed: bool, bytes: u64) {
        self.requests.fetch_add(1, Ordering::Relaxed);
        self.total_micros.fetch_add(micros, Ordering::Relaxed);
        self.bytes.fetch_add(bytes, Ordering::Relaxed);
        self.last_micros.store(micros, Ordering::Relaxed);
        self.max_micros.fetch_max(micros, Ordering::Relaxed);
        if failed {
            self.errors.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[derive(Default)]
pub struct Metrics {
    routes: Mutex<HashMap<String, Arc<RouteMetric>>>,
}

impl Metrics {
    pub fn new() -> Self {
        Self::default()
    }

    fn counter(&self, key: &str) -> Arc<RouteMetric> {
        let mut routes = self.routes.lock().expect("métricas envenenadas");
        routes
            .entry(key.to_string())
            .or_insert_with(|| Arc::new(RouteMetric::default()))
            .clone()
    }

    pub fn snapshot(&self) -> MetricsView {
        let routes: Vec<RouteMetricView> = {
            let map = self.routes.lock().expect("métricas envenenadas");
            let mut items: Vec<_> = map
                .iter()
                .map(|(route, metric)| {
                    let requests = metric.requests.load(Ordering::Relaxed);
                    let total_micros = metric.total_micros.load(Ordering::Relaxed);
                    RouteMetricView {
                        route: route.clone(),
                        requests,
                        errors: metric.errors.load(Ordering::Relaxed),
                        avg_ms: if requests == 0 {
                            0.0
                        } else {
                            total_micros as f64 / requests as f64 / 1000.0
                        },
                        last_ms: metric.last_micros.load(Ordering::Relaxed) as f64 / 1000.0,
                        max_ms: metric.max_micros.load(Ordering::Relaxed) as f64 / 1000.0,
                        bytes: metric.bytes.load(Ordering::Relaxed),
                    }
                })
                .collect();
            items.sort_by_key(|item| std::cmp::Reverse(item.requests));
            items
        };

        let (rss_kb, heap_kb) = memory_kb();
        MetricsView {
            routes,
            rss_kb,
            heap_kb,
        }
    }
}

#[derive(Serialize)]
pub struct MetricsView {
    pub routes: Vec<RouteMetricView>,
    /// RAM residente del proceso (solo Linux; `null` en Windows).
    pub rss_kb: Option<u64>,
    /// Memoria de datos/heap del proceso (solo Linux).
    pub heap_kb: Option<u64>,
}

#[derive(Serialize)]
pub struct RouteMetricView {
    pub route: String,
    pub requests: u64,
    pub errors: u64,
    pub avg_ms: f64,
    pub last_ms: f64,
    pub max_ms: f64,
    pub bytes: u64,
}

/// Middleware: mide hasta después de `next.run`, sin leer ni copiar el cuerpo.
pub async fn track(
    State(metrics): State<Arc<Metrics>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let path = req
        .extensions()
        .get::<MatchedPath>()
        .map(|matched| matched.as_str())
        .unwrap_or("(otro)");
    let key = format!("{} {}", req.method(), path);
    let counter = metrics.counter(&key);

    let started = Instant::now();
    let response = next.run(req).await;
    let micros = started.elapsed().as_micros().min(u64::MAX as u128) as u64;
    let bytes = response.body().size_hint().exact().unwrap_or(0);
    let status = response.status();
    counter.record(
        micros,
        status.is_client_error() || status.is_server_error(),
        bytes,
    );
    response
}

/// Lee `/proc/self/status` solo cuando se pide `/api/metrics` (nunca por
/// petición). En Windows no hay equivalente sin dependencias del SO.
fn memory_kb() -> (Option<u64>, Option<u64>) {
    #[cfg(target_os = "linux")]
    {
        use std::fs;

        let Ok(status) = fs::read_to_string("/proc/self/status") else {
            return (None, None);
        };
        let mut rss = None;
        let mut heap = None;
        for line in status.lines() {
            let value = || line.split_whitespace().nth(1).and_then(|v| v.parse().ok());
            if line.starts_with("VmRSS:") {
                rss = value();
            } else if line.starts_with("VmData:") {
                heap = value();
            }
        }
        (rss, heap)
    }
    #[cfg(not(target_os = "linux"))]
    {
        (None, None)
    }
}
