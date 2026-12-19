use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::{Arc, Mutex},
};

use axum::body::Body;
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::{connect::HttpConnector, Client};

use crate::{
    acme::ChallengeStore, auth::Sessions, ca::InternalCa, config::Config, http::HttpsClient,
    login_guard::LoginGuard, metrics::Metrics, proxy::RouteTable, store::Store, tls::CertStore,
    tls::TlsConfigs,
};

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub store: Arc<Store>,
    pub sessions: Arc<Sessions>,
    pub routes: Arc<RouteTable>,
    pub certs: Arc<CertStore>,
    /// Configuraciones TLS por SNI (normal y mTLS).
    pub tls: Arc<TlsConfigs>,
    pub ca: Arc<InternalCa>,
    pub challenges: Arc<ChallengeStore>,
    pub metrics: Arc<Metrics>,
    pub login_guard: Arc<LoginGuard>,
    pub https_client: HttpsClient,
    /// Cliente para reenviar al upstream (HTTP o HTTPS).
    pub proxy_client: Client<HttpsConnector<HttpConnector>, Body>,
    /// Igual que `proxy_client`, pero sin validar certificados del upstream.
    pub proxy_client_insecure: Client<HttpsConnector<HttpConnector>, Body>,
    pub issuing: Arc<Mutex<HashSet<i64>>>,
    /// Freno de fuerza bruta del basic auth por host.
    pub host_auth: Arc<AuthFailures>,
    /// Límite de peticiones por host (token bucket por IP de cliente).
    pub rate_limiter: Arc<RateLimiter>,
    /// Listeners de streams TCP/UDP.
    pub streams: Arc<crate::upstream::StreamManager>,
    /// Topes de conexiones (global y por IP), compartidos por HTTP y streams.
    pub connections: crate::limits::ConnectionLimits,
}

impl AppState {
    /// Intenta tomar el lock de emisión de un certificado. Devuelve false si ya
    /// hay una emisión en curso para ese id.
    pub fn begin_issue(&self, id: i64) -> bool {
        self.issuing.lock().expect("issuing envenenado").insert(id)
    }

    pub fn end_issue(&self, id: i64) {
        self.issuing.lock().expect("issuing envenenado").remove(&id);
    }
}

/// Guard RAII: libera el id incluso si la emisión falla, panica o se cancela.
pub struct IssueGuard {
    state: AppState,
    id: i64,
}

/// Freno de fuerza bruta para el basic auth de los hosts.
///
/// Acotado a propósito: las entradas caducan y el mapa se poda, para que un
/// escaneo masivo no pueda hacer crecer la memoria sin límite.
#[derive(Default)]
pub struct AuthFailures {
    inner: Mutex<HashMap<IpAddr, (u32, i64)>>,
}

const AUTH_MAX_FAILURES: u32 = 10;
const AUTH_WINDOW_SECS: i64 = 15 * 60;
const AUTH_MAX_TRACKED_IPS: usize = 4096;

impl AuthFailures {
    /// Hasta cuándo está bloqueada esta IP (si superó el máximo de fallos).
    pub fn blocked_until(&self, ip: IpAddr) -> Option<i64> {
        let now = crate::util::now();
        let mut map = self.inner.lock().expect("auth failures envenenado");
        match map.get(&ip) {
            Some((count, until)) if *count >= AUTH_MAX_FAILURES && *until > now => Some(*until),
            Some((_, until)) if *until <= now => {
                map.remove(&ip);
                None
            }
            _ => None,
        }
    }

    pub fn record_failure(&self, ip: IpAddr) {
        let now = crate::util::now();
        let mut map = self.inner.lock().expect("auth failures envenenado");
        if map.len() >= AUTH_MAX_TRACKED_IPS {
            map.retain(|_, (_, until)| *until > now);
        }
        let entry = map.entry(ip).or_insert((0, now + AUTH_WINDOW_SECS));
        if entry.1 <= now {
            *entry = (0, now + AUTH_WINDOW_SECS);
        }
        entry.0 = entry.0.saturating_add(1);
        entry.1 = now + AUTH_WINDOW_SECS;
    }

    pub fn record_success(&self, ip: IpAddr) {
        self.inner
            .lock()
            .expect("auth failures envenenado")
            .remove(&ip);
    }
}

/// Token bucket por (host, IP de cliente) para limitar peticiones.
///
/// Acotado: las cubetas ociosas se descartan y, si el mapa se llena, se
/// desaloja la más antigua. Nunca crece sin control por culpa de un escaneo.
#[derive(Default)]
pub struct RateLimiter {
    inner: Mutex<HashMap<(i64, IpAddr), Bucket>>,
}

#[derive(Clone, Copy)]
struct Bucket {
    tokens: f64,
    last_ms: i64,
}

const RATE_MAX_TRACKED: usize = 8192;
const RATE_IDLE_MS: i64 = 5 * 60 * 1000;

impl RateLimiter {
    /// `None` si la petición se permite; si no, segundos a esperar.
    pub fn check(
        &self,
        host_id: i64,
        ip: IpAddr,
        rps: u32,
        burst: u32,
        now_ms: i64,
    ) -> Option<u64> {
        let rps = rps.max(1) as f64;
        let burst = burst.max(1) as f64;
        let mut map = self.inner.lock().expect("rate limit envenenado");

        if map.len() >= RATE_MAX_TRACKED {
            map.retain(|_, bucket| now_ms - bucket.last_ms < RATE_IDLE_MS);
            if map.len() >= RATE_MAX_TRACKED {
                if let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, bucket)| bucket.last_ms)
                    .map(|(key, _)| *key)
                {
                    map.remove(&oldest);
                }
            }
        }

        let bucket = map.entry((host_id, ip)).or_insert(Bucket {
            tokens: burst,
            last_ms: now_ms,
        });
        let elapsed = ((now_ms - bucket.last_ms).max(0)) as f64 / 1000.0;
        bucket.tokens = (bucket.tokens + elapsed * rps).min(burst);
        bucket.last_ms = now_ms;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            None
        } else {
            let wait = ((1.0 - bucket.tokens) / rps).ceil() as u64;
            Some(wait.max(1))
        }
    }
}

impl IssueGuard {
    pub fn acquire(state: &AppState, id: i64) -> Option<Self> {
        if state.begin_issue(id) {
            Some(Self {
                state: state.clone(),
                id,
            })
        } else {
            None
        }
    }
}

impl Drop for IssueGuard {
    fn drop(&mut self) {
        self.state.end_issue(self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip() -> IpAddr {
        "192.168.1.5".parse().unwrap()
    }

    #[test]
    fn token_bucket_respeta_rafaga_y_recarga() {
        let limiter = RateLimiter::default();
        // ráfaga 2, 1 petición/s
        assert_eq!(limiter.check(1, ip(), 1, 2, 0), None);
        assert_eq!(limiter.check(1, ip(), 1, 2, 0), None);
        // sin tokens: pide esperar ~1 s
        assert_eq!(limiter.check(1, ip(), 1, 2, 0), Some(1));
        // tras 1 s se recupera un token
        assert_eq!(limiter.check(1, ip(), 1, 2, 1000), None);
        assert_eq!(limiter.check(1, ip(), 1, 2, 1000), Some(1));
        // a los 3 s la ráfaga vuelve a estar llena (máx. 2)
        assert_eq!(limiter.check(1, ip(), 1, 2, 3000), None);
        assert_eq!(limiter.check(1, ip(), 1, 2, 3000), None);
    }

    #[test]
    fn hosts_e_ips_no_comparten_cubeta() {
        let limiter = RateLimiter::default();
        assert_eq!(limiter.check(1, ip(), 1, 1, 0), None);
        assert_eq!(limiter.check(1, ip(), 1, 1, 0), Some(1));
        // otro host, misma IP: cubeta propia
        assert_eq!(limiter.check(2, ip(), 1, 1, 0), None);
        // mismo host, otra IP: cubeta propia
        let otra: IpAddr = "10.0.0.8".parse().unwrap();
        assert_eq!(limiter.check(1, otra, 1, 1, 0), None);
    }
}
