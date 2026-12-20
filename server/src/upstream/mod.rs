//! Capa de upstream: todo lo que habla con el servidor de detrás.
//!
//! - `http`: reenvío HTTP/HTTPS.
//! - `streams`: túneles TCP/UDP.
//! - `balancer`: pool de destinos, round-robin ponderado y salud pasiva.
//! - `routing`: rutas por path y plan del host.

mod balancer;
mod http;
mod routing;
mod streams;

pub use http::forward;
pub use routing::{normalize_path, normalize_prefix, HostPlan};
pub use streams::StreamManager;

/// Autoridad (`host:puerto`) de un upstream, con IPv6 entre corchetes.
pub fn authority(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}
