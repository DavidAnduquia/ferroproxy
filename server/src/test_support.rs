//! Fixtures compartidos por los tests unitarios.
//!
//! Solo se compila en tests (`#[cfg(test)]` en `main.rs`), así que no entra
//! en el binario de producción.

use shared::ProxyHost;

/// Host válido con valores neutros para los tests.
pub fn proxy_host(id: i64, domains: &[&str], enabled: bool) -> ProxyHost {
    ProxyHost {
        id,
        domains: domains.iter().map(|domain| domain.to_string()).collect(),
        upstream_scheme: "http".into(),
        upstream_host: "127.0.0.1".into(),
        upstream_port: 8080,
        upstream_tls_verify: true,
        ssl_enabled: false,
        ssl_auto: false,
        certificate_id: None,
        redirect_http: false,
        hsts: false,
        websocket: false,
        enabled,
        created_at: 0,
        auth_enabled: false,
        auth_users: Vec::new(),
        upstream_timeout_secs: 0,
        max_body_bytes: 0,
        allowed_ips: Vec::new(),
        response_headers: Vec::new(),
        access_list_id: None,
        rate_limit_rps: 0,
        rate_limit_burst: 0,
        upstreams: Vec::new(),
        path_rules: Vec::new(),
        mtls_enabled: false,
        forward_auth_enabled: false,
        forward_auth_url: String::new(),
        forward_auth_timeout_secs: 0,
    }
}
