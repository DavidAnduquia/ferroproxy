//! Plan de un host: rutas por path (prefijo más largo) y pool de upstreams.
//!
//! `HostPlan` se construye una vez al recargar la tabla de rutas; en cada
//! petición solo se compara el path y se pide un destino al pool.

use std::sync::Arc;

use shared::{PathRule, ProxyHost, UpstreamTarget};

use super::balancer::UpstreamPool;

/// Coincidencia de una petición con el plan del host.
pub struct PathMatch {
    pub pool: Arc<UpstreamPool>,
    pub prefix: String,
    pub strip: bool,
}

pub struct HostPlan {
    default: Arc<UpstreamPool>,
    /// (prefijo normalizado, quitar prefijo, pool) ordenado por longitud desc.
    rules: Vec<(String, bool, Arc<UpstreamPool>)>,
}

impl HostPlan {
    pub fn from_host(host: &ProxyHost) -> Self {
        let default = if host.upstreams.is_empty() {
            vec![UpstreamTarget {
                scheme: host.upstream_scheme.clone(),
                host: host.upstream_host.clone(),
                port: host.upstream_port,
                tls_verify: host.upstream_tls_verify,
                weight: 1,
            }]
        } else {
            host.upstreams.clone()
        };
        Self::new(default, &host.path_rules)
    }

    pub fn new(default: Vec<UpstreamTarget>, rules: &[PathRule]) -> Self {
        let mut prepared: Vec<(String, bool, Arc<UpstreamPool>)> = rules
            .iter()
            .map(|rule| {
                (
                    normalize_prefix(&rule.prefix),
                    rule.strip_prefix,
                    Arc::new(UpstreamPool::new(vec![rule.upstream.clone()])),
                )
            })
            .collect();
        // El prefijo más largo gana.
        prepared.sort_by_key(|(prefix, _, _)| std::cmp::Reverse(prefix.len()));

        Self {
            default: Arc::new(UpstreamPool::new(default)),
            rules: prepared,
        }
    }

    pub fn pick(&self, path: &str) -> PathMatch {
        for (prefix, strip, pool) in &self.rules {
            if matches(prefix, path) {
                return PathMatch {
                    pool: pool.clone(),
                    prefix: prefix.clone(),
                    strip: *strip,
                };
            }
        }
        PathMatch {
            pool: self.default.clone(),
            prefix: "/".to_string(),
            strip: false,
        }
    }
}

/// Normaliza un prefijo: siempre empieza por `/` y no termina en `/`
/// (salvo la raíz).
pub fn normalize_prefix(prefix: &str) -> String {
    let trimmed = prefix.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", trimmed.trim_start_matches('/'))
    }
}

/// Coincide por segmento: `/api` vale para `/api` y `/api/v2`, no para `/apix`.
fn matches(prefix: &str, path: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    path == prefix || (path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/'))
}

/// Normaliza una ruta según RFC 3986 (resuelve `.` y `..`).
///
/// Se usa para decidir el upstream: así `/api/../admin` no coincide con la
/// regla `/api` y no se puede saltar el enrutado con segmentos relativos.
pub fn normalize_path(path: &str) -> std::borrow::Cow<'_, str> {
    // Camino común: sin segmentos `.` ni barras dobles no hay nada que resolver
    // y se devuelve prestado sin reservar memoria.
    if !path.contains("/.") && !path.contains("//") {
        return std::borrow::Cow::Borrowed(path);
    }
    let mut out: Vec<&str> = Vec::new();
    let trailing = path.ends_with('/');
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    let mut result = format!("/{}", out.join("/"));
    if trailing && result != "/" {
        result.push('/');
    }
    std::borrow::Cow::Owned(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(host: &str, port: u16) -> UpstreamTarget {
        UpstreamTarget {
            scheme: "http".into(),
            host: host.into(),
            port,
            tls_verify: true,
            weight: 1,
        }
    }

    fn rule(prefix: &str, strip: bool, host: &str) -> PathRule {
        PathRule {
            prefix: prefix.into(),
            strip_prefix: strip,
            upstream: target(host, 80),
        }
    }

    #[test]
    fn el_prefijo_mas_largo_gana() {
        let plan = HostPlan::new(
            vec![target("default", 1)],
            &[rule("/api", false, "api"), rule("/api/v2", true, "v2")],
        );
        let matched = plan.pick("/api/v2/users");
        assert_eq!(matched.prefix, "/api/v2");
        assert!(matched.strip);
        assert_eq!(matched.pool.pick(0).unwrap().authority(), "v2:80");
    }

    #[test]
    fn respeta_limites_de_segmento() {
        let plan = HostPlan::new(vec![target("default", 1)], &[rule("/api", false, "api")]);
        assert_eq!(plan.pick("/api/x").prefix, "/api");
        // /apix no debe coincidir con /api
        assert_eq!(plan.pick("/apix").prefix, "/");
    }

    #[test]
    fn sin_reglas_usa_el_pool_por_defecto() {
        let plan = HostPlan::new(vec![target("a", 1), target("b", 2)], &[]);
        let matched = plan.pick("/cualquiera");
        assert_eq!(matched.prefix, "/");
        assert!(!matched.strip);
        let seen: Vec<String> = (0..2)
            .map(|_| matched.pool.pick(0).unwrap().authority().to_string())
            .collect();
        assert_eq!(seen, vec!["a:1", "b:2"]);
    }

    #[test]
    fn normaliza_prefijos() {
        assert_eq!(normalize_prefix("/api/"), "/api");
        assert_eq!(normalize_prefix("api"), "/api");
        assert_eq!(normalize_prefix(""), "/");
        assert_eq!(normalize_prefix("/"), "/");
    }

    #[test]
    fn normaliza_rutas_con_segmentos_relativos() {
        assert_eq!(normalize_path("/api/../admin").as_ref(), "/admin");
        assert_eq!(normalize_path("/api/./hola").as_ref(), "/api/hola");
        assert_eq!(normalize_path("//doble//barra").as_ref(), "/doble/barra");
        assert_eq!(normalize_path("/a/b/../../c").as_ref(), "/c");
        assert_eq!(normalize_path("/a/").as_ref(), "/a/");
        assert_eq!(normalize_path("/").as_ref(), "/");
        // Camino limpio: no se reserva memoria (se devuelve prestado).
        assert!(matches!(
            normalize_path("/api/hola"),
            std::borrow::Cow::Borrowed(_)
        ));
        // La regla /api no debe coincidir con /api/../admin normalizado.
        assert!(!matches("/api", normalize_path("/api/../admin").as_ref()));
    }

    #[test]
    fn from_host_usa_el_principal_si_no_hay_pool() {
        let mut host = crate::test_support::proxy_host(1, &["x.test"], true);
        host.upstream_scheme = "https".into();
        host.upstream_host = "10.0.0.5".into();
        host.upstream_port = 8443;
        host.upstream_tls_verify = false;
        let plan = HostPlan::from_host(&host);
        let target = plan.pick("/").pool.pick(0).unwrap();
        assert_eq!(target.authority(), "10.0.0.5:8443");
        assert_eq!(target.scheme(), "https");
        assert!(!target.tls_verify());
    }
}
