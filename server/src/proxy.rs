use axum::{
    extract::{ConnectInfo, Extension, Request, State},
    http::{
        header::{AUTHORIZATION, CONTENT_TYPE, HOST, WWW_AUTHENTICATE},
        HeaderName, HeaderValue, StatusCode,
    },
    response::{IntoResponse, Response},
};
use shared::{normalize_domain, AccessList, AccessMode, ErrorPage, HostAuthUser, ProxyHost};
use std::{collections::HashMap, net::IpAddr, sync::Arc, sync::RwLock};

use crate::state::AppState;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }
}

/// Indica si la conexión TLS presentó un certificado de cliente.
///
/// La verifica el handshake (rustls) cuando el SNI corresponde a un host
/// mTLS; el handler la necesita porque el enrutado va por `Host` y un cliente
/// podría usar otro SNI.
#[derive(Clone, Copy)]
pub struct ClientCertPresent(pub bool);

struct Route {
    host: Arc<ProxyHost>,
    /// Plan del host (rutas por path + pool de upstreams), calculado al recargar.
    plan: Arc<crate::upstream::HostPlan>,
    /// Lista de acceso asignada, resuelta al recargar la tabla.
    access: Option<Arc<AccessList>>,
}

#[derive(Default)]
struct Routes {
    /// Dominio exacto -> ruta (si hay duplicados se conserva el primero).
    exact: HashMap<String, Arc<Route>>,
    /// Patrones comodín en orden de configuración.
    wildcard: Vec<(String, Arc<Route>)>,
    /// Páginas de error por dominio, en orden de configuración.
    error_pages: Vec<(String, Arc<ErrorPage>)>,
}

pub struct RouteTable {
    inner: RwLock<Routes>,
}

impl RouteTable {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(Routes::default()),
        }
    }

    pub fn reload(
        &self,
        hosts: Vec<ProxyHost>,
        access_lists: Vec<AccessList>,
        error_pages: Vec<ErrorPage>,
    ) {
        let lists: HashMap<i64, Arc<AccessList>> = access_lists
            .into_iter()
            .map(|list| (list.id, Arc::new(list)))
            .collect();

        let mut routes = Routes::default();
        for host in hosts {
            // Un host desactivado no se indexa: deja de enrutar.
            if !host.enabled {
                continue;
            }
            let plan = Arc::new(crate::upstream::HostPlan::from_host(&host));
            let access = host.access_list_id.and_then(|id| lists.get(&id).cloned());
            let route = Arc::new(Route {
                host: Arc::new(host),
                plan,
                access,
            });

            for domain in &route.host.domains {
                let domain = normalize_domain(domain);
                if domain.is_empty() {
                    continue;
                }
                if domain.starts_with("*.") {
                    routes.wildcard.push((domain, route.clone()));
                } else {
                    // Si dos hosts comparten dominio, gana el primero configurado.
                    routes.exact.entry(domain).or_insert_with(|| route.clone());
                }
            }
        }

        for page in error_pages {
            let page = Arc::new(page);
            for domain in &page.domains {
                let domain = normalize_domain(domain);
                if !domain.is_empty() {
                    routes.error_pages.push((domain, page.clone()));
                }
            }
        }

        *self.inner.write().expect("rutas envenenadas") = routes;
    }

    fn find_error(&self, host: &str) -> Option<Arc<ErrorPage>> {
        let host = normalize_domain(host);
        let routes = self.inner.read().expect("rutas envenenadas");
        let matches = |pattern: &str| shared::domain_matches_normalized(pattern, &host);
        // Exacto primero y luego comodines, igual que las rutas.
        routes
            .error_pages
            .iter()
            .find(|(pattern, _)| !pattern.starts_with("*.") && matches(pattern))
            .or_else(|| {
                routes
                    .error_pages
                    .iter()
                    .find(|(pattern, _)| pattern.starts_with("*.") && matches(pattern))
            })
            .map(|(_, page)| page.clone())
    }

    fn find(&self, host: &str) -> Option<Arc<Route>> {
        let host = normalize_domain(host);
        let routes = self.inner.read().expect("rutas envenenadas");

        // Primero el dominio exacto y después los comodines, como antes,
        // pero sin recorrer toda la tabla en cada petición.
        if let Some(route) = routes.exact.get(&host) {
            return Some(route.clone());
        }
        routes
            .wildcard
            .iter()
            .find(|(pattern, _)| shared::domain_matches_normalized(pattern, &host))
            .map(|(_, route)| route.clone())
    }
}

/// Reglas efectivas de acceso de una ruta.
struct AccessRules<'a> {
    users: &'a [HostAuthUser],
    ips: &'a [String],
    countries: &'a [String],
    ip_mode: AccessMode,
}

/// Aplica el modo (allow/deny) a las reglas de IP/país.
///
/// - `Allow`: si hay reglas, debe coincidir al menos una (IP o país).
/// - `Deny`: si coincide alguna, se bloquea.
/// - Si el país no se puede determinar (sin Cloudflare), `Allow` falla cerrado
///   y `Deny` no bloquea.
fn access_ip_allowed(rules: &AccessRules, ip: IpAddr, country: Option<&str>) -> bool {
    if rules.ips.is_empty() && rules.countries.is_empty() {
        return true;
    }
    let ip_match = rules
        .ips
        .iter()
        .any(|cidr| crate::util::ip_in_cidr(ip, cidr));
    let country_match = country.is_some_and(|code| {
        rules
            .countries
            .iter()
            .any(|listed| listed.eq_ignore_ascii_case(code))
    });
    match rules.ip_mode {
        AccessMode::Allow => ip_match || country_match,
        AccessMode::Deny => !(ip_match || country_match),
    }
}

/// Usuarios, IPs, países y modo efectivos de una ruta.
///
/// Si el host referencia una Access List, ella manda y la configuración inline
/// se ignora (la API impide tener ambas). Sin lista, se usa lo del host, y las
/// credenciales solo si están activadas.
fn effective_access(route: &Route) -> AccessRules<'_> {
    match &route.access {
        Some(list) => AccessRules {
            users: &list.users,
            ips: &list.allowed_ips,
            countries: &list.countries,
            ip_mode: list.ip_mode,
        },
        None => AccessRules {
            users: if route.host.auth_enabled {
                &route.host.auth_users
            } else {
                &[]
            },
            ips: &route.host.allowed_ips,
            countries: &[],
            ip_mode: AccessMode::Allow,
        },
    }
}

/// ¿Se debe rechazar la petición por exigir el host mTLS y no haber
/// certificado de cliente verificado?
fn mtls_unverified(host: &ProxyHost, client_cert_present: bool) -> bool {
    host.mtls_enabled && !client_cert_present
}

/// Handler único del proxy inverso (puerto 80 y 443).
pub async fn handle(
    State(state): State<AppState>,
    Extension(scheme): Extension<Scheme>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    mut req: Request,
) -> Response {
    // ACME HTTP-01 siempre tiene prioridad.
    if let Some(token) = req
        .uri()
        .path()
        .strip_prefix("/.well-known/acme-challenge/")
    {
        if let Some(value) = state.challenges.get(token) {
            return (
                StatusCode::OK,
                [(CONTENT_TYPE, "text/plain; charset=utf-8")],
                value,
            )
                .into_response();
        }
    }

    let original_host = req
        .headers()
        .get(HOST)
        .and_then(|value| value.to_str().ok())
        .map(normalize_domain)
        // HTTP/2 usa :authority en lugar de la cabecera Host.
        .or_else(|| {
            req.uri()
                .authority()
                .map(|authority| normalize_domain(authority.as_str()))
        })
        .or_else(|| req.uri().host().map(normalize_domain))
        .unwrap_or_default();

    if original_host.is_empty() {
        return (StatusCode::BAD_REQUEST, "Falta la cabecera Host\n").into_response();
    }

    let Some(route) = state.routes.find(&original_host) else {
        // Página de error personalizada para este dominio, si existe.
        if let Some(page) = state.routes.find_error(&original_host) {
            return (
                StatusCode::from_u16(page.status).unwrap_or(StatusCode::NOT_FOUND),
                [(CONTENT_TYPE, "text/html; charset=utf-8")],
                page.html.clone(),
            )
                .into_response();
        }
        return (
            StatusCode::NOT_FOUND,
            format!("FerroProxy: no hay ningún host configurado para {original_host}\n"),
        )
            .into_response();
    };

    // mTLS: se comprueba que el handshake verificó un certificado de cliente.
    // No basta con el SNI (el enrutado va por Host) y HTTP/3 aún no lo aplica.
    let client_cert_present = req
        .extensions()
        .get::<ClientCertPresent>()
        .is_some_and(|cert| cert.0);
    if mtls_unverified(&route.host, client_cert_present) {
        return (
            StatusCode::FORBIDDEN,
            "FerroProxy: este host exige certificado de cliente (mTLS); conéctate por HTTPS/TCP presentando tu certificado\n",
        )
            .into_response();
    }

    // Reglas efectivas de acceso (lista asignada o configuración del host).
    let access = effective_access(&route);

    // IP real del cliente. Si Cloudflare está delante y se confía en él, se usa
    // CF-Connecting-IP, pero SOLO cuando la conexión viene de su edge. No se
    // guarda ninguna IP pública: funciona igual con IP fija o dinámica (DDNS).
    let from_cloudflare = state.store.trust_cloudflare() && crate::cloudflare::is_edge(peer.ip());
    let client_ip = if from_cloudflare {
        req.headers()
            .get("cf-connecting-ip")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().parse().ok())
            .unwrap_or_else(|| peer.ip())
    } else {
        peer.ip()
    };
    let country = if from_cloudflare {
        req.headers()
            .get("cf-ipcountry")
            .and_then(|value| value.to_str().ok())
            .map(|value| value.trim().to_ascii_uppercase())
            .filter(|value| value.len() == 2)
    } else {
        None
    };

    if !access_ip_allowed(&access, client_ip, country.as_deref()) {
        return (
            StatusCode::FORBIDDEN,
            "FerroProxy: acceso no permitido por la lista\n",
        )
            .into_response();
    }

    // Redirección HTTP -> HTTPS a nivel de host. Con basic auth activo se
    // fuerza el salto a HTTPS aunque no se haya pedido: las credenciales no
    // deben viajar en claro.
    if scheme == Scheme::Http
        && route.host.ssl_enabled
        && (route.host.redirect_http || route.host.auth_enabled || !access.users.is_empty())
    {
        let port = state.config.https_addr.port();
        let authority = if port == 443 {
            original_host.clone()
        } else {
            format!("{original_host}:{port}")
        };
        let target = format!(
            "https://{authority}{}",
            req.uri()
                .path_and_query()
                .map(|pq| pq.as_str())
                .unwrap_or("/")
        );
        return (
            StatusCode::MOVED_PERMANENTLY,
            [("location", target.as_str())],
            "Redirigiendo a HTTPS\n",
        )
            .into_response();
    }

    // Basic auth por host: se comprueba antes de reenviar o de permitir un
    // upgrade a WebSocket. El reto ACME (más arriba) queda exento a propósito.
    if !access.users.is_empty() {
        // Se limita por la IP real del cliente (validada si viene de Cloudflare).
        let ip = client_ip;
        if let Some(until) = state.host_auth.blocked_until(ip) {
            let retry_after = (until - crate::util::now()).max(1).to_string();
            return (
                StatusCode::TOO_MANY_REQUESTS,
                [("retry-after", retry_after.as_str())],
                "FerroProxy: demasiados intentos de autenticación, espera unos minutos\n",
            )
                .into_response();
        }

        let authorized = req
            .headers()
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(crate::auth::basic_credentials)
            .is_some_and(|(username, password)| {
                crate::auth::verify_host_credentials(access.users, &username, &password)
            });

        if !authorized {
            state.host_auth.record_failure(ip);
            return (
                StatusCode::UNAUTHORIZED,
                [(
                    WWW_AUTHENTICATE,
                    HeaderValue::from_static("Basic realm=\"FerroProxy\", charset=\"UTF-8\""),
                )],
                "FerroProxy: autenticación requerida\n",
            )
                .into_response();
        }
        state.host_auth.record_success(ip);
    }

    // Forward-auth: delega la identidad en un servicio externo (opt-in).
    if route.host.forward_auth_enabled && !route.host.forward_auth_url.is_empty() {
        let Some(auth_request) =
            build_forward_auth_request(&req, &route.host, client_ip, &original_host, scheme)
        else {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "FerroProxy: configuración de forward-auth inválida\n",
            )
                .into_response();
        };
        match check_forward_auth(&state, auth_request, route.host.forward_auth_timeout_secs).await {
            ForwardAuth::Allowed => {}
            ForwardAuth::Denied(status, challenge) => {
                let mut response = (
                    status,
                    "FerroProxy: autenticación requerida por el servicio externo\n",
                )
                    .into_response();
                if let Some(value) = challenge {
                    response.headers_mut().insert(WWW_AUTHENTICATE, value);
                }
                return response;
            }
            ForwardAuth::Unavailable => {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "FerroProxy: servicio de autenticación no disponible\n",
                )
                    .into_response();
            }
        }
    }

    // Límite de peticiones por host e IP real del cliente (opcional).
    if route.host.rate_limit_rps > 0 {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_millis() as i64)
            .unwrap_or(0);
        let burst = if route.host.rate_limit_burst > 0 {
            route.host.rate_limit_burst
        } else {
            route.host.rate_limit_rps
        };
        if let Some(wait) = state.rate_limiter.check(
            route.host.id,
            client_ip,
            route.host.rate_limit_rps,
            burst,
            now_ms,
        ) {
            let retry_after = wait.to_string();
            return (
                StatusCode::TOO_MANY_REQUESTS,
                [("retry-after", retry_after.as_str())],
                "FerroProxy: demasiadas peticiones, intenta más tarde\n",
            )
                .into_response();
        }
    }

    // Plan del host: ruta por path (prefijo más largo) y destino del pool.
    // Se decide con la ruta normalizada (RFC 3986): /api/../admin no coincide
    // con la regla /api.
    let normalized_path = crate::upstream::normalize_path(req.uri().path());
    let path_match = route.plan.pick(&normalized_path);
    let Some(target) = path_match.pool.pick(crate::util::now()) else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "FerroProxy: no hay upstream disponible\n",
        )
            .into_response();
    };

    // Si la regla lo pide, se quita el prefijo antes de reenviar.
    if path_match.strip && path_match.prefix != "/" {
        if let Some(rest) = normalized_path.strip_prefix(&path_match.prefix) {
            let rest = if rest.is_empty() { "/" } else { rest };
            let query = req
                .uri()
                .query()
                .map(|query| format!("?{query}"))
                .unwrap_or_default();
            if let Ok(path_and_query) =
                format!("{rest}{query}").parse::<axum::http::uri::PathAndQuery>()
            {
                let mut parts = req.uri().clone().into_parts();
                parts.path_and_query = Some(path_and_query);
                if let Ok(uri) = axum::http::Uri::from_parts(parts) {
                    *req.uri_mut() = uri;
                }
            }
        }
    }

    // Timeout opcional: cubre la conexión y la espera de cabeceras de respuesta
    // (el cuerpo se sigue transmitiendo en streaming después).
    let forward_future = crate::upstream::forward(
        &state,
        scheme,
        client_ip,
        req,
        &route.host,
        &target,
        &original_host,
    );
    let result = if route.host.upstream_timeout_secs > 0 {
        match tokio::time::timeout(
            std::time::Duration::from_secs(route.host.upstream_timeout_secs as u64),
            forward_future,
        )
        .await
        {
            Ok(result) => result,
            Err(_) => {
                path_match.pool.report_failure(&target, crate::util::now());
                return (
                    StatusCode::GATEWAY_TIMEOUT,
                    format!(
                        "FerroProxy: el upstream no respondió en {} s\n",
                        route.host.upstream_timeout_secs
                    ),
                )
                    .into_response();
            }
        }
    } else {
        forward_future.await
    };

    match result {
        Ok(response) => {
            path_match.pool.report_success(&target);
            response
        }
        Err(err) => {
            path_match.pool.report_failure(&target, crate::util::now());
            (
                StatusCode::BAD_GATEWAY,
                format!("FerroProxy: error del upstream: {err}\n"),
            )
                .into_response()
        }
    }
}

/// Resultado de consultar el servicio de forward-auth.
enum ForwardAuth {
    Allowed,
    /// El servicio denegó (401/403) con un reto opcional.
    Denied(StatusCode, Option<HeaderValue>),
    /// No se pudo consultar: se deniega igualmente (fail closed).
    Unavailable,
}

/// Consulta al servicio de auth delegando la decisión en él.
///
/// Se envía la petición original (cabeceras y cookies, sin cuerpo) como `GET`
/// a la URL configurada, añadiendo `X-Original-URL`. Un `2xx` permite; `401/403`
/// deniegan propagando el reto; cualquier otro resultado (timeout, error, 5xx)
/// se considera no disponible y se deniega.
/// Construye la subpetición de forward-auth: `GET` a la URL configurada con
/// las cabeceras originales (sin cuerpo) y `X-Original-URL`.
///
/// Es síncrona a propósito: así el `&Request` (no `Sync`) no se retiene a
/// través de un `await` y el futuro del handler sigue siendo `Send`.
fn build_forward_auth_request(
    req: &Request,
    host: &ProxyHost,
    client_ip: IpAddr,
    original_host: &str,
    scheme: Scheme,
) -> Option<hyper::Request<axum::body::Body>> {
    let uri = host.forward_auth_url.trim().parse::<hyper::Uri>().ok()?;
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let original_url = format!("{}://{}{}", scheme.as_str(), original_host, path_and_query);

    let mut builder = hyper::Request::builder()
        .method(hyper::Method::GET)
        .uri(uri.clone());
    let headers = builder.headers_mut().expect("cabeceras");

    if let Some(authority) = uri.authority() {
        if let Ok(value) = HeaderValue::from_str(authority.as_str()) {
            headers.insert(HOST, value);
        }
    }
    for (name, value) in req.headers() {
        // Sin cuerpo ni cabeceras de salto; cookies y authorization sí se envían.
        if matches!(
            name.as_str(),
            "host"
                | "content-length"
                | "transfer-encoding"
                | "connection"
                | "upgrade"
                | "te"
                | "trailer"
                | "proxy-authorization"
                | "proxy-authenticate"
                | "keep-alive"
        ) {
            continue;
        }
        headers.insert(name.clone(), value.clone());
    }
    if let Ok(value) = HeaderValue::from_str(&original_url) {
        headers.insert(HeaderName::from_static("x-original-url"), value);
    }
    if let Ok(value) = HeaderValue::from_str(&client_ip.to_string()) {
        headers.insert(HeaderName::from_static("x-forwarded-for"), value);
    }
    headers.insert(
        HeaderName::from_static("x-forwarded-proto"),
        HeaderValue::from_static(scheme.as_str()),
    );

    builder.body(axum::body::Body::empty()).ok()
}

/// Consulta al servicio de auth con timeout y clasifica la respuesta.
async fn check_forward_auth(
    state: &AppState,
    request: hyper::Request<axum::body::Body>,
    timeout_secs: u32,
) -> ForwardAuth {
    let secs = if timeout_secs == 0 {
        5
    } else {
        timeout_secs as u64
    };
    let Ok(Ok(response)) = tokio::time::timeout(
        std::time::Duration::from_secs(secs),
        state.proxy_client.request(request),
    )
    .await
    else {
        return ForwardAuth::Unavailable;
    };

    if response.status().is_success() {
        ForwardAuth::Allowed
    } else if matches!(
        response.status(),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
    ) {
        ForwardAuth::Denied(
            response.status(),
            response.headers().get(WWW_AUTHENTICATE).cloned(),
        )
    } else {
        ForwardAuth::Unavailable
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::proxy_host;

    #[test]
    fn exacto_gana_sobre_comodin_y_desactivado_no_enruta() {
        let table = RouteTable::new();
        table.reload(
            vec![
                proxy_host(1, &["*.test.local"], true),
                proxy_host(2, &["app.test.local"], true),
                proxy_host(3, &["off.other.local"], false),
            ],
            Vec::new(),
            Vec::new(),
        );
        assert_eq!(table.find("app.test.local").expect("exacto").host.id, 2);
        assert_eq!(table.find("otro.test.local").expect("comodín").host.id, 1);
        assert!(table.find("off.other.local").is_none());
    }

    #[test]
    fn si_dos_hosts_comparten_dominio_gana_el_primero() {
        let table = RouteTable::new();
        table.reload(
            vec![
                proxy_host(1, &["dup.test.local"], true),
                proxy_host(2, &["dup.test.local"], true),
            ],
            Vec::new(),
            Vec::new(),
        );
        assert_eq!(table.find("dup.test.local").expect("ruta").host.id, 1);
    }

    #[test]
    fn mtls_exige_certificado_de_cliente() {
        let mut host = proxy_host(1, &["a.test.local"], true);
        host.mtls_enabled = true;
        // Sin certificado verificado se rechaza (cubre HTTP/3 y SNI distinto).
        assert!(mtls_unverified(&host, false));
        // Con certificado verificado se permite.
        assert!(!mtls_unverified(&host, true));
        // Sin mTLS no se rechaza nunca.
        host.mtls_enabled = false;
        assert!(!mtls_unverified(&host, false));
        assert!(!mtls_unverified(&host, true));
    }
}
