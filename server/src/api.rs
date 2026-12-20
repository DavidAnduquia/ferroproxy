use std::{collections::HashSet, net::SocketAddr};

use crate::{
    acme_limits,
    auth::{self, AuthUser, COOKIE_NAME},
    certs,
    metrics::{self, MetricsView},
    state::AppState,
    store::CertRecord,
    util,
};
use axum::{
    extract::{ConnectInfo, Path, State},
    http::{
        header::{CONTENT_DISPOSITION, CONTENT_TYPE, SET_COOKIE},
        HeaderMap, HeaderValue, StatusCode,
    },
    response::IntoResponse,
    routing::{get, post, put},
    Json, Router,
};
use shared::{
    normalize_domain, AccessList, AccessListInput, AccessMode, AcmeUsageView, ApiError,
    Certificate, CertificateInput, CertificateStatus, ErrorPage, ErrorPageInput, HostAuthUser,
    HostAuthUserInput, HostHeader, LoginRequest, ManualCertificateInput, PasswordChange, ProxyHost,
    ProxyHostInput, SessionUser, SettingsUpdate, SettingsView, StatusView, StreamProtocol,
    StreamRule, StreamRuleInput,
};

type ApiErrorResponse = (StatusCode, Json<ApiError>);
type ApiResult<T> = Result<T, ApiErrorResponse>;

fn bad(message: impl Into<String>) -> ApiErrorResponse {
    (StatusCode::BAD_REQUEST, Json(ApiError::new(message)))
}

fn not_found(message: impl Into<String>) -> ApiErrorResponse {
    (StatusCode::NOT_FOUND, Json(ApiError::new(message)))
}

fn too_many(message: impl Into<String>) -> ApiErrorResponse {
    (StatusCode::TOO_MANY_REQUESTS, Json(ApiError::new(message)))
}

/// URL del directorio ACME de una fuente (los cupos se cuentan por directorio).
fn acme_directory(source: shared::CertificateSource, custom: Option<&str>) -> String {
    crate::acme::directory_url(source, custom).unwrap_or_default()
}

fn internal(err: anyhow::Error) -> ApiErrorResponse {
    // La cadena completa de `anyhow` puede contener rutas absolutas, emails,
    // URLs con tokens y mensajes de ACME/Cloudflare: va solo al log.
    let id = util::random_token(4);
    tracing::error!(err = %format!("{err:#}"), error_id = %id, "error interno");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(ApiError::new(format!("error interno (ref: {id})"))),
    )
}

pub fn router(state: AppState) -> Router {
    let metrics = state.metrics.clone();
    Router::new()
        .route("/api/health", get(health))
        .route("/api/metrics", get(metrics_view))
        .route("/api/auth/login", post(login))
        .route("/api/auth/logout", post(logout))
        .route("/api/auth/me", get(me))
        .route("/api/auth/password", post(change_password))
        .route("/api/status", get(status))
        .route("/api/proxy-hosts", get(list_hosts).post(create_host))
        .route(
            "/api/proxy-hosts/{id}",
            put(update_host).delete(delete_host),
        )
        .route("/api/certificates", get(list_certs).post(create_cert))
        .route("/api/certificates/manual", post(upload_manual))
        .route("/api/certificates/{id}", axum::routing::delete(delete_cert))
        .route("/api/certificates/{id}/issue", post(issue_cert))
        .route("/api/certificates/{id}/download", get(download_cert))
        .route("/api/acme/usage", get(acme_usage))
        .route(
            "/api/access-lists",
            get(list_access_lists).post(create_access_list),
        )
        .route(
            "/api/access-lists/{id}",
            put(update_access_list).delete(delete_access_list),
        )
        .route("/api/streams", get(list_streams).post(create_stream))
        .route(
            "/api/streams/{id}",
            put(update_stream).delete(delete_stream),
        )
        .route(
            "/api/error-pages",
            get(list_error_pages).post(create_error_page),
        )
        .route(
            "/api/error-pages/{id}",
            put(update_error_page).delete(delete_error_page),
        )
        .route("/api/ca.crt", get(download_ca))
        .route("/api/settings", get(get_settings).put(update_settings))
        .layer(axum::middleware::from_fn_with_state(
            metrics,
            metrics::track,
        ))
        .with_state(state)
}

/// Healthcheck para Docker/Incus: sin sesión y sin exponer ningún dato.
async fn health() -> &'static str {
    "ok\n"
}

/// Métricas acumuladas por endpoint: peticiones, errores, tiempos y bytes.
async fn metrics_view(_user: AuthUser, State(state): State<AppState>) -> Json<MetricsView> {
    Json(state.metrics.snapshot())
}

// ---------- auth ----------

async fn login(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(input): Json<LoginRequest>,
) -> ApiResult<(HeaderMap, Json<SessionUser>)> {
    // 3 fallos por (IP, usuario) bloquean 60 s. Se comprueba ANTES de Argon2:
    // mientras está bloqueado no se gasta CPU ni se reservan los ~19 MiB del hash.
    let username = input.username.trim();
    let key = format!("{}|{}", peer.ip(), username.to_ascii_lowercase());
    if let Some(remaining) = state.login_guard.check(&key, util::now()) {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            Json(ApiError::new(format!(
                "demasiados intentos fallidos; espera {remaining} s"
            ))),
        ));
    }

    let user = state.store.user(username);
    let valid = user
        .as_ref()
        .is_some_and(|user| auth::verify_password(&user.password_hash, &input.password));
    if !valid {
        state.login_guard.note_failure(&key, util::now());
        tokio::time::sleep(std::time::Duration::from_millis(350)).await;
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(ApiError::new("usuario o contraseña incorrectos")),
        ));
    }
    state.login_guard.clear(&key);
    let user = user.ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(ApiError::new("usuario o contraseña incorrectos")),
        )
    })?;
    let token = state.sessions.create(&user.username);
    let cookie = auth::session_cookie(&token);
    let mut headers = HeaderMap::new();
    headers.insert(
        SET_COOKIE,
        HeaderValue::from_str(&cookie).map_err(|e| internal(e.into()))?,
    );
    Ok((
        headers,
        Json(SessionUser {
            username: user.username,
        }),
    ))
}

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Some(token) = auth::cookie_value(&headers, COOKIE_NAME) {
        state.sessions.remove(&token);
    }
    let mut out = HeaderMap::new();
    if let Ok(value) = HeaderValue::from_str(&auth::clear_cookie()) {
        out.insert(SET_COOKIE, value);
    }
    (StatusCode::NO_CONTENT, out)
}

async fn me(user: AuthUser) -> Json<SessionUser> {
    Json(SessionUser {
        username: user.0.to_string(),
    })
}

async fn change_password(
    user: AuthUser,
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<PasswordChange>,
) -> ApiResult<StatusCode> {
    if input.new_password.len() < 8 {
        return Err(bad("la nueva contraseña debe tener al menos 8 caracteres"));
    }
    let record = state
        .store
        .user(&user.0)
        .ok_or_else(|| not_found("el usuario no existe"))?;
    if !auth::verify_password(&record.password_hash, &input.current_password) {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(ApiError::new("la contraseña actual no es correcta")),
        ));
    }
    let hash = auth::hash_password(&input.new_password).map_err(internal)?;
    state.store.upsert_user(&user.0, hash).map_err(internal)?;
    let keep = auth::cookie_value(&headers, COOKIE_NAME);
    state.sessions.invalidate_user(&user.0, keep.as_deref());
    Ok(StatusCode::NO_CONTENT)
}

// ---------- estado ----------

async fn status(_user: AuthUser, State(state): State<AppState>) -> Json<StatusView> {
    // Antes se clonaban todos los hosts y certificados para contarlos; ahora
    // el store calcula los tres recuentos bajo una sola lectura.
    let (proxy_hosts, certificates, certificates_expiring) = state.store.count_summary();

    Json(StatusView {
        version: shared::APP_VERSION.to_string(),
        proxy_hosts,
        certificates,
        certificates_expiring,
        default_cert: state.certs.default_summary(),
        ca_fingerprint: state.ca.fingerprint(),
        http_port: state.config.http_addr.port(),
        https_port: state.config.https_addr.port(),
        admin_port: state.config.admin_addr.port(),
    })
}

// ---------- proxy hosts ----------

fn normalize_domains(domains: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    domains
        .into_iter()
        .map(|domain| normalize_domain(&domain))
        .filter(|domain| !domain.is_empty())
        .filter(|domain| seen.insert(domain.clone()))
        .collect()
}

/// Valida la configuración de forward-auth de un host.
///
/// Devuelve la URL normalizada. Se rechaza que apunte al propio host para
/// evitar un bucle de subpeticiones.
fn validate_forward_auth(
    enabled: bool,
    url: &str,
    timeout_secs: u32,
    domains: &[String],
) -> ApiResult<String> {
    if !enabled {
        return Ok(String::new());
    }
    let url = url.trim();
    let parsed = url
        .parse::<axum::http::Uri>()
        .ok()
        .filter(|uri| matches!(uri.scheme_str(), Some("http" | "https")))
        .filter(|uri| uri.host().is_some())
        .ok_or_else(|| bad("la URL de forward-auth debe ser http(s)://host/…"))?;
    if let Some(auth_host) = parsed.host() {
        let auth_host = normalize_domain(auth_host);
        if domains
            .iter()
            .any(|domain| shared::domain_matches_normalized(domain, &auth_host))
        {
            return Err(bad(
                "la URL de forward-auth no puede apuntar al propio host (bucle)",
            ));
        }
    }
    if timeout_secs > 60 {
        return Err(bad("el timeout de forward-auth no puede pasar de 60 s"));
    }
    Ok(url.to_string())
}

/// Combinaciones de opciones del host que se excluyen entre sí.
///
/// Se validan para que no se guarden opciones que luego se ignorarían en
/// silencio (por ejemplo HSTS sin HTTPS o SSL automático con un certificado
/// concreto).
fn validate_host_combinations(input: &ProxyHostInput) -> ApiResult<()> {
    if input.auth_enabled && !input.ssl_enabled {
        return Err(bad(
            "para proteger un host con contraseña activa SSL: sin HTTPS las credenciales viajarían en claro",
        ));
    }
    if input.mtls_enabled && !input.ssl_enabled {
        return Err(bad(
            "para exigir certificado de cliente (mTLS) activa SSL en el host",
        ));
    }
    if input.ssl_auto && !input.ssl_enabled {
        return Err(bad("SSL automático requiere SSL activado"));
    }
    if input.ssl_auto && input.certificate_id.is_some() {
        return Err(bad(
            "elige uno: SSL automático o un certificado concreto (no ambos)",
        ));
    }
    if input.redirect_http && !input.ssl_enabled {
        return Err(bad("redirigir HTTP → HTTPS requiere SSL activado"));
    }
    if input.hsts && !input.ssl_enabled {
        return Err(bad("HSTS requiere SSL activado (solo aplica sobre HTTPS)"));
    }
    Ok(())
}

fn validate_host(input: ProxyHostInput, state: &AppState) -> ApiResult<ProxyHostInput> {
    let mut input = input;
    input.domains = normalize_domains(input.domains);
    if input.domains.is_empty() {
        return Err(bad("agrega al menos un dominio"));
    }
    input.upstream_host = input.upstream_host.trim().to_string();
    if input.upstream_host.is_empty() {
        return Err(bad("falta el host del upstream"));
    }
    if input.upstream_port == 0 {
        return Err(bad("el puerto del upstream no puede ser 0"));
    }
    input.upstream_scheme = input.upstream_scheme.trim().to_ascii_lowercase();
    if !matches!(input.upstream_scheme.as_str(), "http" | "https") {
        return Err(bad("el esquema del upstream debe ser http o https"));
    }
    if let Some(cert_id) = input.certificate_id {
        if state.store.get_cert(cert_id).is_none() {
            return Err(bad(format!("el certificado {cert_id} no existe")));
        }
    }
    validate_host_combinations(&input)?;
    input.forward_auth_url = validate_forward_auth(
        input.forward_auth_enabled,
        &input.forward_auth_url,
        input.forward_auth_timeout_secs,
        &input.domains,
    )?;
    if input.upstream_timeout_secs > 3600 {
        return Err(bad("el timeout del upstream no puede pasar de 3600 s"));
    }
    input.allowed_ips = input
        .allowed_ips
        .into_iter()
        .map(|cidr| cidr.trim().to_string())
        .filter(|cidr| !cidr.is_empty())
        .collect();
    for cidr in &input.allowed_ips {
        if util::parse_cidr(cidr).is_none() {
            return Err(bad(format!(
                "IP o rango inválido: «{cidr}» (usa 192.168.1.5 o 10.0.0.0/8)"
            )));
        }
    }
    if let Some(list_id) = input.access_list_id {
        if state.store.get_access_list(list_id).is_none() {
            return Err(bad(format!("la Access List {list_id} no existe")));
        }
        if input.auth_enabled || !input.auth_users.is_empty() || !input.allowed_ips.is_empty() {
            return Err(bad(
                "con una Access List asignada no configures usuarios ni IPs en el host: edítalos en la lista",
            ));
        }
        if !input.ssl_enabled
            && state
                .store
                .get_access_list(list_id)
                .is_some_and(|list| !list.users.is_empty())
        {
            return Err(bad(
                "para asignar una lista con usuarios activa SSL: las credenciales viajarían en claro",
            ));
        }
    }
    if input.ssl_enabled
        && input.ssl_auto
        && input.domains.iter().any(|domain| domain.starts_with("*."))
        && !input
            .domains
            .iter()
            .all(|domain| util::is_ip(domain) || util::is_local_domain(domain))
        && !state.store.has_cloudflare_token()
    {
        return Err(bad(
            "un dominio comodín requiere DNS-01: configura el token de Cloudflare en Ajustes",
        ));
    }
    if input.domains.len() > 256 {
        return Err(bad("máximo 256 dominios por host"));
    }
    if input.auth_users.len() > 32 {
        return Err(bad("máximo 32 usuarios por host"));
    }
    if input.allowed_ips.len() > 64 {
        return Err(bad("máximo 64 IPs o rangos por host"));
    }
    if input.response_headers.len() > 64 {
        return Err(bad("máximo 64 cabeceras de respuesta"));
    }
    if input.upstreams.len() > 32 {
        return Err(bad("máximo 32 upstreams por host"));
    }
    for upstream in &mut input.upstreams {
        upstream.scheme = upstream.scheme.trim().to_ascii_lowercase();
        upstream.host = upstream.host.trim().to_string();
        validate_upstream(upstream)?;
    }

    if input.path_rules.len() > 64 {
        return Err(bad("máximo 64 rutas por path"));
    }
    let mut prefixes = HashSet::new();
    for rule in &mut input.path_rules {
        let raw = rule.prefix.trim();
        if !raw.starts_with('/') || raw.contains("..") {
            return Err(bad(format!(
                "prefijo de ruta inválido: «{raw}» (debe empezar por / y no contener ..)"
            )));
        }
        rule.prefix = crate::upstream::normalize_prefix(raw);
        if !prefixes.insert(rule.prefix.clone()) {
            return Err(bad(format!("ruta repetida: {}", rule.prefix)));
        }
        rule.upstream.scheme = rule.upstream.scheme.trim().to_ascii_lowercase();
        rule.upstream.host = rule.upstream.host.trim().to_string();
        validate_upstream(&rule.upstream)?;
    }

    Ok(input)
}

fn validate_upstream(upstream: &shared::UpstreamTarget) -> ApiResult<()> {
    if upstream.host.is_empty() {
        return Err(bad("un upstream no tiene host"));
    }
    if upstream.port == 0 {
        return Err(bad("el puerto de un upstream no puede ser 0"));
    }
    if !matches!(upstream.scheme.as_str(), "http" | "https") {
        return Err(bad("el esquema de un upstream debe ser http o https"));
    }
    if upstream.weight == 0 {
        return Err(bad("el peso de un upstream debe ser al menos 1"));
    }
    Ok(())
}

async fn list_hosts(_user: AuthUser, State(state): State<AppState>) -> Json<Vec<ProxyHost>> {
    Json(state.store.list_proxy_hosts())
}

/// Convierte los usuarios del formulario en credenciales con hash argon2id.
///
/// `password: None` conserva el hash existente del mismo usuario (edición sin
/// reenviar la contraseña). La contraseña en claro nunca se persiste.
fn resolve_auth_users(
    inputs: Vec<HostAuthUserInput>,
    existing: &[HostAuthUser],
) -> ApiResult<Vec<HostAuthUser>> {
    let mut users: Vec<HostAuthUser> = Vec::new();
    for entry in inputs {
        let username = entry.username.trim();
        if username.is_empty() {
            continue;
        }
        if users.iter().any(|user| user.username == username) {
            return Err(bad(format!("usuario «{username}» repetido")));
        }
        let password_hash = match entry.password {
            Some(password) if !password.is_empty() => {
                auth::hash_password(&password).map_err(internal)?
            }
            _ => existing
                .iter()
                .find(|user| user.username == username)
                .map(|user| user.password_hash.clone())
                .ok_or_else(|| bad(format!("falta la contraseña para «{username}»")))?,
        };
        users.push(HostAuthUser {
            username: username.to_string(),
            password_hash,
        });
    }
    Ok(users)
}

/// Convierte líneas «Nombre: valor» en cabeceras HTTP válidas.
fn parse_response_headers(lines: &[String]) -> ApiResult<Vec<HostHeader>> {
    let mut headers = Vec::new();
    for line in lines {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| bad(format!("cabecera inválida «{line}»: usa Nombre: valor")))?;
        let name = name.trim();
        let value = value.trim();
        axum::http::HeaderName::try_from(name)
            .map_err(|_| bad(format!("nombre de cabecera inválido: «{name}»")))?;
        axum::http::HeaderValue::try_from(value)
            .map_err(|_| bad(format!("valor de cabecera inválido para «{name}»")))?;
        headers.push(HostHeader {
            name: name.to_string(),
            value: value.to_string(),
        });
    }
    Ok(headers)
}

async fn create_host(
    _user: AuthUser,
    State(state): State<AppState>,
    Json(input): Json<ProxyHostInput>,
) -> ApiResult<Json<ProxyHost>> {
    let input = validate_host(input, &state)?;
    let auth_users = resolve_auth_users(input.auth_users.clone(), &[])?;
    let response_headers = parse_response_headers(&input.response_headers)?;
    if input.auth_enabled && auth_users.is_empty() {
        return Err(bad(
            "añade al menos un usuario antes de activar la protección por contraseña",
        ));
    }
    let host = state
        .store
        .add_proxy_host(input, auth_users, response_headers)
        .map_err(internal)?;
    let cert_id = certs::sync_auto_cert(&state, &host).map_err(internal)?;
    let host = state
        .store
        .get_proxy_host(host.id)
        .map(|mut host| {
            host.certificate_id = cert_id.or(host.certificate_id);
            host
        })
        .unwrap_or(host);
    certs::reload_all(&state).map_err(internal)?;
    Ok(Json(host))
}

async fn update_host(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(input): Json<ProxyHostInput>,
) -> ApiResult<Json<ProxyHost>> {
    let input = validate_host(input, &state)?;
    let existing = state
        .store
        .get_proxy_host(id)
        .ok_or_else(|| not_found(format!("host {id} no existe")))?;
    let auth_users = resolve_auth_users(input.auth_users.clone(), &existing.auth_users)?;
    let response_headers = parse_response_headers(&input.response_headers)?;
    if input.auth_enabled && auth_users.is_empty() {
        return Err(bad(
            "añade al menos un usuario antes de activar la protección por contraseña",
        ));
    }
    let host = state
        .store
        .update_proxy_host(id, input, auth_users, response_headers)
        .map_err(internal)?;
    certs::sync_auto_cert(&state, &host).map_err(internal)?;
    certs::reload_all(&state).map_err(internal)?;
    let host = state.store.get_proxy_host(id).unwrap_or(host);
    Ok(Json(host))
}

async fn delete_host(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    let removed = state.store.delete_proxy_host(id).map_err(internal)?;
    if let Some(host) = removed {
        if let Some(cert) = state.store.find_managed_cert(host.id) {
            let _ = certs::delete_cert(&state, cert.view.id);
        }
    }
    certs::reload_all(&state).map_err(internal)?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------- certificados ----------

async fn list_certs(_user: AuthUser, State(state): State<AppState>) -> Json<Vec<Certificate>> {
    Json(state.store.list_certificates())
}

fn validate_cert(input: CertificateInput, state: &AppState) -> ApiResult<CertificateInput> {
    let mut input = input;
    input.domains = normalize_domains(input.domains);
    if input.domains.is_empty() {
        return Err(bad("agrega al menos un dominio o IP"));
    }
    if input.name.trim().is_empty() {
        input.name = input.domains[0].clone();
    }
    if input.source == shared::CertificateSource::Manual {
        return Err(bad(
            "los certificados manuales se suben con «Subir PEM», no por este endpoint",
        ));
    }
    if input.source.is_acme()
        && input
            .domains
            .iter()
            .any(|domain| util::is_ip(domain) || util::is_local_domain(domain))
    {
        return Err(bad(
            "ACME no puede emitir para IPs ni dominios locales (.local, .lan…): usa la CA interna",
        ));
    }
    if input.source == shared::CertificateSource::AcmeCustom
        && input
            .directory_url
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
    {
        return Err(bad("para ACME personalizado indica la URL del directorio"));
    }
    if input.source.is_acme()
        && input.challenge == shared::ChallengeKind::DnsCloudflare
        && !state.store.has_cloudflare_token()
    {
        return Err(bad("DNS-01 requiere el token de Cloudflare en Ajustes"));
    }
    Ok(input)
}

const ISSUE_COOLDOWN_SECS: i64 = 600;

/// Freno para no martillear la CA: cooldown entre intentos y respeto del
/// `retry-after` que Let's Encrypt devuelve en los errores de rate limit.
fn issue_guard(record: &CertRecord) -> ApiResult<()> {
    let now = util::now();
    if let Some(until) = record.rate_limited_until {
        if until > now {
            return Err((
                StatusCode::TOO_MANY_REQUESTS,
                Json(ApiError::new(format!(
                    "Let's Encrypt bloquea este dominio durante {} s más; usa staging mientras tanto",
                    until - now
                ))),
            ));
        }
    }
    let waited = now - record.last_attempt_at;
    if waited < ISSUE_COOLDOWN_SECS {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            Json(ApiError::new(format!(
                "espera {} s antes de volver a emitir",
                ISSUE_COOLDOWN_SECS - waited
            ))),
        ));
    }
    Ok(())
}

async fn create_cert(
    _user: AuthUser,
    State(state): State<AppState>,
    Json(input): Json<CertificateInput>,
) -> ApiResult<Json<Certificate>> {
    let input = validate_cert(input, &state)?;
    // Evita multiplicar certificados para el mismo conjunto de dominios: cada
    // `finalize` cuenta aunque el certificado no se llegue a desplegar.
    let duplicated = state.store.list_cert_records().into_iter().any(|existing| {
        existing.view.domains == input.domains
            && existing.view.source == input.source
            && existing.view.status != CertificateStatus::Error
    });
    if duplicated {
        return Err((
            StatusCode::CONFLICT,
            Json(ApiError::new(
                "ya existe un certificado para estos dominios; edítalo o emítelo desde ahí",
            )),
        ));
    }
    if input.source.is_acme() {
        let directory = acme_directory(input.source, input.directory_url.as_deref());
        let (verdict, usage) = acme_limits::check(
            &input.domains,
            &directory,
            &state.store.acme_history(),
            util::now(),
        );
        if verdict == acme_limits::Verdict::Blocked {
            return Err(too_many(format!(
                "cupo ACME agotado: {}/{} para este conjunto y {}/{} para {} (ventana de 7 días); \
                 no se envió la solicitud a la CA",
                usage.exact_count,
                acme_limits::EXACT_LIMIT,
                usage.registered_count,
                acme_limits::DOMAIN_LIMIT,
                usage.registered_domain
            )));
        }
    }
    let record = state.store.add_cert(&input, None).map_err(internal)?;
    certs::spawn_issue(state.clone(), record.view.id);
    Ok(Json(record.view))
}

/// Un certificado ACME vigente no debe reemplazarse sin confirmación:
/// cada emisión exitosa consume cupo de la CA.
fn acme_reissue_requires_force(record: &CertRecord, now: i64) -> bool {
    record.view.source.is_acme()
        && record.view.status == CertificateStatus::Valid
        && record
            .view
            .expires_at
            .is_some_and(|expires| expires > now + 30 * 86_400)
}

async fn issue_cert(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> ApiResult<Json<Certificate>> {
    let record = state
        .store
        .get_cert(id)
        .ok_or_else(|| not_found(format!("certificado {id} no existe")))?;
    issue_guard(&record)?;

    let force = params
        .get("force")
        .is_some_and(|value| value == "true" || value == "1");

    if !force && acme_reissue_requires_force(&record, util::now()) {
        return Err((
            StatusCode::CONFLICT,
            Json(ApiError::new(
                "este certificado ACME sigue vigente; reemitirlo consume cupo de Let's Encrypt \
                 (5 por conjunto exacto de dominios y 50 por dominio registrado cada semana). \
                 FerroProxy lo renueva automáticamente antes de que caduque: confirma la \
                 reemisión solo si de verdad necesitas reemplazarlo",
            )),
        ));
    }

    if record.view.source.is_acme() {
        let directory = acme_directory(record.view.source, record.directory_url.as_deref());
        let (verdict, usage) = acme_limits::check(
            &record.view.domains,
            &directory,
            &state.store.acme_history(),
            util::now(),
        );
        match verdict {
            acme_limits::Verdict::Blocked => {
                return Err(too_many(format!(
                    "cupo ACME agotado: {}/{} para este conjunto y {}/{} para {} (ventana de 7 días); \
                     no se envió la solicitud a la CA",
                    usage.exact_count,
                    acme_limits::EXACT_LIMIT,
                    usage.registered_count,
                    acme_limits::DOMAIN_LIMIT,
                    usage.registered_domain
                )));
            }
            acme_limits::Verdict::Warn if !force => {
                return Err((
                    StatusCode::CONFLICT,
                    Json(ApiError::new(format!(
                        "cerca del límite de la CA: {}/{} para este conjunto y {}/{} para {}. \
                         Confirma la emisión si de verdad la necesitas",
                        usage.exact_count,
                        acme_limits::EXACT_LIMIT,
                        usage.registered_count,
                        acme_limits::DOMAIN_LIMIT,
                        usage.registered_domain
                    ))),
                ));
            }
            _ => {}
        }
    }

    certs::spawn_issue(state.clone(), id);
    Ok(Json(record.view))
}

async fn acme_usage(_user: AuthUser, State(state): State<AppState>) -> Json<AcmeUsageView> {
    Json(acme_limits::usage_view(
        &state.store.acme_history(),
        util::now(),
    ))
}

// ---------- listas de acceso ----------

/// Lista validada, lista para guardar.
struct PreparedAccessList {
    name: String,
    users: Vec<HostAuthUser>,
    allowed_ips: Vec<String>,
    ip_mode: AccessMode,
    countries: Vec<String>,
}

/// Valida una lista: nombre, usuarios (hash argon2id) y rangos de IP.
fn validate_access_list(
    input: AccessListInput,
    existing_users: &[HostAuthUser],
) -> ApiResult<PreparedAccessList> {
    let name = input.name.trim().to_string();
    if name.is_empty() {
        return Err(bad("la lista necesita un nombre"));
    }
    let mut allowed_ips = Vec::new();
    for cidr in input.allowed_ips {
        let cidr = cidr.trim().to_string();
        if cidr.is_empty() {
            continue;
        }
        if util::parse_cidr(&cidr).is_none() {
            return Err(bad(format!(
                "IP o rango inválido: «{cidr}» (usa 192.168.1.5 o 10.0.0.0/8)"
            )));
        }
        allowed_ips.push(cidr);
    }
    let users = resolve_auth_users(input.users, existing_users)?;
    if users.len() > 32 {
        return Err(bad("máximo 32 usuarios por lista"));
    }
    if allowed_ips.len() > 64 {
        return Err(bad("máximo 64 IPs o rangos por lista"));
    }
    if users.is_empty() && allowed_ips.is_empty() && input.countries.is_empty() {
        return Err(bad(
            "la lista necesita al menos un usuario, una IP o un país",
        ));
    }
    let mut countries = Vec::new();
    for country in input.countries {
        let code = country.trim().to_ascii_uppercase();
        if code.is_empty() {
            continue;
        }
        if code.len() != 2 || !code.chars().all(|c| c.is_ascii_alphabetic()) {
            return Err(bad(format!(
                "código de país inválido: «{code}» (usa dos letras ISO, p. ej. VE)"
            )));
        }
        if !countries.contains(&code) {
            countries.push(code);
        }
    }
    Ok(PreparedAccessList {
        name,
        users,
        allowed_ips,
        ip_mode: input.ip_mode,
        countries,
    })
}

async fn list_access_lists(
    _user: AuthUser,
    State(state): State<AppState>,
) -> Json<Vec<AccessList>> {
    Json(state.store.list_access_lists())
}

async fn create_access_list(
    _user: AuthUser,
    State(state): State<AppState>,
    Json(input): Json<AccessListInput>,
) -> ApiResult<Json<AccessList>> {
    let prepared = validate_access_list(input, &[])?;
    let list = state
        .store
        .add_access_list(
            prepared.name,
            prepared.users,
            prepared.allowed_ips,
            prepared.ip_mode,
            prepared.countries,
        )
        .map_err(internal)?;
    certs::reload_routes(&state);
    Ok(Json(list))
}

async fn update_access_list(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(input): Json<AccessListInput>,
) -> ApiResult<Json<AccessList>> {
    let existing = state
        .store
        .get_access_list(id)
        .ok_or_else(|| not_found(format!("la Access List {id} no existe")))?;
    let prepared = validate_access_list(input, &existing.users)?;
    let list = state
        .store
        .update_access_list(
            id,
            prepared.name,
            prepared.users,
            prepared.allowed_ips,
            prepared.ip_mode,
            prepared.countries,
        )
        .map_err(internal)?;
    certs::reload_routes(&state);
    Ok(Json(list))
}

async fn delete_access_list(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    state.store.delete_access_list(id).map_err(internal)?;
    certs::reload_routes(&state);
    Ok(StatusCode::NO_CONTENT)
}

// ---------- streams TCP/UDP ----------

/// Sincroniza los listeners y deja en el log lo que no pueda levantarse.
fn reload_streams(state: &AppState) {
    let idle = (state.config.body_idle_timeout_secs > 0)
        .then(|| std::time::Duration::from_secs(state.config.body_idle_timeout_secs));
    for (id, err) in
        state
            .streams
            .reload(state.store.list_streams(), state.connections.clone(), idle)
    {
        tracing::warn!(stream = id, %err, "no se pudo iniciar el stream");
    }
}

fn validate_stream(
    input: StreamRuleInput,
    state: &AppState,
    exclude: Option<i64>,
) -> ApiResult<StreamRuleInput> {
    let mut input = input;
    input.name = input.name.trim().to_string();
    input.upstream_host = input.upstream_host.trim().to_string();
    if input.name.is_empty() {
        input.name = format!("{}:{}", input.protocol.label(), input.listen_port);
    }
    if input.listen_port == 0 {
        return Err(bad("el puerto de escucha no puede ser 0"));
    }
    if input.upstream_port == 0 {
        return Err(bad("el puerto del upstream no puede ser 0"));
    }
    if input.upstream_host.is_empty() {
        return Err(bad("falta el host del upstream"));
    }

    let reserved = [
        state.config.http_addr.port(),
        state.config.https_addr.port(),
        state.config.admin_addr.port(),
    ];
    if reserved.contains(&input.listen_port) {
        return Err(bad(format!(
            "el puerto {} lo usa FerroProxy ({}); elige otro",
            input.listen_port,
            reserved
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join("/")
        )));
    }

    if state.store.list_streams().iter().any(|rule| {
        rule.enabled
            && input.enabled
            && Some(rule.id) != exclude
            && rule.listen_port == input.listen_port
    }) {
        return Err((
            StatusCode::CONFLICT,
            Json(ApiError::new(format!(
                "ya hay un stream usando el puerto {}",
                input.listen_port
            ))),
        ));
    }

    input.allowed_ips = input
        .allowed_ips
        .into_iter()
        .map(|cidr| cidr.trim().to_string())
        .filter(|cidr| !cidr.is_empty())
        .collect();
    for cidr in &input.allowed_ips {
        if util::parse_cidr(cidr).is_none() {
            return Err(bad(format!(
                "IP o rango inválido: «{cidr}» (usa 192.168.1.5 o 10.0.0.0/8)"
            )));
        }
    }

    // Comprueba que el puerto esté libre, salvo que sea el mismo socket actual.
    let existing = exclude.and_then(|id| state.store.get_stream(id));
    let same_socket = existing.as_ref().is_some_and(|rule| {
        rule.enabled
            && input.enabled
            && rule.listen_port == input.listen_port
            && rule.protocol == input.protocol
    });
    if input.enabled && !same_socket {
        let bind = (std::net::Ipv4Addr::UNSPECIFIED, input.listen_port);
        let probe = match input.protocol {
            StreamProtocol::Tcp => std::net::TcpListener::bind(bind).map(|_| ()),
            StreamProtocol::Udp => std::net::UdpSocket::bind(bind).map(|_| ()),
        };
        probe.map_err(|err| {
            (
                StatusCode::CONFLICT,
                Json(ApiError::new(format!(
                    "no se pudo escuchar en {}: {err}",
                    input.listen_port
                ))),
            )
        })?;
    }

    Ok(input)
}

async fn list_streams(_user: AuthUser, State(state): State<AppState>) -> Json<Vec<StreamRule>> {
    Json(state.store.list_streams())
}

async fn create_stream(
    _user: AuthUser,
    State(state): State<AppState>,
    Json(input): Json<StreamRuleInput>,
) -> ApiResult<Json<StreamRule>> {
    let input = validate_stream(input, &state, None)?;
    let rule = state.store.add_stream(input).map_err(internal)?;
    reload_streams(&state);
    Ok(Json(rule))
}

async fn update_stream(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(input): Json<StreamRuleInput>,
) -> ApiResult<Json<StreamRule>> {
    if state.store.get_stream(id).is_none() {
        return Err(not_found(format!("el stream {id} no existe")));
    }
    let input = validate_stream(input, &state, Some(id))?;
    let rule = state.store.update_stream(id, input).map_err(internal)?;
    reload_streams(&state);
    Ok(Json(rule))
}

async fn delete_stream(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    state.store.delete_stream(id).map_err(internal)?;
    reload_streams(&state);
    Ok(StatusCode::NO_CONTENT)
}

// ---------- páginas de error ----------

fn validate_error_page(input: ErrorPageInput) -> ApiResult<ErrorPageInput> {
    let domains = normalize_domains(input.domains);
    if domains.is_empty() {
        return Err(bad("agrega al menos un dominio"));
    }
    if domains.len() > 64 {
        return Err(bad("máximo 64 dominios por página de error"));
    }
    if !(400..=599).contains(&input.status) {
        return Err(bad("el código de estado debe estar entre 400 y 599"));
    }
    if input.html.len() > 256 * 1024 {
        return Err(bad("el HTML no puede pasar de 256 KB"));
    }
    Ok(ErrorPageInput {
        domains,
        status: input.status,
        html: input.html,
    })
}

async fn list_error_pages(_user: AuthUser, State(state): State<AppState>) -> Json<Vec<ErrorPage>> {
    Json(state.store.list_error_pages())
}

async fn create_error_page(
    _user: AuthUser,
    State(state): State<AppState>,
    Json(input): Json<ErrorPageInput>,
) -> ApiResult<Json<ErrorPage>> {
    let input = validate_error_page(input)?;
    let page = state.store.add_error_page(input).map_err(internal)?;
    certs::reload_routes(&state);
    Ok(Json(page))
}

async fn update_error_page(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(input): Json<ErrorPageInput>,
) -> ApiResult<Json<ErrorPage>> {
    if state
        .store
        .list_error_pages()
        .iter()
        .all(|page| page.id != id)
    {
        return Err(not_found(format!("la página de error {id} no existe")));
    }
    let input = validate_error_page(input)?;
    let page = state.store.update_error_page(id, input).map_err(internal)?;
    certs::reload_routes(&state);
    Ok(Json(page))
}

async fn delete_error_page(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    state.store.delete_error_page(id).map_err(internal)?;
    certs::reload_routes(&state);
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_cert(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    if let Some(record) = state.store.get_cert(id) {
        if let Some(owner) = record.owner_host_id {
            if let Some(host) = state.store.get_proxy_host(owner) {
                let mut input = host_to_input(&host);
                input.ssl_auto = false;
                input.certificate_id = None;
                let _ = state.store.update_proxy_host(
                    owner,
                    input,
                    host.auth_users.clone(),
                    host.response_headers.clone(),
                );
            }
        }
    }
    certs::delete_cert(&state, id).map_err(internal)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn download_cert(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> ApiResult<impl IntoResponse> {
    let key = params.get("file").map(String::as_str) == Some("key");
    let pem = certs::read_pem(&state, id, key).map_err(internal)?;
    let filename = if key { "key.pem" } else { "cert.pem" };
    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-pem-file"),
    );
    headers.insert(
        CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!("attachment; filename=\"{filename}\""))
            .map_err(|e| internal(e.into()))?,
    );
    Ok((headers, pem))
}

async fn download_ca(_user: AuthUser, State(state): State<AppState>) -> impl IntoResponse {
    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-pem-file"),
    );
    headers.insert(
        CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"ferroproxy-ca.crt\""),
    );
    (headers, state.ca.root_pem().to_string())
}

async fn upload_manual(
    _user: AuthUser,
    State(state): State<AppState>,
    Json(input): Json<ManualCertificateInput>,
) -> ApiResult<Json<Certificate>> {
    let cert = certs::upload_manual(&state, input).map_err(internal)?;
    Ok(Json(cert))
}

// ---------- ajustes ----------

async fn get_settings(_user: AuthUser, State(state): State<AppState>) -> Json<SettingsView> {
    Json(state.store.settings_view(&state.config))
}

async fn update_settings(
    _user: AuthUser,
    State(state): State<AppState>,
    Json(update): Json<SettingsUpdate>,
) -> ApiResult<Json<SettingsView>> {
    state.store.update_settings(update).map_err(internal)?;
    certs::reload_tls(&state).map_err(internal)?;
    Ok(Json(state.store.settings_view(&state.config)))
}

pub fn host_to_input(host: &ProxyHost) -> ProxyHostInput {
    ProxyHostInput {
        domains: host.domains.clone(),
        upstream_scheme: host.upstream_scheme.clone(),
        upstream_host: host.upstream_host.clone(),
        upstream_port: host.upstream_port,
        upstream_tls_verify: host.upstream_tls_verify,
        ssl_enabled: host.ssl_enabled,
        ssl_auto: host.ssl_auto,
        certificate_id: host.certificate_id,
        redirect_http: host.redirect_http,
        hsts: host.hsts,
        websocket: host.websocket,
        enabled: host.enabled,
        auth_enabled: host.auth_enabled,
        auth_users: host
            .auth_users
            .iter()
            .map(|user| HostAuthUserInput {
                username: user.username.clone(),
                password: None,
            })
            .collect(),
        upstream_timeout_secs: host.upstream_timeout_secs,
        max_body_bytes: host.max_body_bytes,
        allowed_ips: host.allowed_ips.clone(),
        response_headers: host
            .response_headers
            .iter()
            .map(|header| format!("{}: {}", header.name, header.value))
            .collect(),
        access_list_id: host.access_list_id,
        rate_limit_rps: host.rate_limit_rps,
        rate_limit_burst: host.rate_limit_burst,
        upstreams: host.upstreams.clone(),
        path_rules: host.path_rules.clone(),
        mtls_enabled: host.mtls_enabled,
        forward_auth_enabled: host.forward_auth_enabled,
        forward_auth_url: host.forward_auth_url.clone(),
        forward_auth_timeout_secs: host.forward_auth_timeout_secs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shared::UpstreamTarget;

    fn upstream(scheme: &str, port: u16, weight: u32) -> UpstreamTarget {
        UpstreamTarget {
            scheme: scheme.into(),
            host: "127.0.0.1".into(),
            port,
            tls_verify: true,
            weight,
        }
    }

    #[test]
    fn normaliza_y_deduplica_dominios() {
        let domains = normalize_domains(vec![
            " App.Test.Local ".into(),
            "app.test.local".into(),
            "".into(),
            "*.TEST.local".into(),
        ]);
        assert_eq!(domains, vec!["app.test.local", "*.test.local"]);
    }

    #[test]
    fn rechaza_upstreams_invalidos() {
        assert!(validate_upstream(&upstream("ftp", 80, 1)).is_err());
        assert!(validate_upstream(&upstream("http", 0, 1)).is_err());
        assert!(validate_upstream(&upstream("http", 80, 0)).is_err());

        let mut no_host = upstream("http", 80, 1);
        no_host.host = String::new();
        assert!(validate_upstream(&no_host).is_err());

        assert!(validate_upstream(&upstream("https", 8443, 2)).is_ok());
    }

    #[test]
    fn usuarios_se_hashean_y_se_conservan() {
        let existing = vec![HostAuthUser {
            username: "ana".into(),
            password_hash: auth::hash_password("secreta").unwrap(),
        }];

        // Sin contraseña nueva se conserva el hash.
        let kept = resolve_auth_users(
            vec![HostAuthUserInput {
                username: "ana".into(),
                password: None,
            }],
            &existing,
        )
        .unwrap();
        assert_eq!(kept[0].password_hash, existing[0].password_hash);

        // Con contraseña nueva se reemplaza y verifica con argon2id.
        let replaced = resolve_auth_users(
            vec![HostAuthUserInput {
                username: "ana".into(),
                password: Some("otra".into()),
            }],
            &existing,
        )
        .unwrap();
        assert_ne!(replaced[0].password_hash, existing[0].password_hash);
        assert!(auth::verify_password(&replaced[0].password_hash, "otra"));

        // Usuario desconocido sin contraseña y nombres repetidos se rechazan.
        assert!(resolve_auth_users(
            vec![HostAuthUserInput {
                username: "luis".into(),
                password: None,
            }],
            &existing,
        )
        .is_err());
        assert!(resolve_auth_users(
            vec![
                HostAuthUserInput {
                    username: "ana".into(),
                    password: Some("x".into()),
                },
                HostAuthUserInput {
                    username: "ana".into(),
                    password: Some("y".into()),
                },
            ],
            &existing,
        )
        .is_err());
    }

    #[test]
    fn valida_listas_de_acceso() {
        let base = AccessListInput {
            name: " panel ".into(),
            users: Vec::new(),
            allowed_ips: vec!["10.0.0.0/8".into()],
            ip_mode: AccessMode::Allow,
            countries: vec!["ve".into()],
        };

        let prepared = validate_access_list(base.clone(), &[]).unwrap();
        assert_eq!(prepared.name, "panel");
        assert_eq!(prepared.countries, vec!["VE"]);

        // Sin usuarios, IPs ni países no vale.
        let empty = AccessListInput {
            allowed_ips: Vec::new(),
            countries: Vec::new(),
            ..base.clone()
        };
        assert!(validate_access_list(empty, &[]).is_err());

        // CIDR inválido.
        let bad_cidr = AccessListInput {
            allowed_ips: vec!["no-es-cidr".into()],
            ..base.clone()
        };
        assert!(validate_access_list(bad_cidr, &[]).is_err());

        // País inválido (debe ser ISO de 2 letras).
        let bad_country = AccessListInput {
            countries: vec!["VEN".into()],
            ..base
        };
        assert!(validate_access_list(bad_country, &[]).is_err());
    }

    #[test]
    fn valida_cabeceras_de_respuesta() {
        let headers = parse_response_headers(&[
            "X-Frame-Options: DENY".into(),
            "Referrer-Policy: no-referrer".into(),
            "  ".into(),
        ])
        .unwrap();
        assert_eq!(headers.len(), 2);
        assert_eq!(headers[0].name, "X-Frame-Options");
        assert_eq!(headers[0].value, "DENY");

        assert!(parse_response_headers(&["sin-dos-puntos".into()]).is_err());
        assert!(parse_response_headers(&["Nombre con espacios: v".into()]).is_err());
    }

    #[test]
    fn forward_auth_desactivado_no_procesa_nada() {
        let domains = vec!["app.test.local".to_string()];
        // Apagado: se devuelve cadena vacía aunque la URL sea basura.
        assert_eq!(
            validate_forward_auth(false, "no es una url", 999, &domains).unwrap(),
            ""
        );
        // Encendido: la misma basura se rechaza.
        assert!(validate_forward_auth(true, "no es una url", 0, &domains).is_err());
        // URL válida y normalizada (sin espacios).
        assert_eq!(
            validate_forward_auth(true, "  http://auth.local/verify  ", 5, &domains).unwrap(),
            "http://auth.local/verify"
        );
        // Bucle: apunta al propio host.
        assert!(validate_forward_auth(true, "http://app.test.local/verify", 0, &domains).is_err());
        // Timeout fuera de rango.
        assert!(validate_forward_auth(true, "http://auth.local/verify", 61, &domains).is_err());
    }

    fn host_input() -> ProxyHostInput {
        host_to_input(&crate::test_support::proxy_host(1, &["a.test.local"], true))
    }

    #[test]
    fn rechaza_combinaciones_incompatibles() {
        // El fixture viene con SSL desactivado.
        let base = host_input();

        let mut input = base.clone();
        input.ssl_enabled = true;
        input.ssl_auto = true;
        input.certificate_id = Some(3);
        assert!(
            validate_host_combinations(&input).is_err(),
            "SSL automático + certificado concreto"
        );
        input.certificate_id = None;
        assert!(validate_host_combinations(&input).is_ok());

        let mut input = base.clone();
        input.ssl_auto = true;
        assert!(validate_host_combinations(&input).is_err(), "auto sin SSL");

        let mut input = base.clone();
        input.redirect_http = true;
        assert!(
            validate_host_combinations(&input).is_err(),
            "redirect sin SSL"
        );

        let mut input = base.clone();
        input.hsts = true;
        assert!(validate_host_combinations(&input).is_err(), "HSTS sin SSL");

        let mut input = base.clone();
        input.auth_enabled = true;
        assert!(validate_host_combinations(&input).is_err(), "auth sin SSL");

        let mut input = base.clone();
        input.mtls_enabled = true;
        assert!(validate_host_combinations(&input).is_err(), "mTLS sin SSL");

        // Con SSL activo, el resto es compatible.
        let mut input = base;
        input.ssl_enabled = true;
        input.ssl_auto = true;
        input.redirect_http = true;
        input.hsts = true;
        input.auth_enabled = true;
        input.mtls_enabled = true;
        assert!(validate_host_combinations(&input).is_ok());
    }
}
