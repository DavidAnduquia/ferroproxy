use dioxus::prelude::*;
use gloo_timers::future::TimeoutFuture;
use shared::{HostAuthUserInput, PathRule, ProxyHost, ProxyHostInput, UpstreamTarget};

use crate::api;
use crate::icons::{IconPlus, IconRefresh};
use crate::spinner::{settle, LoadState, LoadingBar, LoadingSpinner, RefreshNote};

/// Check con ayuda contextual: el icono `?` muestra su propio tooltip al
/// pasar el ratón o al enfocarlo con el teclado.
#[component]
fn CheckRow(
    label: &'static str,
    tip: &'static str,
    checked: bool,
    onchange: EventHandler<bool>,
) -> Element {
    rsx! {
        label { class: "check-row",
            input {
                r#type: "checkbox",
                checked,
                onchange: move |event| onchange.call(event.checked()),
            }
            span { "{label}" }
            span {
                class: "tip",
                tabindex: "0",
                aria_label: "{tip}",
                onclick: move |event| event.prevent_default(),
                span { class: "tip-icon", "?" }
                span { class: "tip-text", role: "tooltip", "{tip}" }
            }
        }
    }
}

#[derive(Clone)]
struct Draft {
    id: Option<i64>,
    domains: String,
    upstream_scheme: String,
    upstream_host: String,
    upstream_port: String,
    upstream_tls_verify: bool,
    ssl_enabled: bool,
    ssl_auto: bool,
    certificate_id: Option<i64>,
    redirect_http: bool,
    hsts: bool,
    websocket: bool,
    enabled: bool,
    auth_enabled: bool,
    auth_users: Vec<HostAuthUserInput>,
    upstream_timeout_secs: String,
    max_body_mb: String,
    allowed_ips: String,
    response_headers: String,
    /// Lista de acceso reutilizable asignada (si existe, manda sobre lo inline).
    access_list_id: Option<i64>,
    rate_limit_rps: String,
    rate_limit_burst: String,
    /// Pool de upstreams extra para balanceo.
    upstreams: Vec<UpstreamTarget>,
    /// Reglas de enrutado por path.
    path_rules: Vec<PathRule>,
    /// Exige certificado de cliente (mTLS).
    mtls_enabled: bool,
    /// Delega la autenticación en un servicio externo.
    forward_auth_enabled: bool,
    forward_auth_url: String,
    forward_auth_timeout_secs: String,
}

impl Default for Draft {
    fn default() -> Self {
        Self {
            id: None,
            domains: String::new(),
            upstream_scheme: "http".into(),
            upstream_host: "127.0.0.1".into(),
            upstream_port: "80".into(),
            upstream_tls_verify: true,
            ssl_enabled: true,
            ssl_auto: true,
            certificate_id: None,
            redirect_http: true,
            hsts: false,
            websocket: true,
            enabled: true,
            auth_enabled: false,
            auth_users: Vec::new(),
            upstream_timeout_secs: String::new(),
            max_body_mb: String::new(),
            allowed_ips: String::new(),
            response_headers: String::new(),
            access_list_id: None,
            rate_limit_rps: String::new(),
            rate_limit_burst: String::new(),
            upstreams: Vec::new(),
            path_rules: Vec::new(),
            mtls_enabled: false,
            forward_auth_enabled: false,
            forward_auth_url: String::new(),
            forward_auth_timeout_secs: String::new(),
        }
    }
}

impl Draft {
    fn from_host(host: &ProxyHost) -> Self {
        Self {
            id: Some(host.id),
            domains: host.domains.join("\n"),
            upstream_scheme: host.upstream_scheme.clone(),
            upstream_host: host.upstream_host.clone(),
            upstream_port: host.upstream_port.to_string(),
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
            upstream_timeout_secs: if host.upstream_timeout_secs == 0 {
                String::new()
            } else {
                host.upstream_timeout_secs.to_string()
            },
            max_body_mb: if host.max_body_bytes == 0 {
                String::new()
            } else {
                (host.max_body_bytes / (1024 * 1024)).to_string()
            },
            allowed_ips: host.allowed_ips.join("\n"),
            response_headers: host
                .response_headers
                .iter()
                .map(|header| format!("{}: {}", header.name, header.value))
                .collect::<Vec<_>>()
                .join("\n"),
            access_list_id: host.access_list_id,
            rate_limit_rps: if host.rate_limit_rps == 0 {
                String::new()
            } else {
                host.rate_limit_rps.to_string()
            },
            rate_limit_burst: if host.rate_limit_burst == 0 {
                String::new()
            } else {
                host.rate_limit_burst.to_string()
            },
            upstreams: host.upstreams.clone(),
            path_rules: host.path_rules.clone(),
            mtls_enabled: host.mtls_enabled,
            forward_auth_enabled: host.forward_auth_enabled,
            forward_auth_url: host.forward_auth_url.clone(),
            forward_auth_timeout_secs: if host.forward_auth_timeout_secs == 0 {
                String::new()
            } else {
                host.forward_auth_timeout_secs.to_string()
            },
        }
    }
}

#[component]
pub fn Hosts(on_open_access: EventHandler<i64>) -> Element {
    let mut revision = use_signal(|| 0u32);
    let mut refreshing = use_signal(|| false);
    let mut refresh_state = use_signal(|| LoadState::Idle);
    let hosts = use_resource(move || {
        let _ = revision();
        async move { api::hosts().await }
    });
    let certs = use_resource(|| async { api::certificates().await });
    let access_lists = use_resource(move || {
        let _ = revision();
        async move { api::access_lists().await }
    });

    let mut draft = use_signal(Draft::default);
    let mut editing = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);
    let mut busy = use_signal(|| false);
    // Usuario y contraseña nuevos para el basic auth del host.
    let mut auth_user = use_signal(String::new);
    let mut auth_pass = use_signal(String::new);
    // Sección "Avanzado" plegada salvo que el host ya tenga valores.
    let mut show_advanced = use_signal(|| false);

    let cert_list = certs
        .cloned()
        .and_then(|result| result.ok())
        .unwrap_or_default();
    let access_list_items = access_lists
        .cloned()
        .and_then(|result| result.ok())
        .unwrap_or_default();

    let save = move |event: FormEvent| {
        event.prevent_default();
        if busy() {
            return;
        }
        let d = draft();
        let Ok(port) = d.upstream_port.trim().parse::<u16>() else {
            error.set(Some("el puerto del upstream no es válido".into()));
            return;
        };
        if port == 0 {
            error.set(Some("el puerto del upstream no puede ser 0".into()));
            return;
        }
        if d.upstream_host.trim().is_empty() {
            error.set(Some("falta el host del upstream".into()));
            return;
        }
        if d.auth_enabled && !d.ssl_enabled {
            error.set(Some(
                "para proteger con contraseña activa SSL: sin HTTPS las credenciales viajarían en claro"
                    .into(),
            ));
            return;
        }
        if d.auth_enabled && d.auth_users.is_empty() {
            error.set(Some("añade al menos un usuario para la protección".into()));
            return;
        }
        busy.set(true);
        error.set(None);
        let timeout: u32 = d.upstream_timeout_secs.trim().parse().unwrap_or(0);
        let max_body_mb: u64 = d.max_body_mb.trim().parse().unwrap_or(0);
        let rate_limit_rps: u32 = d.rate_limit_rps.trim().parse().unwrap_or(0);
        let rate_limit_burst: u32 = d.rate_limit_burst.trim().parse().unwrap_or(0);
        spawn(async move {
            let input = ProxyHostInput {
                domains: d
                    .domains
                    .split([',', '\n'])
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(str::to_string)
                    .collect(),
                upstream_scheme: d.upstream_scheme,
                upstream_host: d.upstream_host,
                upstream_port: port,
                upstream_tls_verify: d.upstream_tls_verify,
                ssl_enabled: d.ssl_enabled,
                ssl_auto: d.ssl_auto,
                certificate_id: d.certificate_id,
                redirect_http: d.redirect_http,
                hsts: d.hsts,
                websocket: d.websocket,
                enabled: d.enabled,
                auth_enabled: if d.access_list_id.is_some() {
                    false
                } else {
                    d.auth_enabled
                },
                auth_users: if d.access_list_id.is_some() {
                    Vec::new()
                } else {
                    d.auth_users
                },
                upstream_timeout_secs: timeout,
                max_body_bytes: max_body_mb * 1024 * 1024,
                allowed_ips: if d.access_list_id.is_some() {
                    Vec::new()
                } else {
                    d.allowed_ips
                        .split([',', '\n'])
                        .map(str::trim)
                        .filter(|value| !value.is_empty())
                        .map(str::to_string)
                        .collect()
                },
                response_headers: d
                    .response_headers
                    .lines()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(str::to_string)
                    .collect(),
                access_list_id: d.access_list_id,
                rate_limit_rps,
                rate_limit_burst,
                upstreams: d.upstreams,
                path_rules: d.path_rules,
                mtls_enabled: d.mtls_enabled,
                forward_auth_enabled: d.forward_auth_enabled,
                forward_auth_url: d.forward_auth_url,
                forward_auth_timeout_secs: d.forward_auth_timeout_secs.trim().parse().unwrap_or(0),
            };
            let result = match d.id {
                Some(id) => api::update_host(id, &input).await,
                None => api::create_host(&input).await,
            };
            match result {
                Ok(_) => {
                    draft.set(Draft::default());
                    editing.set(false);
                    show_advanced.set(false);
                    revision += 1;
                }
                Err(err) => error.set(Some(err.message)),
            }
            busy.set(false);
        });
    };

    rsx! {
        div { class: "page-head",
            div { class: "spacer" }
            if refreshing() {
                LoadingSpinner { size: 28 }
            }
            RefreshNote { state: refresh_state() }
            button {
                class: "ghost",
                disabled: refreshing(),
                onclick: move |_| {
                    if refreshing() {
                        return;
                    }
                    refreshing.set(true);
                    refresh_state.set(LoadState::Loading);
                    let before = hosts.cloned().and_then(|result| result.ok());
                    revision += 1;
                    spawn(async move {
                        // La barra permanece al menos 3 s; si el backend tarda más, se prolonga.
                        let result = settle(hosts, 3000).await;
                        refresh_state.set(match result {
                            Some(Ok(list)) => {
                                if Some(list) == before {
                                    LoadState::Unchanged
                                } else {
                                    LoadState::Success
                                }
                            }
                            _ => LoadState::Error,
                        });
                        refreshing.set(false);
                        TimeoutFuture::new(900).await;
                        refresh_state.set(LoadState::Idle);
                    });
                },
                IconRefresh {}
                "Refrescar"
            }
            LoadingBar { state: refresh_state() }
            button {
                class: "primary",
                onclick: move |_| {
                    draft.set(Draft::default());
                    editing.set(true);
                    show_advanced.set(false);
                    error.set(None);
                },
                IconPlus {}
                "Nuevo host"
            }
        }

        if editing() {
            form { class: "form-card", onsubmit: save,
                h2 {
                    if draft().id.is_some() { "Editar proxy host" } else { "Nuevo proxy host" }
                }
                label { "Dominios (separados por coma o salto de línea)",
                    textarea {
                        placeholder: "app.example.com\n*.example.com",
                        value: draft().domains,
                        oninput: move |event| draft.write().domains = event.value()
                    }
                }
                div { class: "row",
                    label { "Esquema upstream",
                        select {
                            value: draft().upstream_scheme,
                            onchange: move |event| draft.write().upstream_scheme = event.value(),
                            option { value: "http", "http" }
                            option { value: "https", "https" }
                        }
                    }
                    label { "Host upstream",
                        input {
                            value: draft().upstream_host,
                            oninput: move |event| draft.write().upstream_host = event.value()
                        }
                    }
                    label { "Puerto",
                        input {
                            r#type: "number",
                            min: "1",
                            max: "65535",
                            value: draft().upstream_port,
                            oninput: move |event| draft.write().upstream_port = event.value()
                        }
                    }
                }
                label { "Certificado existente (opcional)",
                    select {
                        value: draft().certificate_id.map(|id| id.to_string()).unwrap_or_default(),
                        onchange: move |event| {
                            let value = event.value();
                            draft.write().certificate_id = if value.is_empty() { None } else { value.parse().ok() };
                        },
                        option { value: "", "Ninguno (usar CA interna)" }
                        for cert in cert_list {
                            option { value: "{cert.id}", "{cert.name} · {cert.source.label()}" }
                        }
                    }
                }
                div { class: "checks-grid",
                    div { class: "check-group",
                        h3 { "Acceso" }
                        label { "Access List asignada",
                            select {
                                value: draft().access_list_id.map(|id| id.to_string()).unwrap_or_default(),
                                onchange: move |event| {
                                    let value = event.value();
                                    draft.write().access_list_id = if value.is_empty() { None } else { value.parse().ok() };
                                },
                                option { value: "", "Ninguna (configurar abajo)" }
                                for list in access_list_items {
                                    option { value: "{list.id}", "{list.name}" }
                                }
                            }
                        }
                        if draft().access_list_id.is_some() {
                            p { class: "muted small",
                                "La Access List reemplaza los usuarios e IPs de este host. Se edita desde el botón → de la columna Dominios."
                            }
                        } else {
                        CheckRow {
                            label: "Proteger con contraseña (basic auth)",
                            tip: "Exige usuario y contraseña antes de reenviar al upstream. Requiere SSL activo: las credenciales viajan cifradas por HTTPS. Se guardan como hash argon2id, nunca en claro.",
                            checked: draft().auth_enabled,
                            onchange: move |value| draft.write().auth_enabled = value,
                        }
                        CheckRow {
                            label: "Exigir certificado de cliente (mTLS)",
                            tip: "Pide un certificado de cliente en el handshake TLS. Se confía en la CA configurada en Configuración (o la CA interna si no hay otra). No afecta al login del panel. Requiere SSL activo.",
                            checked: draft().mtls_enabled,
                            onchange: move |value| draft.write().mtls_enabled = value,
                        }
                        if draft().auth_enabled {
                            if !draft().ssl_enabled {
                                div { class: "alert err", "Basic auth requiere SSL activado." }
                            }
                            div { class: "tag-list",
                                for (index, user) in draft().auth_users.iter().cloned().enumerate() {
                                    span { key: "{user.username}", class: "badge accent",
                                        "{user.username}"
                                        button {
                                            class: "ghost",
                                            onclick: move |_| {
                                                draft.write().auth_users.remove(index);
                                            },
                                            "quitar"
                                        }
                                    }
                                }
                            }
                            div { class: "row",
                                label { "Usuario",
                                    input {
                                        value: auth_user(),
                                        oninput: move |event| auth_user.set(event.value())
                                    }
                                }
                                label { "Contraseña",
                                    input {
                                        r#type: "password",
                                        value: auth_pass(),
                                        oninput: move |event| auth_pass.set(event.value())
                                    }
                                }
                                button {
                                    r#type: "button",
                                    onclick: move |_| {
                                        let username = auth_user().trim().to_string();
                                        let password = auth_pass();
                                        if username.is_empty() || password.is_empty() {
                                            return;
                                        }
                                        draft.write().auth_users.push(HostAuthUserInput {
                                            username,
                                            password: Some(password),
                                        });
                                        auth_user.set(String::new());
                                        auth_pass.set(String::new());
                                    },
                                    "Añadir"
                                }
                            }
                            p { class: "muted small",
                                "Al editar, los usuarios ya guardados conservan su contraseña; solo se reemplaza si escribes una nueva."
                            }
                        }
                        }
                        CheckRow {
                            label: "Delegar autenticación (forward-auth)",
                            tip: "Consulta a un servicio externo (Authelia, Authentik, oauth2-proxy) antes de reenviar. Falla cerrado: si el servicio no responde, se deniega. Desactivado por defecto.",
                            checked: draft().forward_auth_enabled,
                            onchange: move |value| draft.write().forward_auth_enabled = value,
                        }
                        if draft().forward_auth_enabled {
                            label { "URL del servicio de auth",
                                input {
                                    placeholder: "http://authelia.local:9091/api/verify",
                                    value: draft().forward_auth_url,
                                    oninput: move |event| draft.write().forward_auth_url = event.value()
                                }
                            }
                            label { "Timeout (s, 0 = 5)",
                                input {
                                    r#type: "number",
                                    min: "0",
                                    max: "60",
                                    value: draft().forward_auth_timeout_secs,
                                    oninput: move |event| draft.write().forward_auth_timeout_secs = event.value()
                                }
                            }
                        }
                    }
                    div { class: "check-group",
                        h3 { "Certificado y HTTPS" }
                        CheckRow {
                            label: "SSL",
                            tip: "Habilita HTTPS en el puerto 443 para este dominio.",
                            checked: draft().ssl_enabled,
                            onchange: move |value| draft.write().ssl_enabled = value,
                        }
                        CheckRow {
                            label: "SSL automático",
                            tip: "Emite y renueva el certificado solo: CA interna para IPs y dominios locales, Let's Encrypt DNS-01 si hay token de Cloudflare o HTTP-01 si no lo hay.",
                            checked: draft().ssl_auto,
                            onchange: move |value| draft.write().ssl_auto = value,
                        }
                        CheckRow {
                            label: "Redirigir HTTP → HTTPS",
                            tip: "Envía una redirección 301 desde el puerto 80. Requiere SSL activado.",
                            checked: draft().redirect_http,
                            onchange: move |value| draft.write().redirect_http = value,
                        }
                        CheckRow {
                            label: "HSTS",
                            tip: "Añade Strict-Transport-Security a las respuestas HTTPS para que el navegador use siempre TLS.",
                            checked: draft().hsts,
                            onchange: move |value| draft.write().hsts = value,
                        }
                    }
                    div { class: "check-group",
                        h3 { "Upstream y estado" }
                        CheckRow {
                            label: "Verificar TLS del upstream",
                            tip: "Valida el certificado del servidor de detrás. Desactívalo solo si es autofirmado, por ejemplo Incus.",
                            checked: draft().upstream_tls_verify,
                            onchange: move |value| draft.write().upstream_tls_verify = value,
                        }
                        CheckRow {
                            label: "WebSocket",
                            tip: "Permite la actualización de la conexión a WebSocket (Connection: Upgrade).",
                            checked: draft().websocket,
                            onchange: move |value| draft.write().websocket = value,
                        }
                        CheckRow {
                            label: "Activo",
                            tip: "Si lo desactivas, el host deja de estar en la tabla de rutas del proxy.",
                            checked: draft().enabled,
                            onchange: move |value| draft.write().enabled = value,
                        }
                    }
                    div { class: "check-group",
                        h3 { "Avanzado" }
                        button {
                            r#type: "button",
                            class: "ghost",
                            onclick: move |_| show_advanced.set(!show_advanced()),
                            if show_advanced() { "Ocultar opciones" } else { "Mostrar opciones" }
                        }
                        if show_advanced() {
                        label { "Timeout del upstream (s, 0 = sin límite)",
                            input {
                                r#type: "number",
                                min: "0",
                                max: "3600",
                                value: draft().upstream_timeout_secs,
                                oninput: move |event| draft.write().upstream_timeout_secs = event.value()
                            }
                        }
                        label { "Tamaño máximo de subida (MB, 0 = sin límite)",
                            input {
                                r#type: "number",
                                min: "0",
                                value: draft().max_body_mb,
                                oninput: move |event| draft.write().max_body_mb = event.value()
                            }
                        }
                        label { "IPs permitidas (una por línea, vacío = todas)",
                            textarea {
                                placeholder: "192.168.1.0/24\n10.0.0.5",
                                value: draft().allowed_ips,
                                oninput: move |event| draft.write().allowed_ips = event.value()
                            }
                        }
                        label { "Cabeceras extra de respuesta (Nombre: valor por línea)",
                            textarea {
                                placeholder: "X-Frame-Options: DENY\nReferrer-Policy: no-referrer",
                                value: draft().response_headers,
                                oninput: move |event| draft.write().response_headers = event.value()
                            }
                        }
                        div { class: "row",
                            label { "Límite de peticiones/s por IP (0 = sin límite)",
                                input {
                                    r#type: "number",
                                    min: "0",
                                    value: draft().rate_limit_rps,
                                    oninput: move |event| draft.write().rate_limit_rps = event.value()
                                }
                            }
                            label { "Ráfaga (0 = igual al límite)",
                                input {
                                    r#type: "number",
                                    min: "0",
                                    value: draft().rate_limit_burst,
                                    oninput: move |event| draft.write().rate_limit_burst = event.value()
                                }
                            }
                        }
                        h3 { "Balanceo de upstreams" }
                        p { class: "muted small",
                            "Si añades destinos, se usa esta lista como pool de balanceo (el upstream principal de arriba se ignora). Con la lista vacía se usa el upstream principal."
                        }
                        for (index, target) in draft().upstreams.iter().cloned().enumerate() {
                            div { class: "row", key: "{index}",
                                label { "Esquema",
                                    select {
                                        value: target.scheme,
                                        onchange: move |event| {
                                            if let Some(up) = draft.write().upstreams.get_mut(index) { up.scheme = event.value(); }
                                        },
                                        option { value: "http", "http" }
                                        option { value: "https", "https" }
                                    }
                                }
                                label { "Host",
                                    input {
                                        value: target.host,
                                        oninput: move |event| {
                                            if let Some(up) = draft.write().upstreams.get_mut(index) { up.host = event.value(); }
                                        }
                                    }
                                }
                                label { "Puerto",
                                    input {
                                        r#type: "number",
                                        min: "1",
                                        max: "65535",
                                        value: target.port.to_string(),
                                        oninput: move |event| {
                                            if let Ok(port) = event.value().parse::<u16>() {
                                                if let Some(up) = draft.write().upstreams.get_mut(index) { up.port = port; }
                                            }
                                        }
                                    }
                                }
                                label { "Peso",
                                    input {
                                        r#type: "number",
                                        min: "1",
                                        value: target.weight.to_string(),
                                        oninput: move |event| {
                                            if let Ok(weight) = event.value().parse::<u32>() {
                                                if let Some(up) = draft.write().upstreams.get_mut(index) { up.weight = weight.max(1); }
                                            }
                                        }
                                    }
                                }
                                label { class: "check-row",
                                    input {
                                        r#type: "checkbox",
                                        checked: target.tls_verify,
                                        onchange: move |event| {
                                            if let Some(up) = draft.write().upstreams.get_mut(index) { up.tls_verify = event.checked(); }
                                        }
                                    }
                                    "Verificar TLS"
                                }
                                button {
                                    r#type: "button",
                                    class: "ghost",
                                    onclick: move |_| { draft.write().upstreams.remove(index); },
                                    "Quitar"
                                }
                            }
                        }
                        button {
                            r#type: "button",
                            class: "ghost",
                            onclick: move |_| {
                                draft.write().upstreams.push(UpstreamTarget {
                                    scheme: "http".into(),
                                    host: "127.0.0.1".into(),
                                    port: 80,
                                    tls_verify: true,
                                    weight: 1,
                                });
                            },
                            "Añadir upstream"
                        }
                        h3 { "Rutas por path" }
                        p { class: "muted small",
                            "El prefijo más largo gana. Con «quitar prefijo», /api/x se reenvía como /x."
                        }
                        for (index, rule) in draft().path_rules.iter().cloned().enumerate() {
                            div { class: "row", key: "path-{index}",
                                label { "Prefijo",
                                    input {
                                        placeholder: "/api",
                                        value: rule.prefix,
                                        oninput: move |event| {
                                            if let Some(item) = draft.write().path_rules.get_mut(index) { item.prefix = event.value(); }
                                        }
                                    }
                                }
                                label { class: "check-row",
                                    input {
                                        r#type: "checkbox",
                                        checked: rule.strip_prefix,
                                        onchange: move |event| {
                                            if let Some(item) = draft.write().path_rules.get_mut(index) { item.strip_prefix = event.checked(); }
                                        }
                                    }
                                    "Quitar prefijo"
                                }
                                label { "Host",
                                    input {
                                        value: rule.upstream.host,
                                        oninput: move |event| {
                                            if let Some(item) = draft.write().path_rules.get_mut(index) { item.upstream.host = event.value(); }
                                        }
                                    }
                                }
                                label { "Puerto",
                                    input {
                                        r#type: "number",
                                        min: "1",
                                        max: "65535",
                                        value: rule.upstream.port.to_string(),
                                        oninput: move |event| {
                                            if let Ok(port) = event.value().parse::<u16>() {
                                                if let Some(item) = draft.write().path_rules.get_mut(index) { item.upstream.port = port; }
                                            }
                                        }
                                    }
                                }
                                button {
                                    r#type: "button",
                                    class: "ghost",
                                    onclick: move |_| { draft.write().path_rules.remove(index); },
                                    "Quitar"
                                }
                            }
                        }
                        button {
                            r#type: "button",
                            class: "ghost",
                            onclick: move |_| {
                                draft.write().path_rules.push(PathRule {
                                    prefix: "/api".into(),
                                    strip_prefix: false,
                                    upstream: UpstreamTarget {
                                        scheme: "http".into(),
                                        host: "127.0.0.1".into(),
                                        port: 80,
                                        tls_verify: true,
                                        weight: 1,
                                    },
                                });
                            },
                            "Añadir ruta"
                        }
                        }
                    }
                }
                if let Some(message) = error() {
                    div { class: "alert err", "{message}" }
                }
                div { class: "form-actions",
                    button { r#type: "submit", class: "primary", disabled: busy(),
                        if busy() { "Guardando…" } else { "Guardar" }
                    }
                    button {
                        r#type: "button",
                        onclick: move |_| {
                            editing.set(false);
                            draft.set(Draft::default());
                            show_advanced.set(false);
                            error.set(None);
                        },
                        "Cancelar"
                    }
                }
            }
        }

        {match hosts.cloned() {
            None => rsx! { div { class: "empty", "Cargando…" } },
            Some(Err(err)) => rsx! { div { class: "alert err", "{err}" } },
            Some(Ok(list)) => rsx! {
                div { class: "table-wrap",
                    table {
                        thead {
                            tr {
                                th { "Dominios" }
                                th { "Upstream" }
                                th { "SSL" }
                                th { "Estado" }
                                th { }
                            }
                        }
                        tbody {
                            if list.is_empty() {
                                tr { td { colspan: "5", class: "empty", "Sin proxy hosts todavía" } }
                            }
                            for host in list {
                                tr { key: "{host.id}",
                                    td {
                                        div { class: "tag-list",
                                            for domain in host.domains.clone() {
                                                if domain.starts_with("*.") {
                                                    span { key: "{domain}", class: "badge accent", "{domain}" }
                                                } else {
                                                    a {
                                                        key: "{domain}",
                                                        class: "badge accent",
                                                        href: if host.ssl_enabled { format!("https://{domain}") } else { format!("http://{domain}") },
                                                        target: "_blank",
                                                        rel: "noopener noreferrer",
                                                        "{domain}"
                                                    }
                                                }
                                                button {
                                                    class: "ghost icon-btn",
                                                    title: "Ver Access List de este host",
                                                    onclick: {
                                                        let id = host.id;
                                                        move |_| on_open_access.call(id)
                                                    },
                                                    svg {
                                                        view_box: "0 0 24 24",
                                                        fill: "none",
                                                        stroke: "currentColor",
                                                        stroke_width: "1.8",
                                                        stroke_linecap: "round",
                                                        stroke_linejoin: "round",
                                                        path { d: "M5 12h14" }
                                                        path { d: "M13 6l6 6-6 6" }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    td { class: "mono small", "{host.upstream_scheme}://{host.upstream_host}:{host.upstream_port}" }
                                    td {
                                        if host.ssl_enabled {
                                            if host.ssl_auto {
                                                span { class: "badge ssl", "SSL auto" }
                                            } else {
                                                span { class: "badge ssl", "SSL" }
                                            }
                                        } else {
                                            span { class: "badge", "sin SSL" }
                                        }
                                        if host.auth_enabled {
                                            span { class: "badge ok", "auth" }
                                        }
                                        if host.mtls_enabled {
                                            span { class: "badge ok", "mTLS" }
                                        }
                                        if host.forward_auth_enabled {
                                            span { class: "badge ok", "fwd-auth" }
                                        }
                                    }
                                    td {
                                        if host.enabled {
                                            span { class: "badge status on", "activo" }
                                        } else {
                                            span { class: "badge status off", "pausado" }
                                        }
                                    }
                                    td { class: "actions right",
                                        button {
                                            class: "ghost",
                                            onclick: {
                                                let host = host.clone();
                                                move |_| {
                                                    let has_advanced = host.upstream_timeout_secs > 0
                                                        || host.max_body_bytes > 0
                                                        || !host.allowed_ips.is_empty()
                                                        || !host.response_headers.is_empty();
                                                    show_advanced.set(has_advanced);
                                                    draft.set(Draft::from_host(&host));
                                                    editing.set(true);
                                                    error.set(None);
                                                }
                                            },
                                            "Editar"
                                        }
                                        button {
                                            class: "danger",
                                            onclick: {
                                                let id = host.id;
                                                move |_| {
                                                    spawn(async move {
                                                        match api::delete_host(id).await {
                                                            Ok(()) => revision += 1,
                                                            Err(err) => error.set(Some(err.message)),
                                                        }
                                                    });
                                                }
                                            },
                                            "Eliminar"
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }}
    }
}
