use dioxus::prelude::*;
use shared::{HostAuthUserInput, ProxyHost, ProxyHostInput};

use crate::api;

/// Convierte el host en la entrada que espera la API (sin reenviar secretos:
/// las contraseñas existentes se conservan con `password: None`).
fn host_input(host: &ProxyHost) -> ProxyHostInput {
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

/// Detalle del Access List de un proxy host.
///
/// El control de acceso en FerroProxy vive en el registro del host (no en
/// cada dominio ni en el certificado). Aquí se visualiza, se crean listas
/// reutilizables y se asignan al host.
#[component]
pub fn HostAccess(
    host_id: i64,
    on_back: EventHandler<()>,
    /// Navega a Listas de acceso; `true` abre el formulario de creación.
    on_open_lists: EventHandler<bool>,
) -> Element {
    let mut revision = use_signal(|| 0u32);
    let hosts = use_resource(move || {
        let _ = revision();
        async move { api::hosts().await }
    });
    let lists = use_resource(move || {
        let _ = revision();
        async move { api::access_lists().await }
    });

    let mut error = use_signal(|| None::<String>);
    let mut notice = use_signal(|| None::<String>);
    let mut busy = use_signal(|| false);
    let mut selected = use_signal(String::new);

    let host = hosts
        .cloned()
        .and_then(|result| result.ok())
        .and_then(|list| list.into_iter().find(|host| host.id == host_id));
    let list_items = lists
        .cloned()
        .and_then(|result| result.ok())
        .unwrap_or_default();
    let assigned = host
        .as_ref()
        .and_then(|host| host.access_list_id)
        .and_then(|id| list_items.iter().find(|list| list.id == id).cloned());

    rsx! {
        div { class: "page-head",
            h1 { "Access List del host" }
            div { class: "spacer" }
            button {
                class: "ghost",
                onclick: move |_| on_back.call(()),
                "← Volver a Proxy hosts"
            }
        }

        if let Some(message) = notice() {
            div { class: "alert ok", "{message}" }
        }
        if let Some(message) = error() {
            div { class: "alert err", "{message}" }
        }

        {match host.clone() {
            None => rsx! { div { class: "empty", "Cargando…" } },
            Some(host) => rsx! {
                div { class: "form-card",
                    h2 {
                        "Host #{host.id} · {host.upstream_scheme}://{host.upstream_host}:{host.upstream_port}"
                    }
                    div { class: "tag-list",
                        for domain in host.domains.clone() {
                            span { key: "{domain}", class: "badge accent", "{domain}" }
                        }
                    }
                    p { class: "muted small",
                        "El Access List se comparte entre todos los dominios de este host."
                    }

                    if let Some(list) = assigned.clone() {
                        div { class: "row",
                            span { class: "badge ok", "Lista: {list.name}" }
                            span { class: "badge", "{list.ip_mode.label()}" }
                            span { class: "muted small", "id #{list.id}" }
                        }
                        if !list.users.is_empty() {
                            div { class: "table-wrap",
                                table {
                                    thead {
                                        tr {
                                            th { "Usuario" }
                                            th { "Contraseña" }
                                        }
                                    }
                                    tbody {
                                        for user in list.users.clone() {
                                            tr { key: "{user.username}",
                                                td { "{user.username}" }
                                                td { class: "muted small", "hash argon2id (no se muestra)" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        if list.allowed_ips.is_empty() && list.countries.is_empty() {
                            p { class: "muted small", "Sin reglas de IP/país." }
                        } else {
                            if !list.allowed_ips.is_empty() {
                                h3 { "IPs / rangos" }
                                div { class: "tag-list",
                                    for cidr in list.allowed_ips.clone() {
                                        span { key: "{cidr}", class: "badge", "{cidr}" }
                                    }
                                }
                            }
                            if !list.countries.is_empty() {
                                h3 { "Países" }
                                div { class: "tag-list",
                                    for code in list.countries.clone() {
                                        span { key: "{code}", class: "badge accent", "{code}" }
                                    }
                                }
                            }
                        }
                    } else {
                        div { class: "alert ok", "Sin Access List: usa la configuración propia del host." }
                        if host.auth_enabled && !host.auth_users.is_empty() {
                            span { class: "badge ok", "Basic auth del host" }
                            div { class: "tag-list",
                                for user in host.auth_users.clone() {
                                    span { key: "{user.username}", class: "badge accent", "{user.username}" }
                                }
                            }
                        }
                        if !host.allowed_ips.is_empty() {
                            h3 { "IPs permitidas (host)" }
                            div { class: "tag-list",
                                for cidr in host.allowed_ips.clone() {
                                    span { key: "{cidr}", class: "badge", "{cidr}" }
                                }
                            }
                        }
                    }

                    if host.forward_auth_enabled {
                        div { class: "row",
                            span { class: "badge ok", "forward-auth" }
                            span { class: "muted small mono", "{host.forward_auth_url}" }
                        }
                    }

                    div { class: "row",
                        label { "Asignar Access List",
                            select {
                                value: selected(),
                                onchange: move |event| selected.set(event.value()),
                                option { value: "", "Ninguna (config del host)" }
                                for list in list_items.clone() {
                                    option { value: "{list.id}", "{list.name}" }
                                }
                            }
                        }
                        button {
                            class: "primary",
                            disabled: busy(),
                            onclick: {
                                let host = host.clone();
                                move |_| {
                                    let host = host.clone();
                                    if busy() {
                                        return;
                                    }
                                    let list_id = selected().parse::<i64>().ok();
                                    busy.set(true);
                                    error.set(None);
                                    notice.set(None);
                                    spawn(async move {
                                        let mut input = host_input(&host);
                                        input.access_list_id = list_id;
                                        // La lista manda: se vacía lo inline para no tener dos fuentes.
                                        input.auth_enabled = false;
                                        input.auth_users = Vec::new();
                                        input.allowed_ips = Vec::new();
                                        match api::update_host(host.id, &input).await {
                                            Ok(_) => {
                                                notice.set(Some("Access List actualizada.".into()));
                                                revision += 1;
                                            }
                                            Err(err) => error.set(Some(err.message)),
                                        }
                                        busy.set(false);
                                    });
                                }
                            },
                            "Asignar"
                        }
                    }
                    p { class: "muted small",
                        "Al asignar una lista se vacían los usuarios e IPs propios del host."
                    }
                    div { class: "form-actions",
                        button { class: "ghost", onclick: move |_| on_open_lists.call(false),
                            "Ir a Listas de acceso"
                        }
                        button { class: "primary", onclick: move |_| on_open_lists.call(true),
                            "Crear lista de acceso"
                        }
                    }
                }
            },
        }}
    }
}
