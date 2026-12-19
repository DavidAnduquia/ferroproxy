use dioxus::prelude::*;
use shared::{StreamProtocol, StreamRuleInput};

use crate::api;

/// Reglas de proxy TCP/UDP (streams): escucha en un puerto y reenvía.
#[component]
pub fn Streams() -> Element {
    let mut revision = use_signal(|| 0u32);
    let rules = use_resource(move || {
        let _ = revision();
        async move { api::streams().await }
    });

    let mut error = use_signal(|| None::<String>);
    let mut notice = use_signal(|| None::<String>);
    let mut busy = use_signal(|| false);
    let mut show_form = use_signal(|| false);
    let mut editing_id = use_signal(|| None::<i64>);

    let mut name = use_signal(String::new);
    let mut protocol = use_signal(|| StreamProtocol::Tcp);
    let mut listen_port = use_signal(String::new);
    let mut upstream_host = use_signal(|| "127.0.0.1".to_string());
    let mut upstream_port = use_signal(String::new);
    let mut allowed_ips = use_signal(String::new);
    let mut enabled = use_signal(|| true);

    let submit = move |event: FormEvent| {
        event.prevent_default();
        if busy() {
            return;
        }
        let Ok(listen) = listen_port().trim().parse::<u16>() else {
            error.set(Some("el puerto de escucha no es válido".into()));
            return;
        };
        let Ok(upstream) = upstream_port().trim().parse::<u16>() else {
            error.set(Some("el puerto del upstream no es válido".into()));
            return;
        };
        busy.set(true);
        error.set(None);
        notice.set(None);
        let payload = StreamRuleInput {
            name: name(),
            protocol: protocol(),
            listen_port: listen,
            upstream_host: upstream_host(),
            upstream_port: upstream,
            allowed_ips: allowed_ips()
                .split([',', '\n'])
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
                .collect(),
            enabled: enabled(),
        };
        let editing = editing_id();
        spawn(async move {
            let result = match editing {
                Some(id) => api::update_stream(id, &payload).await.map(|_| ()),
                None => api::create_stream(&payload).await.map(|_| ()),
            };
            match result {
                Ok(()) => {
                    show_form.set(false);
                    notice.set(Some("Stream guardado.".into()));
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
            button {
                class: "primary",
                onclick: move |_| {
                    editing_id.set(None);
                    name.set(String::new());
                    protocol.set(StreamProtocol::Tcp);
                    listen_port.set(String::new());
                    upstream_host.set("127.0.0.1".to_string());
                    upstream_port.set(String::new());
                    allowed_ips.set(String::new());
                    enabled.set(true);
                    error.set(None);
                    show_form.set(true);
                },
                "Nuevo stream"
            }
        }

        if let Some(message) = notice() {
            div { class: "alert ok", "{message}" }
        }
        if let Some(message) = error() {
            div { class: "alert err", "{message}" }
        }

        if show_form() {
            form { class: "form-card", onsubmit: submit,
                h2 { if editing_id().is_some() { "Editar stream" } else { "Nuevo stream" } }
                div { class: "row",
                    label { "Nombre",
                        input {
                            placeholder: "ssh-casa",
                            value: name(),
                            oninput: move |event| name.set(event.value())
                        }
                    }
                    label { "Protocolo",
                        select {
                            value: protocol().as_str(),
                            onchange: move |event| protocol.set(StreamProtocol::from_str(&event.value())),
                            option { value: "tcp", "TCP" }
                            option { value: "udp", "UDP" }
                        }
                    }
                }
                div { class: "row",
                    label { "Puerto de escucha",
                        input {
                            r#type: "number",
                            min: "1",
                            max: "65535",
                            placeholder: "2222",
                            value: listen_port(),
                            oninput: move |event| listen_port.set(event.value())
                        }
                    }
                    label { "Host del upstream",
                        input {
                            value: upstream_host(),
                            oninput: move |event| upstream_host.set(event.value())
                        }
                    }
                    label { "Puerto del upstream",
                        input {
                            r#type: "number",
                            min: "1",
                            max: "65535",
                            placeholder: "22",
                            value: upstream_port(),
                            oninput: move |event| upstream_port.set(event.value())
                        }
                    }
                }
                label { "IPs permitidas (opcional, una por línea)",
                    textarea {
                        placeholder: "192.168.1.0/24",
                        value: allowed_ips(),
                        oninput: move |event| allowed_ips.set(event.value())
                    }
                }
                div { class: "checks",
                    label {
                        input {
                            r#type: "checkbox",
                            checked: enabled(),
                            onchange: move |event| enabled.set(event.checked())
                        }
                        "Activo"
                    }
                }
                p { class: "muted small",
                    "Un stream es un túnel de bytes: no aplica TLS, cabeceras ni basic auth. Solo se filtra por IP de origen."
                }
                div { class: "form-actions",
                    button { r#type: "submit", class: "primary", disabled: busy(),
                        if busy() { "Guardando…" } else { "Guardar" }
                    }
                    button { r#type: "button", onclick: move |_| show_form.set(false), "Cancelar" }
                }
            }
        }

        {match rules.cloned() {
            None => rsx! { div { class: "empty", "Cargando…" } },
            Some(Err(err)) => rsx! { div { class: "alert err", "{err}" } },
            Some(Ok(list)) => rsx! {
                div { class: "table-wrap",
                    table {
                        thead {
                            tr {
                                th { "Nombre" }
                                th { "Escucha" }
                                th { "Upstream" }
                                th { "IPs permitidas" }
                                th { "Estado" }
                                th { }
                            }
                        }
                        tbody {
                            if list.is_empty() {
                                tr { td { colspan: "6", class: "empty", "Sin streams todavía" } }
                            }
                            for rule in list {
                                tr { key: "{rule.id}",
                                    td {
                                        div { "{rule.name}" }
                                        div { class: "muted small mono", "#{rule.id}" }
                                    }
                                    td { class: "mono small", "{rule.protocol.label()} :{rule.listen_port}" }
                                    td { class: "mono small", "{rule.upstream_host}:{rule.upstream_port}" }
                                    td {
                                        div { class: "tag-list",
                                            if rule.allowed_ips.is_empty() {
                                                span { class: "muted small", "todas" }
                                            }
                                            for cidr in rule.allowed_ips.clone() {
                                                span { key: "{cidr}", class: "badge", "{cidr}" }
                                            }
                                        }
                                    }
                                    td {
                                        if rule.enabled {
                                            span { class: "badge ok", "activo" }
                                        } else {
                                            span { class: "badge", "pausado" }
                                        }
                                    }
                                    td { class: "actions right",
                                        button {
                                            class: "ghost",
                                            onclick: {
                                                let rule = rule.clone();
                                                move |_| {
                                                    editing_id.set(Some(rule.id));
                                                    name.set(rule.name.clone());
                                                    protocol.set(rule.protocol);
                                                    listen_port.set(rule.listen_port.to_string());
                                                    upstream_host.set(rule.upstream_host.clone());
                                                    upstream_port.set(rule.upstream_port.to_string());
                                                    allowed_ips.set(rule.allowed_ips.join("\n"));
                                                    enabled.set(rule.enabled);
                                                    error.set(None);
                                                    show_form.set(true);
                                                }
                                            },
                                            "Editar"
                                        }
                                        button {
                                            class: "danger",
                                            onclick: {
                                                let id = rule.id;
                                                move |_| {
                                                    spawn(async move {
                                                        match api::delete_stream(id).await {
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
