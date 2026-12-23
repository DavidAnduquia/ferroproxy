use dioxus::prelude::*;
use shared::{AccessListInput, AccessMode, HostAuthUserInput};

use crate::api;
use crate::icons::IconPlus;

/// Gestión de Access Lists reutilizables: usuarios (basic auth) y/o IPs.
#[component]
pub fn AccessLists(create_on_open: bool) -> Element {
    let mut revision = use_signal(|| 0u32);
    let lists = use_resource(move || {
        let _ = revision();
        async move { api::access_lists().await }
    });

    let mut error = use_signal(|| None::<String>);
    let mut notice = use_signal(|| None::<String>);
    let mut busy = use_signal(|| false);
    let mut show_form = use_signal(|| create_on_open);
    let mut editing_id = use_signal(|| None::<i64>);

    let mut name = use_signal(String::new);
    let mut ips = use_signal(String::new);
    let mut ip_mode = use_signal(|| AccessMode::Allow);
    let mut countries = use_signal(String::new);
    let mut users = use_signal(Vec::<HostAuthUserInput>::new);
    let mut new_user = use_signal(String::new);
    let mut new_pass = use_signal(String::new);

    let submit = move |event: FormEvent| {
        event.prevent_default();
        if busy() {
            return;
        }
        busy.set(true);
        error.set(None);
        notice.set(None);
        let payload = AccessListInput {
            name: name(),
            users: users(),
            allowed_ips: ips()
                .split([',', '\n'])
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
                .collect(),
            ip_mode: ip_mode(),
            countries: countries()
                .split([',', '\n', ' '])
                .map(|value| value.trim().to_ascii_uppercase())
                .filter(|value| !value.is_empty())
                .collect(),
        };
        let editing = editing_id();
        spawn(async move {
            let result = match editing {
                Some(id) => api::update_access_list(id, &payload).await.map(|_| ()),
                None => api::create_access_list(&payload).await.map(|_| ()),
            };
            match result {
                Ok(()) => {
                    show_form.set(false);
                    notice.set(Some("Lista guardada.".into()));
                    revision += 1;
                }
                Err(err) => error.set(Some(err.message)),
            }
            busy.set(false);
        });
    };

    rsx! {
        div { class: "page-head",
            h1 { "Listas de acceso" }
            div { class: "spacer" }
            button {
                class: "primary",
                onclick: move |_| {
                    editing_id.set(None);
                    name.set(String::new());
                    ips.set(String::new());
                    ip_mode.set(AccessMode::Allow);
                    countries.set(String::new());
                    users.set(Vec::new());
                    new_user.set(String::new());
                    new_pass.set(String::new());
                    error.set(None);
                    show_form.set(true);
                },
                IconPlus {}
                "Nueva lista"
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
                h2 { if editing_id().is_some() { "Editar lista" } else { "Nueva lista" } }
                label { "Nombre",
                    input {
                        placeholder: "panel-privado",
                        value: name(),
                        oninput: move |event| name.set(event.value())
                    }
                }
                if !users().is_empty() {
                    div { class: "tag-list",
                        for (index, user) in users().iter().cloned().enumerate() {
                            span { key: "{user.username}", class: "badge accent",
                                "{user.username}"
                                button {
                                    class: "ghost",
                                    onclick: move |_| {
                                        users.write().remove(index);
                                    },
                                    "quitar"
                                }
                            }
                        }
                    }
                }
                div { class: "row",
                    label { "Usuario",
                        input {
                            value: new_user(),
                            oninput: move |event| new_user.set(event.value())
                        }
                    }
                    label { "Contraseña",
                        input {
                            r#type: "password",
                            value: new_pass(),
                            oninput: move |event| new_pass.set(event.value())
                        }
                    }
                    button {
                        r#type: "button",
                        onclick: move |_| {
                            let username = new_user().trim().to_string();
                            let password = new_pass();
                            if username.is_empty() || password.is_empty() {
                                return;
                            }
                            users.write().push(HostAuthUserInput {
                                username,
                                password: Some(password),
                            });
                            new_user.set(String::new());
                            new_pass.set(String::new());
                        },
                        "Añadir"
                    }
                }
                label { "IPs o rangos (opcional, coma o salto de línea)",
                    textarea {
                        placeholder: "192.168.1.0/24",
                        value: ips(),
                        oninput: move |event| ips.set(event.value())
                    }
                }
                div { class: "row",
                    label { "Modo de las reglas de IP/país",
                        select {
                            value: ip_mode().as_str(),
                            onchange: move |event| ip_mode.set(AccessMode::from_str(&event.value())),
                            option { value: "allow", "Permitir solo coincidencias" }
                            option { value: "deny", "Bloquear coincidencias" }
                        }
                    }
                    label { "Países (ISO de 2 letras, p. ej. VE)",
                        input {
                            placeholder: "VE, CO",
                            value: countries(),
                            oninput: move |event| countries.set(event.value())
                        }
                    }
                }
                p { class: "muted small",
                    "Los países solo se pueden evaluar si la petición llega a través de Cloudflare con «Confiar en cabeceras de Cloudflare» activado en Configuración."
                }
                div { class: "form-actions",
                    button { r#type: "submit", class: "primary", disabled: busy(),
                        if busy() { "Guardando…" } else { "Guardar" }
                    }
                    button { r#type: "button", onclick: move |_| show_form.set(false), "Cancelar" }
                }
            }
        }

        {match lists.cloned() {
            None => rsx! { div { class: "empty", "Cargando…" } },
            Some(Err(err)) => rsx! { div { class: "alert err", "{err}" } },
            Some(Ok(list)) => rsx! {
                div { class: "table-wrap",
                    table {
                        thead {
                            tr {
                                th { "Nombre" }
                                th { "Modo" }
                                th { "Usuarios" }
                                th { "IPs / países" }
                                th { }
                            }
                        }
                        tbody {
                            if list.is_empty() {
                                tr { td { colspan: "5", class: "empty", "Sin listas todavía" } }
                            }
                            for item in list {
                                tr { key: "{item.id}",
                                    td {
                                        div { "{item.name}" }
                                        div { class: "muted small mono", "#{item.id}" }
                                    }
                                    td {
                                        match item.ip_mode {
                                            AccessMode::Allow => rsx! { span { class: "badge ok", "permitir" } },
                                            AccessMode::Deny => rsx! { span { class: "badge err", "bloquear" } },
                                        }
                                    }
                                    td {
                                        div { class: "tag-list",
                                            if item.users.is_empty() {
                                                span { class: "muted small", "—" }
                                            }
                                            for user in item.users.clone() {
                                                span { key: "{user.username}", class: "badge accent", "{user.username}" }
                                            }
                                        }
                                    }
                                    td {
                                        div { class: "tag-list",
                                            if item.allowed_ips.is_empty() && item.countries.is_empty() {
                                                span { class: "muted small", "todas" }
                                            }
                                            for cidr in item.allowed_ips.clone() {
                                                span { key: "{cidr}", class: "badge", "{cidr}" }
                                            }
                                            for code in item.countries.clone() {
                                                span { key: "pais-{code}", class: "badge accent", "🌐 {code}" }
                                            }
                                        }
                                    }
                                    td { class: "actions right",
                                        button {
                                            class: "ghost",
                                            onclick: {
                                                let item = item.clone();
                                                move |_| {
                                                    editing_id.set(Some(item.id));
                                                    name.set(item.name.clone());
                                                    ips.set(item.allowed_ips.join("\n"));
                                                    ip_mode.set(item.ip_mode);
                                                    countries.set(item.countries.join(", "));
                                                    users.set(
                                                        item.users
                                                            .iter()
                                                            .map(|user| HostAuthUserInput {
                                                                username: user.username.clone(),
                                                                password: None,
                                                            })
                                                            .collect(),
                                                    );
                                                    new_user.set(String::new());
                                                    new_pass.set(String::new());
                                                    error.set(None);
                                                    show_form.set(true);
                                                }
                                            },
                                            "Editar"
                                        }
                                        button {
                                            class: "danger",
                                            onclick: {
                                                let id = item.id;
                                                move |_| {
                                                    spawn(async move {
                                                        match api::delete_access_list(id).await {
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
