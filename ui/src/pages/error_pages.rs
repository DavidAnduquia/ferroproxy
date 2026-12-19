use dioxus::prelude::*;
use shared::ErrorPageInput;

use crate::api;

/// Páginas de error personalizadas por dominio (equivalente al "404 host" de NPM).
#[component]
pub fn ErrorPages() -> Element {
    let mut revision = use_signal(|| 0u32);
    let pages = use_resource(move || {
        let _ = revision();
        async move { api::error_pages().await }
    });

    let mut error = use_signal(|| None::<String>);
    let mut notice = use_signal(|| None::<String>);
    let mut busy = use_signal(|| false);
    let mut show_form = use_signal(|| false);
    let mut editing_id = use_signal(|| None::<i64>);

    let mut domains = use_signal(String::new);
    let mut status = use_signal(|| "404".to_string());
    let mut html = use_signal(String::new);

    let submit = move |event: FormEvent| {
        event.prevent_default();
        if busy() {
            return;
        }
        let Ok(code) = status().trim().parse::<u16>() else {
            error.set(Some("el código de estado no es válido".into()));
            return;
        };
        busy.set(true);
        error.set(None);
        notice.set(None);
        let payload = ErrorPageInput {
            domains: domains()
                .split([',', '\n'])
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
                .collect(),
            status: code,
            html: html(),
        };
        let editing = editing_id();
        spawn(async move {
            let result = match editing {
                Some(id) => api::update_error_page(id, &payload).await.map(|_| ()),
                None => api::create_error_page(&payload).await.map(|_| ()),
            };
            match result {
                Ok(()) => {
                    show_form.set(false);
                    notice.set(Some("Página guardada.".into()));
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
                    domains.set(String::new());
                    status.set("404".to_string());
                    html.set(String::new());
                    error.set(None);
                    show_form.set(true);
                },
                "Nueva página"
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
                h2 { if editing_id().is_some() { "Editar página" } else { "Nueva página" } }
                label { "Dominios (coma o salto de línea)",
                    textarea {
                        placeholder: "404.ejemplo.com\n*.mi-red.local",
                        value: domains(),
                        oninput: move |event| domains.set(event.value())
                    }
                }
                label { "Código de estado (400-599)",
                    input {
                        r#type: "number",
                        min: "400",
                        max: "599",
                        value: status(),
                        oninput: move |event| status.set(event.value())
                    }
                }
                label { "HTML",
                    textarea {
                        placeholder: "<h1>No encontrado</h1>",
                        value: html(),
                        oninput: move |event| html.set(event.value())
                    }
                }
                p { class: "muted small",
                    "Se sirve cuando el dominio no coincide con ningún Proxy host. Máximo 256 KB de HTML."
                }
                div { class: "form-actions",
                    button { r#type: "submit", class: "primary", disabled: busy(),
                        if busy() { "Guardando…" } else { "Guardar" }
                    }
                    button { r#type: "button", onclick: move |_| show_form.set(false), "Cancelar" }
                }
            }
        }

        {match pages.cloned() {
            None => rsx! { div { class: "empty", "Cargando…" } },
            Some(Err(err)) => rsx! { div { class: "alert err", "{err}" } },
            Some(Ok(list)) => rsx! {
                div { class: "table-wrap",
                    table {
                        thead {
                            tr {
                                th { "Dominios" }
                                th { "Estado" }
                                th { "HTML" }
                                th { }
                            }
                        }
                        tbody {
                            if list.is_empty() {
                                tr { td { colspan: "4", class: "empty", "Sin páginas de error todavía" } }
                            }
                            for page in list {
                                tr { key: "{page.id}",
                                    td {
                                        div { class: "tag-list",
                                            for domain in page.domains.clone() {
                                                span { key: "{domain}", class: "badge accent", "{domain}" }
                                            }
                                        }
                                    }
                                    td { span { class: "badge", "{page.status}" } }
                                    td { class: "muted small", "{page.html.len()} bytes" }
                                    td { class: "actions right",
                                        button {
                                            class: "ghost",
                                            onclick: {
                                                let page = page.clone();
                                                move |_| {
                                                    editing_id.set(Some(page.id));
                                                    domains.set(page.domains.join("\n"));
                                                    status.set(page.status.to_string());
                                                    html.set(page.html.clone());
                                                    error.set(None);
                                                    show_form.set(true);
                                                }
                                            },
                                            "Editar"
                                        }
                                        button {
                                            class: "danger",
                                            onclick: {
                                                let id = page.id;
                                                move |_| {
                                                    spawn(async move {
                                                        match api::delete_error_page(id).await {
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
