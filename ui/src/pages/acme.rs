use dioxus::prelude::*;
use gloo_timers::future::TimeoutFuture;
use shared::SettingsUpdate;

use crate::api;
use crate::icons::IconRefresh;
use crate::spinner::{settle, LoadState, LoadingBar, RefreshNote};

fn ca_label(url: &str) -> &'static str {
    if url.contains("staging") {
        "Let's Encrypt (staging)"
    } else if url.contains("letsencrypt") {
        "Let's Encrypt"
    } else {
        "ACME personalizado"
    }
}

#[component]
pub fn AcmeDns() -> Element {
    let mut settings = use_resource(|| async { api::settings().await });
    let mut refreshing = use_signal(|| false);
    let mut refresh_state = use_signal(|| LoadState::Idle);

    let mut show_token_form = use_signal(|| false);
    let mut token = use_signal(String::new);
    let mut cf_set = use_signal(|| false);
    let mut busy = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);
    let mut notice = use_signal(|| None::<String>);

    use_effect(move || {
        if let Some(Ok(view)) = settings.cloned() {
            cf_set.set(view.cloudflare_token_set);
        }
    });

    let save_token = move |event: FormEvent| {
        event.prevent_default();
        if busy() || token().trim().is_empty() {
            return;
        }
        busy.set(true);
        error.set(None);
        notice.set(None);
        let value = token();
        spawn(async move {
            let update = SettingsUpdate {
                cloudflare_token: Some(value),
                ..Default::default()
            };
            match api::update_settings(&update).await {
                Ok(_) => {
                    token.set(String::new());
                    show_token_form.set(false);
                    notice.set(Some("Token de Cloudflare guardado.".into()));
                    settings.restart();
                }
                Err(err) => error.set(Some(err.message)),
            }
            busy.set(false);
        });
    };

    rsx! {
        div { class: "page-head",
            h1 { "Acme y DNS" }
            div { class: "spacer" }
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
                    settings.restart();
                    spawn(async move {
                        // La barra permanece al menos 3 s; si el backend tarda más, se prolonga.
                        let result = settle(settings, 3000).await;
                        refresh_state.set(match result {
                            Some(Ok(_)) => LoadState::Success,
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
        }

        if let Some(message) = notice() {
            div { class: "alert ok", "{message}" }
        }
        if let Some(message) = error() {
            div { class: "alert err", "{message}" }
        }

        h2 { class: "section-title", "Autoridades ACME" }
        p { class: "muted small",
            "Cuentas registradas por directorio de CA. La «Autoridad» que eliges al crear un certificado se resuelve contra esta lista."
        }
        {match settings.cloned() {
            None => rsx! { div { class: "empty", "Cargando…" } },
            Some(Err(err)) => rsx! { div { class: "alert err", "{err}" } },
            Some(Ok(view)) => rsx! {
                div { class: "table-wrap",
                    table {
                        thead {
                            tr {
                                th { "CA" }
                                th { "Directorio" }
                                th { "Cuenta" }
                                th { "Email de contacto" }
                                th { "Estado" }
                            }
                        }
                        tbody {
                            if view.acme_accounts.is_empty() {
                                tr {
                                    td { colspan: "5", class: "empty",
                                        "Sin cuentas todavía: el backend las crea automáticamente al emitir el primer certificado."
                                    }
                                }
                            }
                            for account in view.acme_accounts {
                                tr { key: "{account.directory_url}",
                                    td { "{ca_label(&account.directory_url)}" }
                                    td { class: "mono small", "{account.directory_url}" }
                                    td { class: "mono small",
                                        if let Some(id) = account.account_id { "{id}" } else { "—" }
                                    }
                                    td {
                                        input {
                                            class: "email-input",
                                            r#type: "email",
                                            value: "{account.email}",
                                            placeholder: "sin email",
                                            title: "Pulsa Enter o sal del campo para guardar",
                                            onchange: {
                                                let directory = account.directory_url.clone();
                                                move |event| {
                                                    let email = event.value();
                                                    let directory = directory.clone();
                                                    spawn(async move {
                                                        match api::set_acme_contact(&directory, &email).await {
                                                            Ok(()) => {
                                                                notice.set(Some("Email ACME actualizado.".into()));
                                                                settings.restart();
                                                            }
                                                            Err(err) => error.set(Some(err.message)),
                                                        }
                                                    });
                                                }
                                            }
                                        }
                                    }
                                    td { span { class: "badge ok", "registrada" } }
                                }
                            }
                        }
                    }
                }
            },
        }}
        div { class: "section-head",
            h2 { class: "section-title", "Validación y proveedores DNS" }
            div { class: "spacer" }
            button {
                class: "primary",
                onclick: move |_| {
                    token.set(String::new());
                    error.set(None);
                    show_token_form.set(!show_token_form());
                },
                "Agregar"
            }
        }

        if show_token_form() {
            form { class: "form-card", onsubmit: save_token,
                h2 { "Cuenta de proveedor DNS" }
                label { "Token de API de Cloudflare",
                    input {
                        r#type: "password",
                        placeholder: if cf_set() {
                            "•••••••• (configurado; escribe uno nuevo para reemplazarlo)"
                        } else {
                            "Token con Zone:Read + DNS:Edit"
                        },
                        value: token(),
                        oninput: move |event| token.set(event.value())
                    }
                }
                p { class: "hint",
                    "Se usa para DNS-01: FerroProxy crea y borra el TXT _acme-challenge. Permisos: Zone:Read + DNS:Edit. Se guarda en state.json (0600)."
                }
                div { class: "form-actions",
                    button { r#type: "submit", class: "primary", disabled: busy() || token().trim().is_empty(),
                        if busy() { "Guardando…" } else { "Guardar" }
                    }
                    button { r#type: "button", onclick: move |_| show_token_form.set(false), "Cancelar" }
                }
            }
        }

        div { class: "table-wrap",
            table {
                thead {
                    tr {
                        th { "Método" }
                        th { "Proveedor" }
                        th { "Registro" }
                        th { "Estado" }
                        th { }
                    }
                }
                tbody {
                    tr {
                        td { span { class: "badge accent", "DNS-01" } }
                        td { "Cloudflare" }
                        td { class: "mono small", "TXT _acme-challenge.<dominio>" }
                        td {
                            if cf_set() {
                                span { class: "badge ok", "token configurado" }
                            } else {
                                span { class: "badge", "sin token" }
                            }
                        }
                        td { class: "actions right",
                            if cf_set() {
                                button {
                                    class: "danger",
                                    onclick: move |_| {
                                        spawn(async move {
                                            let update = SettingsUpdate {
                                                cloudflare_token: Some(String::new()),
                                                ..Default::default()
                                            };
                                            match api::update_settings(&update).await {
                                                Ok(_) => {
                                                    notice.set(Some("Token eliminado.".into()));
                                                    settings.restart();
                                                }
                                                Err(err) => error.set(Some(err.message)),
                                            }
                                        });
                                    },
                                    "Quitar token"
                                }
                            }
                        }
                    }
                    tr {
                        td { span { class: "badge", "HTTP-01" } }
                        td { "Puerto 80" }
                        td { class: "mono small", "/.well-known/acme-challenge/<token>" }
                        td {
                            span { class: "badge ok", "disponible" }
                            div { class: "muted small", "Se publica solo durante la emisión." }
                        }
                        td { }
                    }
                }
            }
        }
    }
}
