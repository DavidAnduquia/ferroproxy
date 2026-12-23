use dioxus::prelude::*;
use shared::SettingsUpdate;

use crate::{api, fmt};

#[component]
pub fn Settings() -> Element {
    let settings = use_resource(|| async { api::settings().await });

    let mut extra_ips = use_signal(String::new);
    let mut public_hostname = use_signal(String::new);
    let mut trust_cloudflare = use_signal(|| false);
    let mut client_ca = use_signal(String::new);
    let mut clear_client_ca = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);
    let mut notice = use_signal(|| None::<String>);
    let mut busy = use_signal(|| false);

    use_effect(move || {
        if let Some(Ok(view)) = settings.cloned() {
            extra_ips.set(view.extra_ips.join("\n"));
            public_hostname.set(view.public_hostname);
            trust_cloudflare.set(view.trust_cloudflare);
            client_ca.set(String::new());
            clear_client_ca.set(false);
        }
    });

    let save = move |event: FormEvent| {
        event.prevent_default();
        if busy() {
            return;
        }
        busy.set(true);
        error.set(None);
        notice.set(None);
        let ca = client_ca();
        let client_ca_pem = if !ca.trim().is_empty() {
            Some(ca)
        } else if clear_client_ca() {
            Some(String::new())
        } else {
            None
        };
        let update = SettingsUpdate {
            extra_ips: Some(fmt::split_list(&extra_ips())),
            public_hostname: Some(public_hostname()),
            trust_cloudflare: Some(trust_cloudflare()),
            client_ca_pem,
            ..Default::default()
        };
        spawn(async move {
            match api::update_settings(&update).await {
                Ok(_) => notice.set(Some(
                    "Configuración guardada. El certificado por defecto se regeneró.".into(),
                )),
                Err(err) => error.set(Some(err.message)),
            }
            busy.set(false);
        });
    };

    rsx! {
        div { class: "page-head", h1 { "Configuración" } }

        if let Some(message) = notice() {
            div { class: "alert ok", "{message}" }
        }
        if let Some(message) = error() {
            div { class: "alert err", "{message}" }
        }

        form { class: "form-card", onsubmit: save,
            h2 { "Red y certificado por defecto" }
            p { class: "muted small",
                "Datos del certificado que se usa cuando el cliente conecta por IP o por un nombre sin certificado propio. Las credenciales ACME y DNS se gestionan en «ACME y DNS»."
            }
            div { class: "row",
                label { "Hostname público (opcional)",
                    input {
                        placeholder: "proxy.example.com",
                        value: public_hostname(),
                        oninput: move |event| public_hostname.set(event.value())
                    }
                }
                label { "IPs o nombres extra",
                    input {
                        placeholder: "192.168.1.50, 10.0.0.10, mi-servidor.local",
                        value: extra_ips(),
                        oninput: move |event| extra_ips.set(event.value())
                    }
                }
            }
            p { class: "hint",
                "Separa los valores con comas. Las IPs de esta máquina ya se incluyen solas."
            }
            label { class: "check-row",
                input {
                    r#type: "checkbox",
                    checked: trust_cloudflare(),
                    onchange: move |event| trust_cloudflare.set(event.checked())
                }
                "Confiar en cabeceras de Cloudflare (CF-Connecting-IP / CF-IPCountry)"
            }
            p { class: "hint",
                "Solo se aceptan si la conexión viene de un edge de Cloudflare. Es necesario para reglas por país y para ver la IP real del cliente detrás de Cloudflare. Funciona igual con IP pública fija o dinámica (DDNS): nunca se guarda tu IP pública."
            }
            label { "CA de cliente para mTLS (PEM, opcional)",
                textarea {
                    placeholder: "-----BEGIN CERTIFICATE----- (vacío = usar la CA interna de FerroProxy)",
                    value: client_ca(),
                    oninput: move |event| client_ca.set(event.value())
                }
            }
            label { class: "check-row",
                input {
                    r#type: "checkbox",
                    checked: clear_client_ca(),
                    onchange: move |event| clear_client_ca.set(event.checked())
                }
                "Quitar la CA de cliente configurada (volver a la CA interna)"
            }
            if settings.cloned().and_then(|result| result.ok()).map(|view| view.client_ca_set).unwrap_or(false) {
                p { class: "hint", "Hay una CA de cliente configurada; su PEM no se muestra." }
            }
            div { class: "form-actions",
                button { r#type: "submit", class: "primary", disabled: busy(),
                    if busy() { "Guardando…" } else { "Guardar" }
                }
            }
        }
    }
}
