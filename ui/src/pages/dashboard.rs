use dioxus::prelude::*;

use crate::{api, fmt, Page};

#[component]
pub fn Dashboard(on_navigate: EventHandler<Page>) -> Element {
    let status = use_resource(|| async { api::status().await });

    rsx! {
        div { class: "page-head", h1 { "Panel" } }
        {match status.cloned() {
            None => rsx! { div { class: "empty", "Cargando…" } },
            Some(Err(err)) => rsx! { div { class: "alert err", "{err}" } },
            Some(Ok(status)) => rsx! {
                div { class: "grid",
                    Stat {
                        label: "Proxy hosts",
                        value: status.proxy_hosts.to_string(),
                        target: Some(Page::Hosts),
                        on_navigate: on_navigate
                    }
                    Stat {
                        label: "Certificados",
                        value: status.certificates.to_string(),
                        target: Some(Page::Certificates),
                        on_navigate: on_navigate
                    }
                    Stat { label: "Por caducar", value: status.certificates_expiring.to_string(), on_navigate: on_navigate }
                    Stat { label: "Versión", value: status.version.clone(), on_navigate: on_navigate }
                }
                div { class: "stack",
                    div { class: "card",
                        h2 { "Puertos" }
                        dl { class: "kv",
                            dt { "Proxy HTTP" } dd { class: "mono", ":{status.http_port}" }
                            dt { "Proxy HTTPS" } dd { class: "mono", ":{status.https_port}" }
                            dt { "Administración" } dd { class: "mono", ":{status.admin_port}" }
                        }
                    }
                    div { class: "card",
                        h2 { "Certificado por defecto" }
                        p { class: "muted small",
                            "Se usa cuando el cliente conecta por IP (sin SNI) o con un nombre desconocido. Lo firma tu CA interna."
                        }
                        if let Some(cert) = status.default_cert.clone() {
                            dl { class: "kv",
                                dt { "Sujeto" } dd { "{cert.subject}" }
                                dt { "Emisor" } dd { "{cert.issuer}" }
                                if let Some(exp) = cert.expires_at {
                                    dt { "Expira" }
                                    dd { "{fmt::fmt_epoch(exp)} · {fmt::relative(exp, fmt::now_epoch())}" }
                                }
                                dt { "SANs" }
                                dd { class: "tag-list",
                                    for san in cert.sans {
                                        span { class: "badge", "{san}" }
                                    }
                                }
                            }
                        } else {
                            p { class: "muted", "Todavía no hay certificado por defecto" }
                        }
                    }
                    div { class: "card",
                        h2 { "Confianza local" }
                        p {
                            "Para que el navegador deje de mostrar «No es seguro» en tus IPs o hosts virtuales, instala el certificado raíz de FerroProxy en el dispositivo."
                        }
                        dl { class: "kv",
                            dt { "Huella SHA-256" }
                            dd { class: "mono small", "{status.ca_fingerprint}" }
                        }
                        a {
                            class: "badge accent",
                            href: "/api/ca.crt",
                            download: "ferroproxy-ca.crt",
                            "Descargar CA (.crt)"
                        }
                    }
                }
            }
        }}
    }
}

#[component]
fn Stat(
    label: String,
    value: String,
    #[props(default)] target: Option<Page>,
    on_navigate: EventHandler<Page>,
) -> Element {
    rsx! {
        div { class: "card stat",
            div { class: "label",
                if let Some(target) = target {
                    a {
                        href: "#",
                        onclick: move |event| {
                            event.prevent_default();
                            on_navigate.call(target);
                        },
                        "{label}"
                    }
                } else {
                    "{label}"
                }
            }
            div { class: "value", "{value}" }
        }
    }
}
