use dioxus::prelude::*;
use gloo_timers::future::TimeoutFuture;
use shared::{
    Certificate, CertificateInput, CertificateSource, CertificateStatus, ChallengeKind,
    ManualCertificateInput,
};

use crate::icons::{IconPlus, IconRefresh};
use crate::spinner::{settle, LoadState, LoadingBar, RefreshNote};
use crate::{api, fmt};

/// Confirmación pendiente antes de gastar cupo de una CA ACME.
#[derive(Clone, PartialEq)]
struct PendingConfirm {
    id: i64,
    issue: bool,
    title: &'static str,
    message: String,
    confirm_class: &'static str,
    confirm_label: &'static str,
}

/// Clase del badge según el consumo frente a los umbrales de la CA.
fn quota_class(count: u32, warn_at: u32, limit: u32) -> &'static str {
    if count >= limit {
        "badge err"
    } else if count >= warn_at {
        "badge warn"
    } else {
        "badge"
    }
}

/// Advertencia profesional sobre los límites de las CA ACME.
fn acme_warning(cert: &Certificate, issue: bool) -> String {
    let valid_until = cert
        .expires_at
        .map(|expires| {
            format!(
                "Este certificado es válido hasta {}. ",
                fmt::fmt_epoch(expires)
            )
        })
        .unwrap_or_default();
    if issue {
        format!(
            "{valid_until}Let's Encrypt limita las emisiones por dominio: 5 certificados por \
             conjunto exacto de dominios y 50 por dominio registrado cada 7 días. Cada emisión \
             exitosa consume cupo aunque no llegues a desplegarla, y al agotarse el dominio queda \
             bloqueado hasta que la CA libere la ventana. FerroProxy renueva el certificado \
             automáticamente antes de que caduque, así que normalmente no hace falta reemitirlo."
        )
    } else {
        format!(
            "{valid_until}Al eliminarlo pierdes la emisión actual. Si vuelves a crearlo para los \
             mismos dominios contará como una emisión nueva frente a los límites de Let's Encrypt \
             (5 por conjunto exacto de dominios y 50 por dominio registrado cada 7 días). \
             Descarga antes el PEM y la clave si quieres conservarlos."
        )
    }
}

#[component]
pub fn Certificates() -> Element {
    let mut revision = use_signal(|| 0u32);
    let mut refreshing = use_signal(|| false);
    let mut refresh_state = use_signal(|| LoadState::Idle);
    let certs = use_resource(move || {
        let _ = revision();
        async move { api::certificates().await }
    });

    let mut error = use_signal(|| None::<String>);
    let mut notice = use_signal(|| None::<String>);
    let mut busy = use_signal(|| false);
    let mut show_form = use_signal(|| false);
    let mut show_manual = use_signal(|| false);

    let mut name = use_signal(String::new);
    let mut source = use_signal(|| CertificateSource::LetsEncrypt);
    let mut challenge = use_signal(|| ChallengeKind::DnsCloudflare);
    let mut directory_url = use_signal(String::new);
    let mut domains = use_signal(String::new);
    let mut auto_renew = use_signal(|| true);

    let mut manual_name = use_signal(String::new);
    let mut cert_pem = use_signal(String::new);
    let mut key_pem = use_signal(String::new);

    // Confirmación pendiente (reemitir/eliminar un ACME) y consumo local de cupo.
    let mut confirm = use_signal(|| None::<PendingConfirm>);
    let usage = use_resource(move || {
        let _ = revision();
        async move { api::acme_usage().await }
    });

    let submit = move |event: FormEvent| {
        event.prevent_default();
        if busy() {
            return;
        }
        busy.set(true);
        error.set(None);
        notice.set(None);
        spawn(async move {
            let input = CertificateInput {
                name: name(),
                source: source(),
                challenge: challenge(),
                domains: fmt::split_list(&domains()),
                directory_url: if source() == CertificateSource::AcmeCustom {
                    Some(directory_url())
                } else {
                    None
                },
                auto_renew: auto_renew(),
            };
            match api::create_certificate(&input).await {
                Ok(_) => {
                    show_form.set(false);
                    name.set(String::new());
                    domains.set(String::new());
                    revision += 1;
                    notice.set(Some("Certificado creado; la emisión está en curso.".into()));
                }
                Err(err) => error.set(Some(err.message)),
            }
            busy.set(false);
        });
    };

    let upload = move |event: FormEvent| {
        event.prevent_default();
        if busy() {
            return;
        }
        busy.set(true);
        error.set(None);
        notice.set(None);
        spawn(async move {
            let input = ManualCertificateInput {
                name: manual_name(),
                certificate_pem: cert_pem(),
                private_key_pem: key_pem(),
            };
            match api::upload_manual(&input).await {
                Ok(_) => {
                    show_manual.set(false);
                    manual_name.set(String::new());
                    cert_pem.set(String::new());
                    key_pem.set(String::new());
                    revision += 1;
                    notice.set(Some("Certificado manual cargado.".into()));
                }
                Err(err) => error.set(Some(err.message)),
            }
            busy.set(false);
        });
    };

    rsx! {
        div { class: "page-head",
            h1 { "Certificados" }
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
                    let before = certs.cloned().and_then(|result| result.ok());
                    revision += 1;
                    spawn(async move {
                        // La barra permanece al menos 3 s; si el backend tarda más, se prolonga.
                        let result = settle(certs, 3000).await;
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
                class: "ghost",
                onclick: move |_| { show_manual.set(!show_manual()); show_form.set(false); },
                "Subir PEM"
            }
            button {
                class: "primary",
                onclick: move |_| { show_form.set(!show_form()); show_manual.set(false); },
                IconPlus {}
                "Nuevo certificado"
            }
        }

        if let Some(message) = notice() {
            div { class: "alert ok", "{message}" }
        }
        if let Some(message) = error() {
            div { class: "alert err", "{message}" }
        }

        if let Some(pending) = confirm() {
            div { class: "form-card",
                h2 { "{pending.title}" }
                p { class: "muted small", "{pending.message}" }
                div { class: "form-actions",
                    button {
                        class: "{pending.confirm_class}",
                        onclick: {
                            let id = pending.id;
                            let issue = pending.issue;
                            move |_| {
                                confirm.set(None);
                                if issue {
                                    spawn(async move {
                                        match api::issue_certificate(id, true).await {
                                            Ok(_) => {
                                                notice.set(Some("Emisión en curso; refresca en unos segundos.".into()));
                                                revision += 1;
                                            }
                                            Err(err) => error.set(Some(err.message)),
                                        }
                                    });
                                } else {
                                    spawn(async move {
                                        match api::delete_certificate(id).await {
                                            Ok(()) => revision += 1,
                                            Err(err) => error.set(Some(err.message)),
                                        }
                                    });
                                }
                            }
                        },
                        "{pending.confirm_label}"
                    }
                    button {
                        class: "ghost",
                        onclick: move |_| confirm.set(None),
                        "Cancelar"
                    }
                }
            }
        }

        if show_form() {
            form { class: "form-card", onsubmit: submit,
                h2 { "Nuevo certificado" }
                div { class: "row",
                    label { "Nombre",
                        input {
                            placeholder: "mi-sitio",
                            value: name(),
                            oninput: move |event| name.set(event.value())
                        }
                    }
                    label { "Autoridad",
                        select {
                            value: source().as_str(),
                            onchange: move |event| source.set(CertificateSource::from_str(&event.value())),
                            option { value: CertificateSource::LetsEncrypt.as_str(), "Let's Encrypt (producción)" }
                            option { value: CertificateSource::LetsEncryptStaging.as_str(), "Let's Encrypt (staging)" }
                            option { value: CertificateSource::AcmeCustom.as_str(), "ACME personalizado" }
                            option { value: CertificateSource::Internal.as_str(), "CA interna (IPs locales)" }
                        }
                    }
                }
                if source() == CertificateSource::AcmeCustom {
                    label { "URL del directorio ACME",
                        input {
                            placeholder: "https://acme.example.com/directory",
                            value: directory_url(),
                            oninput: move |event| directory_url.set(event.value())
                        }
                    }
                }
                if source().is_acme() {
                    label { "Validación",
                        select {
                            value: challenge().as_str(),
                            onchange: move |event| challenge.set(ChallengeKind::from_str(&event.value())),
                            option { value: ChallengeKind::DnsCloudflare.as_str(), "DNS-01 · Cloudflare (token en Configuración)" }
                            option { value: ChallengeKind::Http01.as_str(), "HTTP-01 · puerto 80" }
                        }
                    }
                }
                label { "Dominios o IPs (coma o salto de línea)",
                    textarea {
                        placeholder: "app.example.com\n*.example.com\n192.168.1.50",
                        value: domains(),
                        oninput: move |event| domains.set(event.value())
                    }
                }
                div { class: "checks",
                    label {
                        input {
                            r#type: "checkbox",
                            checked: auto_renew(),
                            onchange: move |event| auto_renew.set(event.checked())
                        }
                        "Renovar automáticamente"
                    }
                }
                p { class: "muted small",
                    "Let's Encrypt y ACME personalizado usan ACME v2. «Staging» emite certificados de prueba que el navegador no confía: úsalo para validar la configuración sin gastar límites. Un dominio comodín (*.example.com) exige DNS-01. Cupo de la CA: 5 certificados por conjunto exacto de dominios y 50 por dominio registrado cada 7 días; abajo puedes ver cuántos llevas."
                }
                div { class: "form-actions",
                    button { r#type: "submit", class: "primary", disabled: busy(), "Crear y emitir" }
                    button { r#type: "button", onclick: move |_| show_form.set(false), "Cancelar" }
                }
            }
        }

        if show_manual() {
            form { class: "form-card", onsubmit: upload,
                h2 { "Subir certificado existente" }
                label { "Nombre",
                    input {
                        value: manual_name(),
                        oninput: move |event| manual_name.set(event.value())
                    }
                }
                label { "Certificado (PEM, cadena completa)",
                    textarea {
                        placeholder: "-----BEGIN CERTIFICATE-----",
                        value: cert_pem(),
                        oninput: move |event| cert_pem.set(event.value())
                    }
                }
                label { "Clave privada (PEM)",
                    textarea {
                        placeholder: "-----BEGIN PRIVATE KEY-----",
                        value: key_pem(),
                        oninput: move |event| key_pem.set(event.value())
                    }
                }
                div { class: "form-actions",
                    button { r#type: "submit", class: "primary", disabled: busy(), "Cargar" }
                    button { r#type: "button", onclick: move |_| show_manual.set(false), "Cancelar" }
                }
            }
        }

        if let Some(Ok(usage)) = usage.cloned() {
            if !usage.sets.is_empty() {
                div { class: "form-card",
                    h2 { "Consumo ACME (7 días)" }
                    p { class: "muted small",
                        "Salvaguarda local: cuenta solo las emisiones hechas desde FerroProxy. Let's Encrypt también cuenta las de otros servicios del mismo dominio, así que el consumo real puede ser mayor. Límites: 5 por conjunto exacto de dominios y 50 por dominio registrado."
                    }
                    div { class: "table-wrap",
                        table {
                            thead {
                                tr {
                                    th { "Dominio / conjunto" }
                                    th { "Duplicados" }
                                    th { "Dominio registrado" }
                                    th { "Total dominio" }
                                }
                            }
                            tbody {
                                for set in usage.sets.clone() {
                                    tr { key: "{set.directory}-{set.domains.join(\",\")}",
                                        td {
                                            div { class: "mono small", "{set.domains.join(\", \")}" }
                                            div { class: "muted small", "{set.directory}" }
                                        }
                                        td {
                                            span {
                                                class: "{quota_class(set.exact_count, usage.exact_warn_at, usage.exact_limit)}",
                                                "{set.exact_count}/{usage.exact_limit}"
                                            }
                                        }
                                        td { class: "small", "{set.registered_domain}" }
                                        td {
                                            span {
                                                class: "{quota_class(set.registered_count, usage.domain_warn_at, usage.domain_limit)}",
                                                "{set.registered_count}/{usage.domain_limit}"
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        {match certs.cloned() {
            None => rsx! { div { class: "empty", "Cargando…" } },
            Some(Err(err)) => rsx! { div { class: "alert err", "{err}" } },
            Some(Ok(list)) => rsx! {
                div { class: "table-wrap",
                    table {
                        thead {
                            tr {
                                th { "Nombre" }
                                th { "Fuente" }
                                th { "Dominios" }
                                th { "Estado" }
                                th { "Expira" }
                                th { }
                            }
                        }
                        tbody {
                            if list.is_empty() {
                                tr { td { colspan: "6", class: "empty", "Sin certificados todavía" } }
                            }
                            for cert in list {
                                tr { key: "{cert.id}",
                                    td {
                                        div { "{cert.name}" }
                                        div { class: "muted small mono", "#{cert.id}" }
                                    }
                                    td {
                                        div { "{cert.source.label()}" }
                                        if cert.source.is_acme() {
                                            div { class: "muted small", "{cert.challenge.label()}" }
                                        }
                                    }
                                    td {
                                        div { class: "tag-list",
                                            for domain in cert.domains.clone() {
                                                span { key: "{domain}", class: "badge accent", "{domain}" }
                                            }
                                        }
                                    }
                                    td { StatusBadge { cert: cert.clone() } }
                                    td { class: "small nowrap",
                                        if let Some(expires) = cert.expires_at {
                                            "{fmt::fmt_epoch(expires)}"
                                            div { class: "muted", "{fmt::relative(expires, fmt::now_epoch())}" }
                                        } else {
                                            span { class: "muted", "—" }
                                        }
                                    }
                                    td { class: "actions",
                                        div { class: "actions-row",
                                            div { class: "download-col",
                                                a {
                                                    class: "badge",
                                                    href: "/api/certificates/{cert.id}/download",
                                                    download: "{cert.name}-cert.pem",
                                                    title: "Descargar la cadena del certificado en PEM",
                                                    "⇩ Certificado"
                                                }
                                                a {
                                                    class: "badge",
                                                    href: "/api/certificates/{cert.id}/download?file=key",
                                                    download: "{cert.name}-key.pem",
                                                    title: "Descargar la clave privada en PEM (mantenla segura)",
                                                    "⇩ Clave"
                                                }
                                            }
                                            div { class: "actions-buttons",
                                                if cert.source.is_acme() || cert.source == CertificateSource::Internal {
                                                    button {
                                                        class: "ghost",
                                                        onclick: {
                                                            let cert = cert.clone();
                                                            move |_| {
                                                                if !cert.source.is_acme() {
                                                                    let id = cert.id;
                                                                    spawn(async move {
                                                                        match api::issue_certificate(id, false).await {
                                                                            Ok(_) => {
                                                                                notice.set(Some("Emisión en curso; refresca en unos segundos.".into()));
                                                                                revision += 1;
                                                                            }
                                                                            Err(err) => error.set(Some(err.message)),
                                                                        }
                                                                    });
                                                                    return;
                                                                }
                                                                confirm.set(Some(PendingConfirm {
                                                                    id: cert.id,
                                                                    issue: true,
                                                                    title: "Reemitir certificado ACME",
                                                                    message: acme_warning(&cert, true),
                                                                    confirm_class: "primary",
                                                                    confirm_label: "Emitir de todos modos",
                                                                }));
                                                            }
                                                        },
                                                        "Emitir"
                                                    }
                                                }
                                                button {
                                                    class: "danger",
                                                    onclick: {
                                                        let cert = cert.clone();
                                                        move |_| {
                                                            if !cert.source.is_acme() {
                                                                let id = cert.id;
                                                                spawn(async move {
                                                                    match api::delete_certificate(id).await {
                                                                        Ok(()) => revision += 1,
                                                                        Err(err) => error.set(Some(err.message)),
                                                                    }
                                                                });
                                                                return;
                                                            }
                                                            confirm.set(Some(PendingConfirm {
                                                                id: cert.id,
                                                                issue: false,
                                                                title: "Eliminar certificado ACME",
                                                                message: acme_warning(&cert, false),
                                                                confirm_class: "danger",
                                                                confirm_label: "Eliminar",
                                                            }));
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
                }
            }
        }}
    }
}

#[component]
fn StatusBadge(cert: Certificate) -> Element {
    let (class, label) = match cert.status {
        CertificateStatus::Valid => ("ok", "válido"),
        CertificateStatus::Expiring => ("warn", "por caducar"),
        CertificateStatus::Expired => ("err", "caducado"),
        CertificateStatus::Error => ("err", "error"),
        CertificateStatus::Pending => ("accent", "pendiente"),
    };
    rsx! {
        div {
            span { class: "badge {class}", "{label}" }
            if let Some(error) = cert.last_error {
                div { class: "muted small", "{error}" }
            }
        }
    }
}
