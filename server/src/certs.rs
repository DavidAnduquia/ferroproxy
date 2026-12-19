use std::{fs, time::Duration};

use anyhow::{bail, Context, Result};
use shared::{
    Certificate, CertificateInput, CertificateSource, CertificateStatus, ChallengeKind,
    ManualCertificateInput, ProxyHost,
};

use crate::{
    acme::{self, AcmeRequest},
    acme_limits,
    config::write_private,
    state::{AppState, IssueGuard},
    util,
};

pub fn reload_routes(state: &AppState) {
    state.routes.reload(
        state.store.list_proxy_hosts(),
        state.store.list_access_lists(),
        state.store.list_error_pages(),
    );
}

/// Recarga todos los certificados en el resolver TLS.
pub fn reload_tls(state: &AppState) -> Result<()> {
    state.certs.clear_named();

    for record in state.store.list_cert_records() {
        if matches!(
            record.view.status,
            CertificateStatus::Error | CertificateStatus::Expired
        ) {
            continue;
        }
        let (cert_path, key_path) = state.config.cert_files(record.view.id);
        let (Ok(chain), Ok(key)) = (
            fs::read_to_string(&cert_path),
            fs::read_to_string(&key_path),
        ) else {
            continue;
        };
        if let Err(err) = state.certs.insert(&record.view.domains, &chain, &key) {
            tracing::warn!(cert = record.view.id, %err, "certificado no cargado en TLS");
        }
    }

    // Un host puede apuntar a un certificado cuyos SANs no coincidan con sus
    // dominios (p.ej. subido a mano): priorizamos la asociación explícita.
    let mut allowed_domains = Vec::new();
    let mut mtls_domains = Vec::new();
    for host in state.store.list_proxy_hosts() {
        if host.enabled {
            allowed_domains.extend(host.domains.clone());
        }
        if host.enabled && host.ssl_enabled && host.mtls_enabled {
            mtls_domains.extend(host.domains.clone());
        }
        let Some(cert_id) = host.certificate_id else {
            continue;
        };
        let Some(record) = state.store.get_cert(cert_id) else {
            continue;
        };
        if matches!(
            record.view.status,
            CertificateStatus::Error | CertificateStatus::Expired
        ) {
            continue;
        }
        let (cert_path, key_path) = state.config.cert_files(cert_id);
        let (Ok(chain), Ok(key)) = (
            fs::read_to_string(&cert_path),
            fs::read_to_string(&key_path),
        ) else {
            continue;
        };
        if let Err(err) = state.certs.insert(&host.domains, &chain, &key) {
            tracing::warn!(host = host.id, cert = cert_id, %err, "certificado del host no cargado en TLS");
        }
    }

    state.certs.set_allowed(allowed_domains);

    let (extra_ips, public_hostname) = state.store.tls_settings();
    state.certs.refresh_default(&extra_ips, &public_hostname)?;

    // Configura TLS por SNI: los hosts con mTLS exigen certificado de cliente.
    state
        .tls
        .reload(
            state.certs.clone(),
            &state.store.client_ca_pem(),
            &state.ca.root_pem(),
            mtls_domains,
        )
        .context("configurando TLS con mTLS")?;
    Ok(())
}

fn save_issued(
    state: &AppState,
    id: i64,
    chain_pem: &str,
    key_pem: &str,
    expires_at: i64,
) -> Result<()> {
    let (cert_path, key_path) = state.config.cert_files(id);
    write_private(&cert_path, chain_pem.as_bytes())?;
    write_private(&key_path, key_pem.as_bytes())?;
    state.store.update_cert(id, |record| {
        record.view.status = CertificateStatus::Valid;
        record.view.expires_at = Some(expires_at);
        record.view.last_error = None;
        // El bloqueo de la CA solo aplicaba al intento fallido anterior.
        record.rate_limited_until = None;
    })?;
    Ok(())
}

pub fn spawn_issue(state: AppState, id: i64) {
    tokio::spawn(async move {
        if let Err(err) = issue_cert(&state, id).await {
            tracing::warn!(cert = id, err = %format!("{err:#}"), "emisión de certificado fallida");
        }
    });
}

pub async fn issue_cert(state: &AppState, id: i64) -> Result<()> {
    let record = state
        .store
        .get_cert(id)
        .with_context(|| format!("certificado {id} no existe"))?;
    if record.view.source == CertificateSource::Manual {
        bail!("los certificados manuales se suben en PEM, no se emiten");
    }
    let Some(_guard) = IssueGuard::acquire(state, id) else {
        return Ok(());
    };

    // Un rate limit vigente no se supera reintentando: la CA rechazaría la
    // orden y cada intento solo añade ruido al estado. Se espera a que expire.
    if record
        .rate_limited_until
        .is_some_and(|until| until > util::now())
    {
        tracing::info!(cert = id, "emisión omitida: rate limit de la CA vigente");
        return Ok(());
    }

    // Salvaguarda local: si esta instalación ya alcanzó el tope de la CA para
    // este conjunto o dominio, no se envía la solicitud (la CA la rechazaría).
    // Solo se informa en el certificado; no se altera nada más.
    if record.view.source.is_acme() {
        let directory = acme::directory_url(record.view.source, record.directory_url.as_deref())
            .unwrap_or_default();
        let history = state.store.acme_history();
        let (verdict, usage) =
            acme_limits::check(&record.view.domains, &directory, &history, util::now());
        if verdict == acme_limits::Verdict::Blocked {
            let message = format!(
                "cupo ACME agotado: {}/{} para este conjunto y {}/{} para {} (ventana de 7 días); \
                 no se envió la solicitud a la CA",
                usage.exact_count,
                acme_limits::EXACT_LIMIT,
                usage.registered_count,
                acme_limits::DOMAIN_LIMIT,
                usage.registered_domain
            );
            tracing::warn!(cert = id, %message, "emisión omitida");
            let _ = state.store.update_cert(id, |record| {
                record.last_attempt_at = util::now();
                record.view.last_error = Some(message);
            });
            return Ok(());
        }
    }

    let _ = state.store.update_cert(id, |record| {
        record.last_attempt_at = util::now();
        record.view.status = CertificateStatus::Pending;
        record.view.last_error = None;
    });

    let result = issue_cert_inner(state, id).await;
    // `_guard` se suelta aquí (y en cualquier salida anticipada), liberando el id.

    match &result {
        Ok(()) => {
            if record.view.source.is_acme() {
                // Registro local para avisar antes de agotar el cupo. Nunca
                // modifica certificados: solo alimenta la salvaguarda.
                let directory =
                    acme::directory_url(record.view.source, record.directory_url.as_deref())
                        .unwrap_or_default();
                if let Err(err) =
                    state
                        .store
                        .record_acme_issuance(&directory, &record.view.domains, util::now())
                {
                    tracing::warn!(%err, "no se pudo registrar la emisión ACME");
                }
            }
            if let Err(err) = reload_tls(state) {
                tracing::warn!(%err, "no se pudo recargar TLS");
            }
            reload_routes(state);
            tracing::info!(cert = id, "certificado emitido y cargado");
        }
        Err(err) => {
            let message = format!("{err:#}");
            let retry_after = util::acme_retry_after(&message);
            // Si el certificado aún no ha caducado sigue sirviendo TLS: no lo
            // marcamos como Error, porque `reload_tls` descarta los Error y la
            // caída sería inmediata. El error queda visible en `last_error`.
            let still_valid = record
                .view
                .expires_at
                .is_some_and(|expires| expires > util::now());
            let _ = state.store.update_cert(id, |record| {
                record.view.last_error = Some(util::truncate(&message, 500));
                record.rate_limited_until = retry_after;
                if !still_valid {
                    record.view.status = CertificateStatus::Error;
                }
            });
        }
    }

    result
}

async fn issue_cert_inner(state: &AppState, id: i64) -> Result<()> {
    let record = state
        .store
        .get_cert(id)
        .with_context(|| format!("certificado {id} no existe"))?;

    if record.view.domains.is_empty() {
        bail!("el certificado no tiene dominios");
    }

    match record.view.source {
        CertificateSource::Manual => {
            bail!("los certificados manuales se suben en PEM, no se emiten")
        }
        CertificateSource::Internal => {
            let issued = state
                .ca
                .issue(&record.view.domains, &record.view.name)
                .context("emitiendo certificado de la CA interna")?;
            save_issued(
                state,
                id,
                &issued.chain_pem,
                &issued.key_pem,
                issued.expires_at,
            )
        }
        source => {
            let request = AcmeRequest {
                domains: record.view.domains.clone(),
                source,
                challenge: record.view.challenge,
                directory_url: record.directory_url.clone(),
            };
            let outcome = acme::issue(state, &request).await?;
            save_issued(
                state,
                id,
                &outcome.chain_pem,
                &outcome.key_pem,
                outcome.expires_at,
            )
        }
    }
}

fn auto_source(domains: &[String]) -> CertificateSource {
    if domains
        .iter()
        .any(|domain| util::is_ip(domain) || util::is_local_domain(domain))
    {
        CertificateSource::Internal
    } else {
        CertificateSource::LetsEncrypt
    }
}

fn auto_challenge(domains: &[String], has_cloudflare_token: bool) -> ChallengeKind {
    let wildcard = domains.iter().any(|domain| domain.starts_with("*."));
    if wildcard || has_cloudflare_token {
        ChallengeKind::DnsCloudflare
    } else {
        ChallengeKind::Http01
    }
}

/// Crea o actualiza el certificado gestionado por "SSL automático" de un host.
pub fn sync_auto_cert(state: &AppState, host: &ProxyHost) -> Result<Option<i64>> {
    if !host.ssl_enabled || !host.ssl_auto {
        return Ok(host.certificate_id);
    }

    let has_cloudflare_token = state.store.has_cloudflare_token();
    let source = auto_source(&host.domains);
    let challenge = auto_challenge(&host.domains, has_cloudflare_token);

    if let Some(existing) = state.store.find_managed_cert(host.id) {
        let domains_changed = existing.view.domains != host.domains;
        let config_changed = existing.view.source != source || existing.view.challenge != challenge;
        if domains_changed || config_changed {
            let id = existing.view.id;
            // Cambiar de challenge o de fuente no justifica gastar cupo de la
            // CA: si el certificado actual sigue cubriendo los dominios y no
            // está por caducar, solo se actualiza la configuración y se
            // reemitirá en la renovación.
            let near_expiry = existing
                .view
                .expires_at
                .is_none_or(|expires| expires <= util::now() + 30 * 86_400);
            let needs_reissue =
                domains_changed || existing.view.status != CertificateStatus::Valid || near_expiry;
            state.store.update_cert(id, |record| {
                record.view.domains = host.domains.clone();
                record.view.source = source;
                record.view.challenge = challenge;
                record.view.auto_renew = true;
            })?;
            if needs_reissue {
                spawn_issue(state.clone(), id);
            }
        }
        if host.certificate_id != Some(existing.view.id) {
            state
                .store
                .set_proxy_host_certificate(host.id, Some(existing.view.id))?;
        }
        return Ok(Some(existing.view.id));
    }

    let input = CertificateInput {
        name: format!("auto-{}", host.id),
        source,
        challenge,
        domains: host.domains.clone(),
        directory_url: None,
        auto_renew: true,
    };
    let record = state.store.add_cert(&input, Some(host.id))?;
    state
        .store
        .set_proxy_host_certificate(host.id, Some(record.view.id))?;
    spawn_issue(state.clone(), record.view.id);
    Ok(Some(record.view.id))
}

pub fn delete_cert(state: &AppState, id: i64) -> Result<()> {
    let removed = state.store.delete_cert(id)?;
    if let Some(record) = removed {
        let _ = fs::remove_dir_all(state.config.cert_dir(record.view.id));
    }
    reload_tls(state)?;
    reload_routes(state);
    Ok(())
}

pub fn upload_manual(state: &AppState, input: ManualCertificateInput) -> Result<Certificate> {
    let chain = util::parse_certificates(input.certificate_pem.as_bytes());
    if chain.is_empty() {
        bail!("el certificado PEM no contiene ningún certificado válido");
    }
    if util::parse_private_key(input.private_key_pem.as_bytes()).is_none() {
        bail!("la clave privada PEM no es válida");
    }
    let expires_at = util::cert_expiry(input.certificate_pem.as_bytes())
        .context("no se pudo leer la fecha de expiración del certificado")?;

    let cert_input = CertificateInput {
        name: input.name,
        source: CertificateSource::Manual,
        challenge: ChallengeKind::Http01,
        domains: util::cert_summary(input.certificate_pem.as_bytes())
            .map(|summary| summary.sans)
            .unwrap_or_default(),
        directory_url: None,
        auto_renew: false,
    };
    let record = state.store.add_cert(&cert_input, None)?;
    save_issued(
        state,
        record.view.id,
        &input.certificate_pem,
        &input.private_key_pem,
        expires_at,
    )?;
    reload_tls(state)?;
    state
        .store
        .get_cert(record.view.id)
        .map(|record| record.view)
        .context("certificado no encontrado tras guardarlo")
}

pub fn read_pem(state: &AppState, id: i64, key: bool) -> Result<String> {
    let (cert_path, key_path) = state.config.cert_files(id);
    let path = if key { key_path } else { cert_path };
    fs::read_to_string(&path).with_context(|| format!("no se pudo leer {}", path.display()))
}

/// Bucle de renovación: cada 30 minutos revisa certificados que caducan en <30 días.
pub fn spawn_renewer(state: AppState) {
    tokio::spawn(async move {
        loop {
            renew_due(&state).await;
            tokio::time::sleep(Duration::from_secs(1800)).await;
        }
    });
}

async fn renew_due(state: &AppState) {
    let _ = state.store.refresh_cert_statuses();
    let now = util::now();
    // Solo traemos los ids: el store filtra bajo un único lock de lectura,
    // sin clonar todos los CertRecord en memoria.
    for id in state.store.renewable_cert_ids(now) {
        spawn_issue(state.clone(), id);
    }
}

/// Reconciliación al arrancar: asegura que cada host con SSL automático tenga su
/// certificado y que la configuración (fuente/challenge) siga siendo la correcta.
pub fn reconcile_auto(state: &AppState) {
    for host in state.store.list_proxy_hosts() {
        if host.ssl_enabled && host.ssl_auto {
            if let Err(err) = sync_auto_cert(state, &host) {
                tracing::warn!(host = host.id, err = %format!("{err:#}"), "no se pudo reconciliar SSL automático");
            }
        }
    }
}

/// Fuerza la recarga de todo (rutas + TLS) desde el estado persistido.
pub fn reload_all(state: &AppState) -> Result<()> {
    reload_routes(state);
    reload_tls(state)
}
