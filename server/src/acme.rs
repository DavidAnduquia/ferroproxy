use std::{collections::HashMap, sync::RwLock, time::Duration};

use anyhow::{bail, Context, Result};
use instant_acme::{
    Account, AccountCredentials, ChallengeType, Identifier, NewAccount, NewOrder, RetryPolicy,
};
use rcgen::{CertificateParams, DistinguishedName, KeyPair, PKCS_ECDSA_P256_SHA256};
use shared::{CertificateSource, ChallengeKind};

use crate::{cloudflare::Cloudflare, state::AppState, store::Store, util};

pub const LE_PRODUCTION: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const LE_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";

/// Tokens HTTP-01 servidos en `/.well-known/acme-challenge/<token>`.
#[derive(Default)]
pub struct ChallengeStore {
    inner: RwLock<HashMap<String, String>>,
}

impl ChallengeStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, token: String, key_authorization: String) {
        self.inner
            .write()
            .expect("challenges envenenados")
            .insert(token, key_authorization);
    }

    pub fn get(&self, token: &str) -> Option<String> {
        self.inner
            .read()
            .expect("challenges envenenados")
            .get(token)
            .cloned()
    }

    pub fn remove(&self, token: &str) {
        self.inner
            .write()
            .expect("challenges envenenados")
            .remove(token);
    }
}

pub struct AcmeRequest {
    pub domains: Vec<String>,
    pub source: CertificateSource,
    pub challenge: ChallengeKind,
    pub directory_url: Option<String>,
}

pub struct AcmeOutcome {
    pub chain_pem: String,
    pub key_pem: String,
    pub expires_at: i64,
}

pub fn directory_url(source: CertificateSource, custom: Option<&str>) -> Result<String> {
    match source {
        CertificateSource::LetsEncrypt => Ok(LE_PRODUCTION.to_string()),
        CertificateSource::LetsEncryptStaging => Ok(LE_STAGING.to_string()),
        CertificateSource::AcmeCustom => custom
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .context("falta la URL del directorio ACME"),
        _ => bail!("esa fuente de certificado no es ACME"),
    }
}

pub async fn issue(state: &AppState, request: &AcmeRequest) -> Result<AcmeOutcome> {
    if request.domains.is_empty() {
        bail!("no hay dominios que certificar");
    }
    if request.domains.iter().any(|d| util::is_ip(d)) {
        bail!("ACME no emite para IPs en este flujo; usa la CA interna para IPs locales");
    }

    let directory = directory_url(request.source, request.directory_url.as_deref())?;
    let email = state.store.contact_for(&directory);
    let account = load_or_create_account(&state.store, &directory, &email).await?;

    let identifiers: Vec<Identifier> = request
        .domains
        .iter()
        .map(|domain| Identifier::Dns(domain.clone()))
        .collect();
    let mut order = account
        .new_order(&NewOrder::new(&identifiers))
        .await
        .context("creando la orden ACME")?;

    let challenge_type = match request.challenge {
        ChallengeKind::DnsCloudflare => ChallengeType::Dns01,
        ChallengeKind::Http01 => ChallengeType::Http01,
    };

    let cloudflare = if request.challenge == ChallengeKind::DnsCloudflare {
        let token = state.store.cloudflare_token();
        if token.trim().is_empty() {
            bail!("falta el token de Cloudflare en Ajustes para DNS-01");
        }
        Some(Cloudflare::new(state.https_client.clone(), token))
    } else {
        None
    };

    let mut txt_records = Vec::new();
    let mut http_tokens = Vec::new();
    let mut provision_error: Option<anyhow::Error> = None;

    {
        let mut authorizations = order.authorizations();
        while let Some(result) = authorizations.next().await {
            let outcome = async {
                let mut authorization = result.context("obteniendo autorización")?;
                let mut challenge = authorization
                    .challenge(challenge_type.clone())
                    .with_context(|| format!("la CA no ofrece el challenge {challenge_type:?}"))?;

                let identifier = challenge.identifier().to_string();
                let key_authorization = challenge.key_authorization();

                match request.challenge {
                    ChallengeKind::DnsCloudflare => {
                        let cf = cloudflare.as_ref().expect("cloudflare requerido");
                        let base = identifier.trim_start_matches("*.");
                        let fqdn = format!("_acme-challenge.{base}");
                        let record = cf
                            .create_txt(&fqdn, &key_authorization.dns_value())
                            .await
                            .with_context(|| format!("creando TXT para {fqdn}"))?;
                        txt_records.push(record);
                        // Dar tiempo a la propagación antes de pedir la validación.
                        tokio::time::sleep(Duration::from_secs(8)).await;
                    }
                    ChallengeKind::Http01 => {
                        let token = challenge.token.clone();
                        state
                            .challenges
                            .insert(token.clone(), key_authorization.as_str().to_string());
                        http_tokens.push(token);
                    }
                }

                challenge
                    .set_ready()
                    .await
                    .context("marcando challenge ready")?;
                Ok::<(), anyhow::Error>(())
            }
            .await;

            if let Err(err) = outcome {
                provision_error = Some(err);
                break;
            }
        }
    }

    // `set_ready()` solo avisa a la CA; la validación ocurre durante `poll_ready()`.
    // Los retos deben seguir publicados HASTA que termine todo el flujo, así que
    // la limpieza va después (y también se hace si algo falla).
    let outcome = async {
        if let Some(err) = provision_error {
            return Err(err);
        }

        let policy = RetryPolicy::default().timeout(Duration::from_secs(180));
        order
            .poll_ready(&policy)
            .await
            .context("esperando la orden ACME lista")?;

        let mut params = CertificateParams::new(request.domains.clone())
            .context("parámetros del CSR inválidos")?;
        params.distinguished_name = DistinguishedName::new();
        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let csr = params.serialize_request(&key_pair)?;
        order
            .finalize_csr(csr.der())
            .await
            .context("finalizando la orden ACME")?;

        let chain_pem = order
            .poll_certificate(&policy)
            .await
            .context("obteniendo el certificado ACME")?;

        let expires_at = util::cert_expiry(chain_pem.as_bytes())
            .context("no se pudo leer la expiración del certificado emitido")?;

        Ok(AcmeOutcome {
            chain_pem,
            key_pem: key_pair.serialize_pem(),
            expires_at,
        })
    }
    .await;

    // Limpieza final, tanto en éxito como en error.
    if let Some(cf) = cloudflare.as_ref() {
        for record in &txt_records {
            let _ = cf.delete_txt(record).await;
        }
    }
    for token in &http_tokens {
        state.challenges.remove(token);
    }

    outcome
}

async fn load_or_create_account(store: &Store, directory: &str, email: &str) -> Result<Account> {
    let cached = store.acme_account(directory);
    let builder = Account::builder().context("creando cliente ACME")?;

    if let Some(value) = cached {
        let credentials: AccountCredentials =
            serde_json::from_value(value).context("credenciales ACME inválidas")?;
        return builder
            .from_credentials(credentials)
            .await
            .context("restaurando cuenta ACME");
    }

    let contact: Vec<String> = if email.trim().is_empty() {
        Vec::new()
    } else {
        vec![format!("mailto:{}", email.trim())]
    };
    let contact_refs: Vec<&str> = contact.iter().map(String::as_str).collect();
    let new_account = NewAccount {
        contact: &contact_refs,
        terms_of_service_agreed: true,
        only_return_existing: false,
    };
    let (account, credentials) = builder
        .create(&new_account, directory.to_string(), None)
        .await
        .context("creando cuenta ACME")?;
    store.set_acme_account(directory, serde_json::to_value(&credentials)?)?;
    Ok(account)
}
