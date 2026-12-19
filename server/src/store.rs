use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::RwLock,
};

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use shared::{
    AccessList, AccessMode, Certificate, CertificateInput, CertificateStatus, ErrorPage,
    ErrorPageInput, HostAuthUser, HostHeader, ProxyHost, ProxyHostInput, SettingsUpdate,
    SettingsView, StreamRule, StreamRuleInput,
};

use crate::{acme_limits::AcmeIssuance, config, util};

/// Metadatos de un certificado. Los PEM viven en disco (`data/certs/<id>/`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CertRecord {
    #[serde(flatten)]
    pub view: Certificate,
    #[serde(default)]
    pub directory_url: Option<String>,
    /// Host que gestiona este certificado cuando fue creado por "SSL automático".
    #[serde(default)]
    pub owner_host_id: Option<i64>,
    /// Último intento de emisión (para no martillear la CA cada ciclo).
    #[serde(default)]
    pub last_attempt_at: i64,
    /// Hasta cuándo la CA rechazó emisiones por rate limit (extraído del error).
    #[serde(default)]
    pub rate_limited_until: Option<i64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SettingsData {
    #[serde(default)]
    pub acme_email: String,
    #[serde(default)]
    pub cloudflare_token: String,
    #[serde(default)]
    pub extra_ips: Vec<String>,
    #[serde(default)]
    pub public_hostname: String,
    /// Credenciales ACME por URL de directorio (opacas, se guardan tal cual).
    #[serde(default)]
    pub acme_accounts: HashMap<String, serde_json::Value>,
    /// Email propio por URL de directorio ACME; si falta se usa `acme_email`.
    #[serde(default)]
    pub acme_contacts: HashMap<String, String>,
    /// Confiar en CF-Connecting-IP / CF-IPCountry solo si la conexión viene
    /// del edge de Cloudflare (ver `cloudflare::EDGE_RANGES`).
    #[serde(default)]
    pub trust_cloudflare: bool,
    /// CA de cliente (PEM) que firma los certificados mTLS. Vacío = CA interna.
    #[serde(default)]
    pub client_ca_pem: String,
}

impl SettingsData {
    pub fn contact_for(&self, directory_url: &str) -> String {
        self.acme_contacts
            .get(directory_url)
            .map(|email| email.trim())
            .filter(|email| !email.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| self.acme_email.clone())
    }
    pub fn view(&self, cfg: &crate::config::Config) -> SettingsView {
        let mut acme_accounts: Vec<shared::AcmeAccountView> = self
            .acme_accounts
            .iter()
            .map(|(directory_url, credentials)| shared::AcmeAccountView {
                directory_url: directory_url.clone(),
                account_id: credentials
                    .get("id")
                    .and_then(|value| value.as_str())
                    .map(str::to_string),
                email: self.contact_for(directory_url),
            })
            .collect();
        acme_accounts.sort_by(|a, b| a.directory_url.cmp(&b.directory_url));

        SettingsView {
            acme_email: self.acme_email.clone(),
            cloudflare_token_set: !self.cloudflare_token.is_empty(),
            extra_ips: self.extra_ips.clone(),
            http_port: cfg.http_addr.port(),
            https_port: cfg.https_addr.port(),
            admin_port: cfg.admin_addr.port(),
            public_hostname: self.public_hostname.clone(),
            acme_accounts,
            trust_cloudflare: self.trust_cloudflare,
            client_ca_set: !self.client_ca_pem.trim().is_empty(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UserRecord {
    pub username: String,
    pub password_hash: String,
    pub created_at: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Db {
    #[serde(default)]
    next_id: i64,
    #[serde(default)]
    proxy_hosts: Vec<ProxyHost>,
    #[serde(default)]
    certificates: Vec<CertRecord>,
    #[serde(default)]
    settings: SettingsData,
    #[serde(default)]
    users: Vec<UserRecord>,
    /// Emisiones ACME exitosas registradas localmente (para avisar antes de
    /// agotar los rate limits de la CA). Nunca se usa para alterar certificados.
    #[serde(default)]
    acme_issuances: Vec<AcmeIssuance>,
    /// Listas de acceso reutilizables entre hosts.
    #[serde(default)]
    access_lists: Vec<AccessList>,
    /// Reglas de proxy TCP/UDP.
    #[serde(default)]
    streams: Vec<StreamRule>,
    /// Páginas de error personalizadas por dominio.
    #[serde(default)]
    error_pages: Vec<ErrorPage>,
}

impl Db {
    fn take_id(&mut self) -> i64 {
        self.next_id += 1;
        self.next_id
    }
}

pub struct Store {
    path: PathBuf,
    inner: RwLock<Db>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let db = match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice::<Db>(&bytes)
                .with_context(|| format!("state.json corrupto: {}", path.display()))?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Db::default(),
            Err(err) => return Err(err).context("no se pudo leer state.json"),
        };
        let mut db = db;
        // Migración en memoria de estados anteriores: si el error guardado trae
        // un «retry after» de la CA, lo respetamos también sin reescribir el JSON.
        for record in &mut db.certificates {
            if record.rate_limited_until.is_none() {
                if let Some(error) = &record.view.last_error {
                    record.rate_limited_until = util::acme_retry_after(error);
                }
            }
        }
        let store = Self {
            path: path.to_path_buf(),
            inner: RwLock::new(db),
        };
        Ok(store)
    }

    fn save_locked(&self, db: &Db) -> Result<()> {
        let tmp = self.path.with_extension("json.tmp");
        config::write_private_json(&tmp, db).context("escribiendo state.json")?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }

    fn mutate<T>(&self, f: impl FnOnce(&mut Db) -> Result<T>) -> Result<T> {
        let mut db = self.inner.write().expect("store envenenado");
        let value = f(&mut db)?;
        self.save_locked(&db)?;
        Ok(value)
    }

    fn read<T>(&self, f: impl FnOnce(&Db) -> T) -> T {
        let db = self.inner.read().expect("store envenenado");
        f(&db)
    }

    // ---------- proxy hosts ----------

    pub fn list_proxy_hosts(&self) -> Vec<ProxyHost> {
        self.read(|db| db.proxy_hosts.clone())
    }

    pub fn get_proxy_host(&self, id: i64) -> Option<ProxyHost> {
        self.read(|db| db.proxy_hosts.iter().find(|h| h.id == id).cloned())
    }

    pub fn add_proxy_host(
        &self,
        input: ProxyHostInput,
        auth_users: Vec<HostAuthUser>,
        response_headers: Vec<HostHeader>,
    ) -> Result<ProxyHost> {
        self.mutate(|db| {
            let id = db.take_id();
            let host = ProxyHost {
                id,
                domains: input.domains,
                upstream_scheme: input.upstream_scheme,
                upstream_host: input.upstream_host,
                upstream_port: input.upstream_port,
                upstream_tls_verify: input.upstream_tls_verify,
                ssl_enabled: input.ssl_enabled,
                ssl_auto: input.ssl_auto,
                certificate_id: input.certificate_id,
                redirect_http: input.redirect_http,
                hsts: input.hsts,
                websocket: input.websocket,
                enabled: input.enabled,
                created_at: util::now(),
                auth_enabled: input.auth_enabled,
                auth_users,
                upstream_timeout_secs: input.upstream_timeout_secs,
                max_body_bytes: input.max_body_bytes,
                allowed_ips: input.allowed_ips,
                response_headers,
                access_list_id: input.access_list_id,
                rate_limit_rps: input.rate_limit_rps,
                rate_limit_burst: input.rate_limit_burst,
                upstreams: input.upstreams,
                path_rules: input.path_rules,
                mtls_enabled: input.mtls_enabled,
                forward_auth_enabled: input.forward_auth_enabled,
                forward_auth_url: input.forward_auth_url,
                forward_auth_timeout_secs: input.forward_auth_timeout_secs,
            };
            db.proxy_hosts.push(host.clone());
            Ok(host)
        })
    }

    pub fn update_proxy_host(
        &self,
        id: i64,
        input: ProxyHostInput,
        auth_users: Vec<HostAuthUser>,
        response_headers: Vec<HostHeader>,
    ) -> Result<ProxyHost> {
        self.mutate(|db| {
            let host = db
                .proxy_hosts
                .iter_mut()
                .find(|h| h.id == id)
                .ok_or_else(|| anyhow!("host {id} no existe"))?;
            host.domains = input.domains;
            host.upstream_scheme = input.upstream_scheme;
            host.upstream_host = input.upstream_host;
            host.upstream_port = input.upstream_port;
            host.upstream_tls_verify = input.upstream_tls_verify;
            host.ssl_enabled = input.ssl_enabled;
            host.ssl_auto = input.ssl_auto;
            host.certificate_id = input.certificate_id;
            host.redirect_http = input.redirect_http;
            host.hsts = input.hsts;
            host.websocket = input.websocket;
            host.enabled = input.enabled;
            host.auth_enabled = input.auth_enabled;
            host.auth_users = auth_users;
            host.upstream_timeout_secs = input.upstream_timeout_secs;
            host.max_body_bytes = input.max_body_bytes;
            host.allowed_ips = input.allowed_ips;
            host.response_headers = response_headers;
            host.access_list_id = input.access_list_id;
            host.rate_limit_rps = input.rate_limit_rps;
            host.rate_limit_burst = input.rate_limit_burst;
            host.upstreams = input.upstreams;
            host.path_rules = input.path_rules;
            host.mtls_enabled = input.mtls_enabled;
            host.forward_auth_enabled = input.forward_auth_enabled;
            host.forward_auth_url = input.forward_auth_url;
            host.forward_auth_timeout_secs = input.forward_auth_timeout_secs;
            Ok(host.clone())
        })
    }

    pub fn set_proxy_host_certificate(&self, id: i64, certificate_id: Option<i64>) -> Result<()> {
        self.mutate(|db| {
            if let Some(host) = db.proxy_hosts.iter_mut().find(|h| h.id == id) {
                host.certificate_id = certificate_id;
            }
            Ok(())
        })
    }

    pub fn delete_proxy_host(&self, id: i64) -> Result<Option<ProxyHost>> {
        self.mutate(|db| {
            let pos = db.proxy_hosts.iter().position(|h| h.id == id);
            Ok(pos.map(|pos| db.proxy_hosts.remove(pos)))
        })
    }

    // ---------- certificados ----------

    pub fn list_certificates(&self) -> Vec<Certificate> {
        self.read(|db| db.certificates.iter().map(|c| c.view.clone()).collect())
    }

    pub fn list_cert_records(&self) -> Vec<CertRecord> {
        self.read(|db| db.certificates.clone())
    }

    pub fn get_cert(&self, id: i64) -> Option<CertRecord> {
        self.read(|db| db.certificates.iter().find(|c| c.view.id == id).cloned())
    }

    pub fn find_managed_cert(&self, host_id: i64) -> Option<CertRecord> {
        self.read(|db| {
            db.certificates
                .iter()
                .find(|c| c.owner_host_id == Some(host_id))
                .cloned()
        })
    }

    pub fn add_cert(
        &self,
        input: &CertificateInput,
        owner_host_id: Option<i64>,
    ) -> Result<CertRecord> {
        self.mutate(|db| {
            let id = db.take_id();
            let record = CertRecord {
                view: Certificate {
                    id,
                    name: input.name.clone(),
                    source: input.source,
                    challenge: input.challenge,
                    domains: input.domains.clone(),
                    status: CertificateStatus::Pending,
                    expires_at: None,
                    last_error: None,
                    auto_renew: input.auto_renew,
                    created_at: util::now(),
                },
                directory_url: input.directory_url.clone(),
                owner_host_id,
                last_attempt_at: 0,
                rate_limited_until: None,
            };
            db.certificates.push(record.clone());
            Ok(record)
        })
    }

    pub fn update_cert(
        &self,
        id: i64,
        f: impl FnOnce(&mut CertRecord),
    ) -> Result<Option<CertRecord>> {
        self.mutate(|db| {
            let Some(record) = db.certificates.iter_mut().find(|c| c.view.id == id) else {
                return Ok(None);
            };
            f(record);
            Ok(Some(record.clone()))
        })
    }

    pub fn delete_cert(&self, id: i64) -> Result<Option<CertRecord>> {
        self.mutate(|db| {
            let pos = db.certificates.iter().position(|c| c.view.id == id);
            let removed = pos.map(|pos| db.certificates.remove(pos));
            if removed.is_some() {
                for host in &mut db.proxy_hosts {
                    if host.certificate_id == Some(id) {
                        host.certificate_id = None;
                    }
                }
            }
            Ok(removed)
        })
    }

    // ---------- historial ACME (salvaguarda de rate limits) ----------

    pub fn acme_history(&self) -> Vec<AcmeIssuance> {
        self.read(|db| db.acme_issuances.clone())
    }

    /// Registra una emisión ACME exitosa y descarta las que salieron de la
    /// ventana de 7 días. Solo alimenta avisos: no toca ningún certificado.
    pub fn record_acme_issuance(&self, directory: &str, domains: &[String], at: i64) -> Result<()> {
        let window_start = at - crate::acme_limits::WINDOW_SECS;
        self.mutate(|db| {
            db.acme_issuances.retain(|entry| entry.at > window_start);
            db.acme_issuances.push(AcmeIssuance {
                at,
                directory: directory.to_string(),
                domains: domains.to_vec(),
            });
            Ok(())
        })
    }

    // ---------- listas de acceso ----------

    pub fn list_access_lists(&self) -> Vec<AccessList> {
        self.read(|db| db.access_lists.clone())
    }

    pub fn get_access_list(&self, id: i64) -> Option<AccessList> {
        self.read(|db| db.access_lists.iter().find(|list| list.id == id).cloned())
    }

    pub fn add_access_list(
        &self,
        name: String,
        users: Vec<HostAuthUser>,
        allowed_ips: Vec<String>,
        ip_mode: AccessMode,
        countries: Vec<String>,
    ) -> Result<AccessList> {
        self.mutate(|db| {
            let list = AccessList {
                id: db.take_id(),
                name,
                users,
                allowed_ips,
                created_at: util::now(),
                ip_mode,
                countries,
            };
            db.access_lists.push(list.clone());
            Ok(list)
        })
    }

    pub fn update_access_list(
        &self,
        id: i64,
        name: String,
        users: Vec<HostAuthUser>,
        allowed_ips: Vec<String>,
        ip_mode: AccessMode,
        countries: Vec<String>,
    ) -> Result<AccessList> {
        self.mutate(|db| {
            let list = db
                .access_lists
                .iter_mut()
                .find(|list| list.id == id)
                .ok_or_else(|| anyhow!("lista {id} no existe"))?;
            list.name = name;
            list.users = users;
            list.allowed_ips = allowed_ips;
            list.ip_mode = ip_mode;
            list.countries = countries;
            Ok(list.clone())
        })
    }

    /// Borra la lista y desvincula los hosts que la usaban (sin tocarlos más).
    pub fn delete_access_list(&self, id: i64) -> Result<Option<AccessList>> {
        self.mutate(|db| {
            let pos = db.access_lists.iter().position(|list| list.id == id);
            let removed = pos.map(|pos| db.access_lists.remove(pos));
            if removed.is_some() {
                for host in &mut db.proxy_hosts {
                    if host.access_list_id == Some(id) {
                        host.access_list_id = None;
                    }
                }
            }
            Ok(removed)
        })
    }

    // ---------- streams ----------

    pub fn list_streams(&self) -> Vec<StreamRule> {
        self.read(|db| db.streams.clone())
    }

    pub fn get_stream(&self, id: i64) -> Option<StreamRule> {
        self.read(|db| db.streams.iter().find(|rule| rule.id == id).cloned())
    }

    pub fn add_stream(&self, input: StreamRuleInput) -> Result<StreamRule> {
        self.mutate(|db| {
            let rule = StreamRule {
                id: db.take_id(),
                name: input.name,
                protocol: input.protocol,
                listen_port: input.listen_port,
                upstream_host: input.upstream_host,
                upstream_port: input.upstream_port,
                allowed_ips: input.allowed_ips,
                enabled: input.enabled,
                created_at: util::now(),
            };
            db.streams.push(rule.clone());
            Ok(rule)
        })
    }

    pub fn update_stream(&self, id: i64, input: StreamRuleInput) -> Result<StreamRule> {
        self.mutate(|db| {
            let rule = db
                .streams
                .iter_mut()
                .find(|rule| rule.id == id)
                .ok_or_else(|| anyhow!("stream {id} no existe"))?;
            rule.name = input.name;
            rule.protocol = input.protocol;
            rule.listen_port = input.listen_port;
            rule.upstream_host = input.upstream_host;
            rule.upstream_port = input.upstream_port;
            rule.allowed_ips = input.allowed_ips;
            rule.enabled = input.enabled;
            Ok(rule.clone())
        })
    }

    pub fn delete_stream(&self, id: i64) -> Result<Option<StreamRule>> {
        self.mutate(|db| {
            let pos = db.streams.iter().position(|rule| rule.id == id);
            Ok(pos.map(|pos| db.streams.remove(pos)))
        })
    }

    // ---------- páginas de error ----------

    pub fn list_error_pages(&self) -> Vec<ErrorPage> {
        self.read(|db| db.error_pages.clone())
    }

    pub fn add_error_page(&self, input: ErrorPageInput) -> Result<ErrorPage> {
        self.mutate(|db| {
            let page = ErrorPage {
                id: db.take_id(),
                domains: input.domains,
                status: input.status,
                html: input.html,
                created_at: util::now(),
            };
            db.error_pages.push(page.clone());
            Ok(page)
        })
    }

    pub fn update_error_page(&self, id: i64, input: ErrorPageInput) -> Result<ErrorPage> {
        self.mutate(|db| {
            let page = db
                .error_pages
                .iter_mut()
                .find(|page| page.id == id)
                .ok_or_else(|| anyhow!("página de error {id} no existe"))?;
            page.domains = input.domains;
            page.status = input.status;
            page.html = input.html;
            Ok(page.clone())
        })
    }

    pub fn delete_error_page(&self, id: i64) -> Result<Option<ErrorPage>> {
        self.mutate(|db| {
            let pos = db.error_pages.iter().position(|page| page.id == id);
            Ok(pos.map(|pos| db.error_pages.remove(pos)))
        })
    }

    // ---------- settings ----------

    /// Solo lo que necesita el resolver TLS. Evita clonar el mapa completo de
    /// credenciales ACME en cada recarga.
    pub fn tls_settings(&self) -> (Vec<String>, String) {
        self.read(|db| {
            (
                db.settings.extra_ips.clone(),
                db.settings.public_hostname.clone(),
            )
        })
    }

    pub fn has_cloudflare_token(&self) -> bool {
        self.read(|db| !db.settings.cloudflare_token.is_empty())
    }

    /// ¿Se deben aceptar las cabeceras de Cloudflare (solo desde su edge)?
    pub fn trust_cloudflare(&self) -> bool {
        self.read(|db| db.settings.trust_cloudflare)
    }

    /// CA de cliente configurada (vacío = usar la CA interna).
    pub fn client_ca_pem(&self) -> String {
        self.read(|db| db.settings.client_ca_pem.clone())
    }

    pub fn cloudflare_token(&self) -> String {
        self.read(|db| db.settings.cloudflare_token.clone())
    }

    pub fn contact_for(&self, directory_url: &str) -> String {
        self.read(|db| db.settings.contact_for(directory_url))
    }

    /// Clona únicamente la cuenta ACME pedida, no todas las cuentas.
    pub fn acme_account(&self, directory_url: &str) -> Option<serde_json::Value> {
        self.read(|db| db.settings.acme_accounts.get(directory_url).cloned())
    }

    /// Construye la vista bajo el lock de lectura: no clona los `Value` de
    /// credenciales completos, solo los campos que se devuelven al panel.
    pub fn settings_view(&self, cfg: &config::Config) -> SettingsView {
        self.read(|db| db.settings.view(cfg))
    }

    /// Recuentos para `/api/status` en una sola lectura, sin clonar hosts ni
    /// certificados para después contarlos.
    pub fn count_summary(&self) -> (usize, usize, usize) {
        self.read(|db| {
            let now = util::now();
            let expiring = db
                .certificates
                .iter()
                .filter(|cert| {
                    cert.view
                        .expires_at
                        .is_some_and(|expires| expires > now && expires - now < 30 * 86_400)
                })
                .count();
            (db.proxy_hosts.len(), db.certificates.len(), expiring)
        })
    }

    /// Ids de certificados a renovar: no clona los `CertRecord` completos
    /// (dominios, errores, etc.) desde el bucle de renovación.
    pub fn renewable_cert_ids(&self, now: i64) -> Vec<i64> {
        self.read(|db| {
            db.certificates
                .iter()
                .filter(|record| {
                    let view = &record.view;
                    view.auto_renew
                        && (view.source.is_acme()
                            || view.source == shared::CertificateSource::Internal)
                        && (view.expires_at.is_none()
                            && view.status != shared::CertificateStatus::Valid
                            || view
                                .expires_at
                                .is_some_and(|expires| expires <= now + 30 * 86_400))
                        && record.last_attempt_at <= now - 6 * 3600
                        // Mientras la CA tenga bloqueado este dominio, no reintentar.
                        && record.rate_limited_until.is_none_or(|until| until <= now)
                })
                .map(|record| record.view.id)
                .collect()
        })
    }

    pub fn update_settings(&self, update: SettingsUpdate) -> Result<SettingsData> {
        self.mutate(|db| {
            if let Some(email) = update.acme_email {
                db.settings.acme_email = email.trim().to_string();
            }
            if let Some(token) = update.cloudflare_token {
                db.settings.cloudflare_token = token.trim().to_string();
            }
            if let Some(ips) = update.extra_ips {
                db.settings.extra_ips = ips
                    .into_iter()
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty())
                    .collect();
            }
            if let Some(hostname) = update.public_hostname {
                db.settings.public_hostname = hostname.trim().to_string();
            }
            if let Some(trust) = update.trust_cloudflare {
                db.settings.trust_cloudflare = trust;
            }
            if let Some(pem) = update.client_ca_pem {
                db.settings.client_ca_pem = pem.trim().to_string();
            }
            if let Some(contact) = update.acme_contact {
                let directory = contact.directory_url.trim().to_string();
                if !directory.is_empty() {
                    let email = contact.email.trim().to_string();
                    if email.is_empty() {
                        db.settings.acme_contacts.remove(&directory);
                    } else {
                        db.settings.acme_contacts.insert(directory, email);
                    }
                }
            }
            Ok(db.settings.clone())
        })
    }

    pub fn set_acme_account(
        &self,
        directory_url: &str,
        credentials: serde_json::Value,
    ) -> Result<()> {
        self.mutate(|db| {
            db.settings
                .acme_accounts
                .insert(directory_url.to_string(), credentials);
            Ok(())
        })
    }

    // ---------- usuarios ----------

    pub fn user(&self, username: &str) -> Option<UserRecord> {
        self.read(|db| db.users.iter().find(|u| u.username == username).cloned())
    }

    pub fn upsert_user(&self, username: &str, password_hash: String) -> Result<()> {
        self.mutate(|db| {
            if let Some(user) = db.users.iter_mut().find(|u| u.username == username) {
                user.password_hash = password_hash;
            } else {
                db.users.push(UserRecord {
                    username: username.to_string(),
                    password_hash,
                    created_at: util::now(),
                });
            }
            Ok(())
        })
    }

    /// Marca certificados caducados/por caducar según la hora actual.
    pub fn refresh_cert_statuses(&self) -> Result<()> {
        let now = util::now();
        self.mutate(|db| {
            for cert in &mut db.certificates {
                if let Some(exp) = cert.view.expires_at {
                    cert.view.status = if exp <= now {
                        CertificateStatus::Expired
                    } else if exp - now < 30 * 86_400 {
                        CertificateStatus::Expiring
                    } else if cert.view.status == CertificateStatus::Pending
                        || cert.view.status == CertificateStatus::Expired
                        || cert.view.status == CertificateStatus::Expiring
                    {
                        CertificateStatus::Valid
                    } else {
                        cert.view.status
                    };
                }
            }
            Ok(())
        })
    }
}
