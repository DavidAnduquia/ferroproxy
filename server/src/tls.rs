use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, RwLock},
};

use anyhow::{Context, Result};
use rustls::{
    pki_types::PrivateKeyDer,
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
    ServerConfig,
};
use shared::CertSummary;

use crate::{ca::InternalCa, util};

pub struct CertStore {
    ca: Arc<InternalCa>,
    inner: RwLock<Cache>,
}

#[derive(Default)]
struct Cache {
    /// Dominio (o patrón `*.example.com`) -> certificado.
    named: HashMap<String, Arc<CertifiedKey>>,
    /// Hojas emitidas al vuelo por la CA interna para SNI desconocidos.
    dynamic: HashMap<String, Arc<CertifiedKey>>,
    default: Option<Arc<CertifiedKey>>,
    default_summary: Option<CertSummary>,
    default_sans: Vec<String>,
    /// Dominios configurados en proxy hosts: únicos para los que se emiten
    /// hojas dinámicas de la CA interna.
    allowed: Vec<String>,
}

impl CertStore {
    pub fn new(ca: Arc<InternalCa>) -> Self {
        Self {
            ca,
            inner: RwLock::new(Cache::default()),
        }
    }

    /// Genera el certificado por defecto (usado cuando el cliente no envía SNI,
    /// p.ej. al conectar por IP).
    pub fn refresh_default(&self, extra_ips: &[String], public_hostname: &str) -> Result<()> {
        let sans = crate::ca::default_sans(extra_ips, public_hostname);
        {
            let cache = self.inner.read().expect("cert cache envenenada");
            if cache.default.is_some() && cache.default_sans == sans {
                return Ok(());
            }
        }
        let issued = self.ca.issue(&sans, "FerroProxy")?;
        let certified = build_certified_key(&issued.chain_pem, &issued.key_pem)?;
        let summary = util::cert_summary(issued.chain_pem.as_bytes());
        let mut cache = self.inner.write().expect("cert cache envenenada");
        cache.default = Some(Arc::new(certified));
        cache.default_summary = summary;
        cache.default_sans = sans;
        // Las hojas dinámicas pueden haber quedado obsoletas si cambió la CA.
        cache.dynamic.clear();
        Ok(())
    }

    pub fn default_summary(&self) -> Option<CertSummary> {
        self.inner
            .read()
            .expect("cert cache envenenada")
            .default_summary
            .clone()
    }

    pub fn clear_named(&self) {
        self.inner
            .write()
            .expect("cert cache envenenada")
            .named
            .clear();
    }

    /// Actualiza los dominios para los que se permite emitir hojas dinámicas.
    pub fn set_allowed(&self, domains: Vec<String>) {
        let mut cache = self.inner.write().expect("cert cache envenenada");
        cache.allowed = domains
            .into_iter()
            .map(|domain| shared::normalize_domain(&domain))
            .filter(|domain| !domain.is_empty())
            .collect();
        cache.dynamic.clear();
    }

    pub fn insert(&self, domains: &[String], chain_pem: &str, key_pem: &str) -> Result<()> {
        let certified = build_certified_key(chain_pem, key_pem)?;
        let certified = Arc::new(certified);
        let mut cache = self.inner.write().expect("cert cache envenenada");
        for domain in domains {
            let key = shared::normalize_domain(domain);
            if !key.is_empty() {
                cache.named.insert(key, certified.clone());
            }
        }
        Ok(())
    }

    fn issue_dynamic(&self, host: &str) -> Option<Arc<CertifiedKey>> {
        let issued = self.ca.issue(&[host.to_string()], host).ok()?;
        let certified = build_certified_key(&issued.chain_pem, &issued.key_pem).ok()?;
        let certified = Arc::new(certified);
        let mut cache = self.inner.write().expect("cert cache envenenada");
        // Cota simple para no crecer sin límite si alguien escanea SNIs.
        if cache.dynamic.len() < 1024 {
            cache.dynamic.insert(host.to_string(), certified.clone());
        }
        Some(certified)
    }
}

impl fmt::Debug for CertStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertStore").finish_non_exhaustive()
    }
}

impl ResolvesServerCert for CertStore {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        // Una sola lectura del cache en el camino común (antes se bloqueaba
        // hasta cuatro veces por handshake).
        let cache = self.inner.read().expect("cert cache envenenada");
        let Some(sni) = client_hello.server_name() else {
            return cache.default.clone();
        };
        let host = shared::normalize_domain(sni);
        if host.is_empty() {
            return cache.default.clone();
        }
        if let Some(cert) = cache.named.get(&host) {
            return Some(cert.clone());
        }
        if let Some(cert) = cache
            .named
            .iter()
            .find(|(pattern, _)| shared::wildcard_cert_matches(pattern, &host))
            .map(|(_, cert)| cert.clone())
        {
            return Some(cert);
        }

        // Solo emitimos hojas al vuelo para dominios configurados en algún
        // proxy host; así la CA interna no firma cualquier SNI.
        let allowed = cache
            .allowed
            .iter()
            .any(|pattern| shared::domain_matches_normalized(pattern, &host));
        let default = cache.default.clone();
        drop(cache); // `issue_dynamic` toma escritura

        if allowed {
            if let Some(cert) = self.issue_dynamic(&host) {
                return Some(cert);
            }
        }
        default
    }
}

pub fn build_certified_key(chain_pem: &str, key_pem: &str) -> Result<CertifiedKey> {
    let certs = util::parse_certificates(chain_pem.as_bytes());
    anyhow::ensure!(
        !certs.is_empty(),
        "el certificado PEM no contiene certificados"
    );
    let key: PrivateKeyDer<'static> =
        util::parse_private_key(key_pem.as_bytes()).context("clave privada PEM inválida")?;
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key)
        .context("tipo de clave privada no soportada")?;
    Ok(CertifiedKey::new(certs, signing_key))
}

#[allow(deprecated)]
pub fn server_config(store: Arc<CertStore>) -> ServerConfig {
    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(store);
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    config
}

/// Configuración TLS que exige certificado de cliente firmado por `ca_pem`.
///
/// Toma el resolutor de certificados del servidor (el mismo que HTTPS) y añade
/// el verificador de cliente de rustls.
#[allow(deprecated)]
pub fn mtls_server_config(
    resolver: Arc<dyn ResolvesServerCert>,
    ca_pem: &str,
) -> Result<ServerConfig> {
    let mut roots = rustls::RootCertStore::empty();
    let certs = util::parse_certificates(ca_pem.as_bytes());
    anyhow::ensure!(
        !certs.is_empty(),
        "la CA de cliente no contiene certificados PEM"
    );
    for cert in certs {
        roots
            .add(cert)
            .context("CA de cliente inválida para mTLS")?;
    }
    let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .context("no se pudo construir el verificador de cliente")?;
    let mut config = ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(resolver);
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(config)
}

/// ¿El SNI está cubierto por algún dominio que exige mTLS?
fn wants_mtls(domains: &[String], host: &str) -> bool {
    !host.is_empty()
        && domains
            .iter()
            .any(|pattern| shared::domain_matches_normalized(pattern, host))
}

/// Configuraciones TLS por SNI: la normal y, si algún host lo exige, la de
/// mTLS. Ambas comparten el mismo resolutor de certificados (Arc), así que el
/// coste extra es una sola `ServerConfig` más, no una por host.
pub struct TlsConfigs {
    default: Arc<ServerConfig>,
    mtls: RwLock<Option<Arc<ServerConfig>>>,
    /// Dominios normalizados (con comodines) que exigen certificado de cliente.
    mtls_domains: RwLock<Vec<String>>,
}

impl TlsConfigs {
    pub fn new(certs: Arc<CertStore>) -> Self {
        Self {
            default: Arc::new(server_config(certs)),
            mtls: RwLock::new(None),
            mtls_domains: RwLock::new(Vec::new()),
        }
    }

    /// Recalcula los dominios que exigen mTLS y su configuración.
    /// `client_ca_pem` vacío significa usar la CA interna de FerroProxy.
    pub fn reload(
        &self,
        certs: Arc<CertStore>,
        client_ca_pem: &str,
        internal_ca_pem: &str,
        mtls_domains: Vec<String>,
    ) -> Result<()> {
        let domains: Vec<String> = mtls_domains
            .iter()
            .map(|domain| shared::normalize_domain(domain))
            .filter(|domain| !domain.is_empty())
            .collect();

        let config = if domains.is_empty() {
            None
        } else {
            let ca_pem = if client_ca_pem.trim().is_empty() {
                internal_ca_pem
            } else {
                client_ca_pem
            };
            Some(Arc::new(mtls_server_config(certs, ca_pem)?))
        };

        *self.mtls.write().expect("tls envenenado") = config;
        *self.mtls_domains.write().expect("tls envenenado") = domains;
        Ok(())
    }

    /// Configuración para un SNI dado: mTLS si el dominio lo exige.
    pub fn config_for(&self, sni: Option<&str>) -> Arc<ServerConfig> {
        let host = sni.map(shared::normalize_domain).unwrap_or_default();
        let wants = {
            let domains = self.mtls_domains.read().expect("tls envenenado");
            wants_mtls(&domains, &host)
        };
        if wants {
            if let Some(config) = self.mtls.read().expect("tls envenenado").clone() {
                return config;
            }
        }
        self.default.clone()
    }

    /// Configuración sin mTLS (HTTP/3 aún no lo soporta).
    pub fn default_config(&self) -> Arc<ServerConfig> {
        self.default.clone()
    }
}

/// Instala `ring` como proveedor criptográfico por defecto del proceso.
#[allow(deprecated)]
pub fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::server::ClientHello;

    #[derive(Debug)]
    struct NoCerts;

    impl ResolvesServerCert for NoCerts {
        fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            None
        }
    }

    fn domains(values: &[&str]) -> Vec<String> {
        values
            .iter()
            .map(|value| shared::normalize_domain(value))
            .collect()
    }

    #[test]
    fn selecciona_mtls_por_dominio_y_comodin() {
        let list = domains(&["seguro.test", "*.interno.test"]);
        assert!(wants_mtls(&list, "seguro.test"));
        assert!(wants_mtls(&list, "app.interno.test"));
        assert!(!wants_mtls(&list, "publico.test"));
        assert!(!wants_mtls(&list, ""));
    }

    #[test]
    fn ca_de_cliente_invalida_falla_y_una_valida_pasa() {
        install_crypto_provider();
        let resolver: Arc<dyn ResolvesServerCert> = Arc::new(NoCerts);
        assert!(mtls_server_config(resolver.clone(), "no es un pem").is_err());

        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["ca.test".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        assert!(mtls_server_config(resolver, &cert.pem()).is_ok());
    }

    #[derive(Debug)]
    struct StaticCert(Arc<CertifiedKey>);

    impl ResolvesServerCert for StaticCert {
        fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            Some(self.0.clone())
        }
    }

    /// TLS real en memoria: con certificado de cliente se completa; sin él, no.
    #[allow(deprecated)]
    #[tokio::test]
    async fn handshake_exige_certificado_de_cliente() -> Result<()> {
        install_crypto_provider();
        use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair};
        use rustls::pki_types::PrivatePkcs8KeyDer;

        // CA de cliente y un certificado de cliente firmado por ella.
        let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate()?;
        let ca_cert = ca_params.self_signed(&ca_key)?;

        let client_key = KeyPair::generate()?;
        let mut client_params = CertificateParams::new(vec!["cliente".to_string()])?;
        client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let issuer = rcgen::Issuer::from_ca_cert_pem(&ca_cert.pem(), &ca_key)?;
        let client_cert = client_params.signed_by(&client_key, &issuer)?;

        // Certificado de servidor para localhost.
        let server_key = KeyPair::generate()?;
        let server_cert =
            CertificateParams::new(vec!["localhost".to_string()])?.self_signed(&server_key)?;
        let certified = build_certified_key(&server_cert.pem(), &server_key.serialize_pem())?;
        let resolver: Arc<dyn ResolvesServerCert> = Arc::new(StaticCert(Arc::new(certified)));

        let server_config = mtls_server_config(resolver, &ca_cert.pem())?;

        let mut roots = rustls::RootCertStore::empty();
        roots.add(server_cert.der().clone())?;

        // Cliente con certificado: debe completar el handshake.
        let client_config = rustls::ClientConfig::builder()
            .with_root_certificates(roots.clone())
            .with_client_auth_cert(
                vec![client_cert.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client_key.serialize_der())),
            )?;
        run_handshake(server_config.clone(), client_config, true).await?;

        // Mismo cliente sin certificado: el servidor no debe aceptar.
        let sin_cert = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        run_handshake(server_config, sin_cert, false).await?;
        Ok(())
    }

    #[allow(deprecated)]
    async fn run_handshake(
        server_config: ServerConfig,
        client_config: rustls::ClientConfig,
        expected: bool,
    ) -> Result<()> {
        use rustls::pki_types::ServerName;
        use tokio::io::AsyncWriteExt;

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
        let server = tokio::spawn(async move { acceptor.accept(server_io).await });

        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
        let client = connector
            .connect(ServerName::try_from("localhost")?, client_io)
            .await;

        // En TLS 1.3 el rechazo del cliente sin certificado puede aparecer
        // después del connect: se comprueba al escribir o en el lado servidor.
        let server_result = server.await?;
        if expected {
            assert!(
                client.is_ok(),
                "el cliente con certificado debería conectar"
            );
            assert!(server_result.is_ok(), "el servidor debería aceptarlo");
        } else {
            match client {
                Err(_) => assert!(server_result.is_err()),
                Ok(mut stream) => {
                    let write = stream.write_all(b"hola").await;
                    assert!(
                        write.is_err() || server_result.is_err(),
                        "el servidor no debe aceptar sin certificado de cliente"
                    );
                }
            }
        }
        Ok(())
    }
}
