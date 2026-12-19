use std::{path::Path, sync::Arc};

use anyhow::{Context, Result};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SanType, PKCS_ECDSA_P256_SHA256,
};
use time::{Duration, OffsetDateTime};

use crate::{config::write_private, util};

pub struct Issued {
    /// Cadena completa (hoja + CA) en PEM.
    pub chain_pem: String,
    /// Clave privada de la hoja en PEM.
    pub key_pem: String,
    pub expires_at: i64,
}

pub struct InternalCa {
    /// `Arc<str>` para que descargar la CA no copie el PEM en cada petición.
    ca_pem: Arc<str>,
    ca_key: KeyPair,
    /// La huella se calcula una vez al cargar la CA, no en cada `/api/status`.
    fingerprint: String,
}

impl InternalCa {
    pub fn load_or_create(dir: &Path) -> Result<Self> {
        let cert_path = dir.join("ca.crt");
        let key_path = dir.join("ca.key");

        if cert_path.exists() && key_path.exists() {
            let ca_pem = std::fs::read_to_string(&cert_path)
                .with_context(|| format!("leyendo {}", cert_path.display()))?;
            let key_pem = std::fs::read_to_string(&key_path)
                .with_context(|| format!("leyendo {}", key_path.display()))?;
            let ca_key = KeyPair::from_pem(&key_pem).context("CA key PEM inválida")?;
            let ca_der = util::parse_certificates(ca_pem.as_bytes())
                .into_iter()
                .next()
                .context("CA cert PEM inválido")?
                .to_vec();
            let fingerprint = util::fingerprint(&ca_der);
            return Ok(Self {
                ca_pem: Arc::from(ca_pem),
                ca_key,
                fingerprint,
            });
        }

        let mut params = CertificateParams::new(Vec::<String>::new())?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::OrganizationName, "FerroProxy");
        dn.push(DnType::CommonName, "FerroProxy Local CA");
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        params.not_before = OffsetDateTime::now_utc() - Duration::days(1);
        params.not_after = OffsetDateTime::now_utc() + Duration::days(3650);

        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let cert = params.self_signed(&ca_key)?;
        let ca_pem = cert.pem();
        let key_pem = ca_key.serialize_pem();

        write_private(&cert_path, ca_pem.as_bytes())?;
        write_private(&key_path, key_pem.as_bytes())?;

        let fingerprint = util::fingerprint(cert.der().as_ref());
        Ok(Self {
            ca_pem: Arc::from(ca_pem),
            ca_key,
            fingerprint,
        })
    }

    pub fn root_pem(&self) -> Arc<str> {
        self.ca_pem.clone()
    }

    pub fn fingerprint(&self) -> String {
        self.fingerprint.clone()
    }

    /// Emite una hoja firmada por la CA para los SANs indicados (DNS e IPs).
    pub fn issue(&self, sans: &[String], common_name: &str) -> Result<Issued> {
        let mut params = CertificateParams::new(sans.to_vec()).context("SANs inválidos")?;

        // `CertificateParams::new` clasifica las IPs automáticamente; si no quedó
        // ningún SAN (p.ej. lista vacía), usamos localhost.
        if params.subject_alt_names.is_empty() {
            params.subject_alt_names = vec![SanType::DnsName("localhost".try_into()?)];
        }

        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, common_name);
        params.distinguished_name = dn;
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.not_before = OffsetDateTime::now_utc() - Duration::days(1);
        params.not_after = OffsetDateTime::now_utc() + Duration::days(397);

        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let issuer = Issuer::from_ca_cert_pem(&self.ca_pem, &self.ca_key)
            .context("no se pudo reconstruir el issuer de la CA")?;
        let leaf = params.signed_by(&leaf_key, &issuer)?;

        Ok(Issued {
            chain_pem: format!("{}{}", leaf.pem(), self.ca_pem),
            key_pem: leaf_key.serialize_pem(),
            expires_at: (OffsetDateTime::now_utc() + Duration::days(397)).unix_timestamp(),
        })
    }
}

/// SANs para el certificado por defecto: todas las IPs locales, localhost,
/// el hostname público configurado y las IPs extra.
pub fn default_sans(extra_ips: &[String], public_hostname: &str) -> Vec<String> {
    let mut sans = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];
    if let Ok(interfaces) = if_addrs::get_if_addrs() {
        for iface in interfaces {
            sans.push(iface.ip().to_string());
        }
    }
    if !public_hostname.trim().is_empty() {
        sans.push(public_hostname.trim().to_string());
    }
    sans.extend(extra_ips.iter().cloned());
    sans.sort();
    sans.dedup();
    sans
}
