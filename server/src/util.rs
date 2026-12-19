use std::{
    net::IpAddr,
    time::{SystemTime, UNIX_EPOCH},
};

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use shared::CertSummary;

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    getrandom::fill(&mut buf).expect("getrandom falló");
    buf
}

pub fn random_token(len: usize) -> String {
    hex::encode(random_bytes(len))
}

pub fn parse_certificates(pem: &[u8]) -> Vec<CertificateDer<'static>> {
    rustls_pemfile::certs(&mut std::io::BufReader::new(pem))
        .filter_map(|c| c.ok())
        .collect()
}

pub fn parse_private_key(pem: &[u8]) -> Option<PrivateKeyDer<'static>> {
    rustls_pemfile::private_key(&mut std::io::BufReader::new(pem))
        .ok()
        .flatten()
}

pub fn fingerprint(der: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, der);
    digest
        .as_ref()
        .chunks(2)
        .map(hex::encode)
        .collect::<Vec<_>>()
        .join(":")
}

/// Metadatos legibles de un certificado PEM (el primero de la cadena).
pub fn cert_summary(pem: &[u8]) -> Option<CertSummary> {
    use x509_parser::prelude::*;

    let (_, pem) = x509_parser::pem::parse_x509_pem(pem).ok()?;
    let (_, cert) = X509Certificate::from_der(&pem.contents).ok()?;

    let mut sans = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            match name {
                GeneralName::DNSName(dns) => sans.push((*dns).to_string()),
                GeneralName::IPAddress(bytes) => {
                    if let Some(ip) = ip_from_bytes(bytes) {
                        sans.push(ip.to_string());
                    }
                }
                _ => {}
            }
        }
    }

    Some(CertSummary {
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        expires_at: Some(cert.validity().not_after.timestamp()),
        sans,
    })
}

pub fn cert_expiry(pem: &[u8]) -> Option<i64> {
    cert_summary(pem).and_then(|s| s.expires_at)
}

fn ip_from_bytes(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => Some(IpAddr::from(<[u8; 4]>::try_from(bytes).ok()?)),
        16 => Some(IpAddr::from(<[u8; 16]>::try_from(bytes).ok()?)),
        _ => None,
    }
}

pub fn is_ip(value: &str) -> bool {
    value.trim_matches(['[', ']']).parse::<IpAddr>().is_ok()
}

/// Nombres que no tienen un TLD público (`.local`, `.lan`, un solo label…):
/// para ellos ACME no puede emitir y se usa la CA interna.
pub fn is_local_domain(value: &str) -> bool {
    let domain = value
        .trim()
        .trim_start_matches("*.")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if domain.is_empty() || is_ip(&domain) {
        return false;
    }
    let labels = domain.split('.').count();
    labels < 2
        || [
            ".local",
            ".lan",
            ".home",
            ".internal",
            ".localdomain",
            ".localhost",
            ".test",
            ".example",
            ".invalid",
        ]
        .iter()
        .any(|suffix| domain.ends_with(suffix))
}

/// Extrae el «retry after YYYY-MM-DD HH:MM:SS UTC» de los errores de ACME
/// (Let's Encrypt lo devuelve en los errores de rate limit) como UNIX epoch.
pub fn acme_retry_after(error: &str) -> Option<i64> {
    const MARKER: &str = "retry after ";
    let start = error.find(MARKER)? + MARKER.len();
    let end = start + error.get(start..)?.find(" UTC")?;
    let raw = error.get(start..end)?; // YYYY-MM-DD HH:MM:SS
    let year: i32 = raw.get(0..4)?.parse().ok()?;
    let month: time::Month = raw.get(5..7)?.parse::<u8>().ok()?.try_into().ok()?;
    let day: u8 = raw.get(8..10)?.parse().ok()?;
    let hour: u8 = raw.get(11..13)?.parse().ok()?;
    let minute: u8 = raw.get(14..16)?.parse().ok()?;
    let second: u8 = raw.get(17..19)?.parse().ok()?;
    let date = time::Date::from_calendar_date(year, month, day)
        .ok()?
        .with_time(time::Time::from_hms(hour, minute, second).ok()?)
        .assume_utc();
    Some(date.unix_timestamp())
}

pub fn truncate(value: &str, max: usize) -> String {
    if value.chars().count() <= max {
        value.to_string()
    } else {
        let mut out: String = value.chars().take(max).collect();
        out.push('…');
        out
    }
}

/// Valida una IP o un rango CIDR (`10.0.0.0/8`, `192.168.1.5`, `fd00::/8`).
pub fn parse_cidr(raw: &str) -> Option<(IpAddr, u8)> {
    let raw = raw.trim();
    match raw.split_once('/') {
        Some((ip, prefix)) => Some((ip.parse().ok()?, prefix.parse().ok()?)),
        None => {
            let ip: IpAddr = raw.parse().ok()?;
            Some((ip, if ip.is_ipv4() { 32 } else { 128 }))
        }
    }
}

/// ¿La IP cae dentro del rango? Las IPv4 mapeadas en IPv6 se comparan como IPv4.
pub fn ip_in_cidr(ip: IpAddr, cidr: &str) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        IpAddr::V4(_) => ip,
    };
    let Some((net, prefix)) = parse_cidr(cidr) else {
        return false;
    };
    match (ip, net) {
        (IpAddr::V4(ip), IpAddr::V4(net)) => {
            let prefix = prefix.min(32) as u32;
            let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
            (u32::from(ip) & mask) == (u32::from(net) & mask)
        }
        (IpAddr::V6(ip), IpAddr::V6(net)) => {
            let prefix = prefix.min(128) as u32;
            let mask = u128::MAX.checked_shl(128 - prefix).unwrap_or(0);
            (u128::from(ip) & mask) == (u128::from(net) & mask)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extrae_el_retry_after_de_un_error_de_acme() {
        let error = "API error: too many certificates (5) already issued, retry after 2026-12-17 05:17:36 UTC: see https://letsencrypt.org/docs/rate-limits/";
        assert_eq!(acme_retry_after(error), Some(1797484656));
        assert_eq!(acme_retry_after("otro error"), None);
    }

    #[test]
    fn valida_y_compara_rangos_cidr() {
        let ip: IpAddr = "192.168.1.100".parse().unwrap();
        assert!(ip_in_cidr(ip, "192.168.1.0/24"));
        assert!(ip_in_cidr(ip, "192.168.1.100"));
        assert!(!ip_in_cidr(ip, "10.0.0.0/8"));
        assert!(ip_in_cidr(ip, "0.0.0.0/0"));

        // IPv4 mapeada en IPv6 (sockets dual-stack de Windows) cuenta como IPv4.
        let mapped: IpAddr = "::ffff:192.168.1.100".parse().unwrap();
        assert!(ip_in_cidr(mapped, "192.168.1.0/24"));

        let v6: IpAddr = "fd00::1".parse().unwrap();
        assert!(ip_in_cidr(v6, "fd00::/8"));
        assert!(!ip_in_cidr(v6, "192.168.0.0/16"));

        assert_eq!(parse_cidr("no-es-cidr"), None);
        assert_eq!(
            parse_cidr("10.0.0.0/8"),
            Some(("10.0.0.0".parse().unwrap(), 8))
        );
    }
}
