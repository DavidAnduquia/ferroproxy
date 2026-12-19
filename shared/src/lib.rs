//! Tipos compartidos entre el servidor y la interfaz Dioxus.

use std::borrow::Cow;

use serde::{Deserialize, Serialize};

pub const APP_NAME: &str = "FerroProxy";
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

fn default_true() -> bool {
    true
}

/// De dónde sale el certificado TLS de un host.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CertificateSource {
    /// Let's Encrypt producción (ACME v2).
    LetsEncrypt,
    /// Let's Encrypt staging (ACME v2, certificados no confiables, para probar).
    LetsEncryptStaging,
    /// Cualquier ACME v2 con URL de directorio propia (ZeroSSL, Buypass, Step CA...).
    AcmeCustom,
    /// Certificado subido a mano (PEM).
    Manual,
    /// CA interna autofirmada para IPs locales/virtuales.
    Internal,
}

impl CertificateSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LetsEncrypt => "letsencrypt",
            Self::LetsEncryptStaging => "letsencrypt_staging",
            Self::AcmeCustom => "acme_custom",
            Self::Manual => "manual",
            Self::Internal => "internal",
        }
    }

    #[allow(clippy::should_implement_trait)]
    pub fn from_str(value: &str) -> Self {
        match value {
            "letsencrypt_staging" => Self::LetsEncryptStaging,
            "acme_custom" => Self::AcmeCustom,
            "manual" => Self::Manual,
            "internal" => Self::Internal,
            _ => Self::LetsEncrypt,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::LetsEncrypt => "Let's Encrypt",
            Self::LetsEncryptStaging => "Let's Encrypt (staging)",
            Self::AcmeCustom => "ACME personalizado",
            Self::Manual => "Manual (PEM)",
            Self::Internal => "CA interna",
        }
    }

    pub fn is_acme(self) -> bool {
        matches!(
            self,
            Self::LetsEncrypt | Self::LetsEncryptStaging | Self::AcmeCustom
        )
    }
}

/// Cómo se valida el dominio ante la CA.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ChallengeKind {
    /// DNS-01 creando el registro TXT vía API de Cloudflare.
    DnsCloudflare,
    /// HTTP-01 sirviendo el token en el puerto 80.
    Http01,
}

impl ChallengeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DnsCloudflare => "dns_cloudflare",
            Self::Http01 => "http01",
        }
    }

    #[allow(clippy::should_implement_trait)]
    pub fn from_str(value: &str) -> Self {
        match value {
            "http01" => Self::Http01,
            _ => Self::DnsCloudflare,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::DnsCloudflare => "DNS-01 (Cloudflare)",
            Self::Http01 => "HTTP-01 (puerto 80)",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CertificateStatus {
    Pending,
    Valid,
    Expiring,
    Expired,
    Error,
}

impl CertificateStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Valid => "valid",
            Self::Expiring => "expiring",
            Self::Expired => "expired",
            Self::Error => "error",
        }
    }

    #[allow(clippy::should_implement_trait)]
    pub fn from_str(value: &str) -> Self {
        match value {
            "valid" => Self::Valid,
            "expiring" => Self::Expiring,
            "expired" => Self::Expired,
            "error" => Self::Error,
            _ => Self::Pending,
        }
    }
}

/// Certificado tal como lo ve la UI (nunca incluye la clave privada).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Certificate {
    pub id: i64,
    pub name: String,
    pub source: CertificateSource,
    pub challenge: ChallengeKind,
    pub domains: Vec<String>,
    pub status: CertificateStatus,
    /// Expiración en segundos UNIX.
    pub expires_at: Option<i64>,
    pub last_error: Option<String>,
    pub auto_renew: bool,
    pub created_at: i64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CertificateInput {
    pub name: String,
    pub source: CertificateSource,
    pub challenge: ChallengeKind,
    pub domains: Vec<String>,
    /// Solo para `CertificateSource::AcmeCustom`.
    pub directory_url: Option<String>,
    pub auto_renew: bool,
}

/// Certificado subido a mano en formato PEM.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ManualCertificateInput {
    pub name: String,
    pub certificate_pem: String,
    pub private_key_pem: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ProxyHost {
    pub id: i64,
    pub domains: Vec<String>,
    pub upstream_scheme: String,
    pub upstream_host: String,
    pub upstream_port: u16,
    /// Verifica el certificado TLS del upstream. Desactívalo para apps con
    /// certificado autofirmado (Incus, paneles internos…).
    #[serde(default = "default_true")]
    pub upstream_tls_verify: bool,
    pub ssl_enabled: bool,
    /// Renueva/emite el certificado automáticamente cuando hace falta.
    pub ssl_auto: bool,
    pub certificate_id: Option<i64>,
    pub redirect_http: bool,
    pub hsts: bool,
    pub websocket: bool,
    pub enabled: bool,
    pub created_at: i64,
    /// Exige credenciales (basic auth) antes de reenviar al upstream.
    #[serde(default)]
    pub auth_enabled: bool,
    /// Usuarios con hash argon2id; nunca se guardan contraseñas en claro.
    #[serde(default)]
    pub auth_users: Vec<HostAuthUser>,
    /// Timeout de respuesta del upstream en segundos (0 = sin límite).
    #[serde(default)]
    pub upstream_timeout_secs: u32,
    /// Tamaño máximo del cuerpo de la petición en bytes (0 = sin límite).
    #[serde(default)]
    pub max_body_bytes: u64,
    /// IPs o rangos CIDR permitidos (vacío = todas).
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    /// Cabeceras extra añadidas a la respuesta.
    #[serde(default)]
    pub response_headers: Vec<HostHeader>,
    /// Lista de acceso reutilizable asignada (reemplaza la config inline).
    #[serde(default)]
    pub access_list_id: Option<i64>,
    /// Peticiones por segundo permitidas por IP de cliente (0 = sin límite).
    #[serde(default)]
    pub rate_limit_rps: u32,
    /// Ráfaga permitida; 0 se interpreta como igual a `rate_limit_rps`.
    #[serde(default)]
    pub rate_limit_burst: u32,
    /// Destinos adicionales del pool de balanceo (vacío = solo el principal).
    #[serde(default)]
    pub upstreams: Vec<UpstreamTarget>,
    /// Reglas por path (el prefijo más largo gana).
    #[serde(default)]
    pub path_rules: Vec<PathRule>,
    /// Exige certificado de cliente en el handshake TLS de este host.
    #[serde(default)]
    pub mtls_enabled: bool,
    /// Delega la autenticación en un servicio externo (forward-auth).
    #[serde(default)]
    pub forward_auth_enabled: bool,
    /// URL del servicio de auth (p. ej. http://authelia:9091/api/verify).
    #[serde(default)]
    pub forward_auth_url: String,
    /// Timeout de la subpetición en segundos (0 = 5 s).
    #[serde(default)]
    pub forward_auth_timeout_secs: u32,
}

/// Par nombre/valor de cabecera HTTP, validado al guardar.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct HostHeader {
    pub name: String,
    pub value: String,
}

/// Modo de aplicación de las reglas de IP/país de una lista de acceso.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AccessMode {
    /// Solo pasa lo que coincida con las reglas (allowlist).
    #[default]
    Allow,
    /// Se bloquea lo que coincida con las reglas (denylist).
    Deny,
}

impl AccessMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }

    // Parser tolerante usado por la UI (nunca falla); no sigue el contrato de FromStr.
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(value: &str) -> Self {
        match value {
            "deny" => Self::Deny,
            _ => Self::Allow,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Allow => "permitir solo coincidencias",
            Self::Deny => "bloquear coincidencias",
        }
    }
}

/// Lista de acceso reutilizable entre hosts: credenciales y/o IPs permitidas.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct AccessList {
    pub id: i64,
    pub name: String,
    pub users: Vec<HostAuthUser>,
    pub allowed_ips: Vec<String>,
    pub created_at: i64,
    /// Modo de las reglas de IP/país (allow o deny).
    #[serde(default)]
    pub ip_mode: AccessMode,
    /// Códigos ISO de país (p. ej. "VE") usados con las reglas de IP.
    #[serde(default)]
    pub countries: Vec<String>,
}

/// Alta/edición de una lista de acceso.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AccessListInput {
    pub name: String,
    /// `password: None` conserva el hash existente al editar.
    #[serde(default)]
    pub users: Vec<HostAuthUserInput>,
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub ip_mode: AccessMode,
    #[serde(default)]
    pub countries: Vec<String>,
}

/// Credencial de acceso a un proxy host (contraseña ya hasheada).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct HostAuthUser {
    pub username: String,
    pub password_hash: String,
}

/// Usuario tal como llega del formulario: la contraseña solo viaja hacia el
/// servidor, que la convierte en hash argon2id. `None` conserva el hash actual.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct HostAuthUserInput {
    pub username: String,
    pub password: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ProxyHostInput {
    pub domains: Vec<String>,
    pub upstream_scheme: String,
    pub upstream_host: String,
    pub upstream_port: u16,
    #[serde(default = "default_true")]
    pub upstream_tls_verify: bool,
    pub ssl_enabled: bool,
    pub ssl_auto: bool,
    pub certificate_id: Option<i64>,
    pub redirect_http: bool,
    pub hsts: bool,
    pub websocket: bool,
    pub enabled: bool,
    #[serde(default)]
    pub auth_enabled: bool,
    #[serde(default)]
    pub auth_users: Vec<HostAuthUserInput>,
    #[serde(default)]
    pub upstream_timeout_secs: u32,
    #[serde(default)]
    pub max_body_bytes: u64,
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    /// Líneas «Nombre: valor» que se añaden a la respuesta (se validan al guardar).
    #[serde(default)]
    pub response_headers: Vec<String>,
    #[serde(default)]
    pub access_list_id: Option<i64>,
    #[serde(default)]
    pub rate_limit_rps: u32,
    #[serde(default)]
    pub rate_limit_burst: u32,
    #[serde(default)]
    pub upstreams: Vec<UpstreamTarget>,
    #[serde(default)]
    pub path_rules: Vec<PathRule>,
    #[serde(default)]
    pub mtls_enabled: bool,
    #[serde(default)]
    pub forward_auth_enabled: bool,
    #[serde(default)]
    pub forward_auth_url: String,
    #[serde(default)]
    pub forward_auth_timeout_secs: u32,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct AcmeAccountView {
    pub directory_url: String,
    pub account_id: Option<String>,
    #[serde(default)]
    pub email: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AcmeContactUpdate {
    pub directory_url: String,
    pub email: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct SettingsView {
    pub acme_email: String,
    pub cloudflare_token_set: bool,
    pub extra_ips: Vec<String>,
    pub http_port: u16,
    pub https_port: u16,
    pub admin_port: u16,
    pub public_hostname: String,
    #[serde(default)]
    pub acme_accounts: Vec<AcmeAccountView>,
    /// Confiar en CF-Connecting-IP / CF-IPCountry si la conexión viene del edge de Cloudflare.
    #[serde(default)]
    pub trust_cloudflare: bool,
    /// Hay una CA de cliente configurada para mTLS (el PEM no se expone).
    #[serde(default)]
    pub client_ca_set: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct SettingsUpdate {
    pub acme_email: Option<String>,
    /// Si viene `Some`, reemplaza el token. Cadena vacía lo borra.
    pub cloudflare_token: Option<String>,
    pub extra_ips: Option<Vec<String>>,
    pub public_hostname: Option<String>,
    /// Email propio de una cuenta/directorio ACME (vacío lo borra).
    pub acme_contact: Option<AcmeContactUpdate>,
    /// Confiar en las cabeceras de Cloudflare (CF-Connecting-IP / CF-IPCountry).
    pub trust_cloudflare: Option<bool>,
    /// CA de cliente en PEM para mTLS. `Some("")` vuelve a la CA interna.
    pub client_ca_pem: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct CertSummary {
    pub subject: String,
    pub issuer: String,
    pub expires_at: Option<i64>,
    pub sans: Vec<String>,
}

/// Protocolo de una regla de proxy de bytes (streams).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum StreamProtocol {
    Tcp,
    Udp,
}

impl StreamProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }

    // Parser tolerante usado por la UI (nunca falla); no sigue el contrato de FromStr.
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(value: &str) -> Self {
        match value {
            "udp" => Self::Udp,
            _ => Self::Tcp,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }
}

/// Un destino concreto del pool de upstreams.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct UpstreamTarget {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    #[serde(default = "default_true")]
    pub tls_verify: bool,
    /// Peso relativo en el balanceo round-robin (mínimo 1).
    #[serde(default = "default_weight")]
    pub weight: u32,
}

fn default_weight() -> u32 {
    1
}

/// Regla de enrutado por path: el prefijo más largo gana.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct PathRule {
    /// Prefijo de ruta; debe empezar por "/".
    pub prefix: String,
    /// Quita el prefijo antes de reenviar al upstream.
    #[serde(default)]
    pub strip_prefix: bool,
    pub upstream: UpstreamTarget,
}

/// Página de error personalizada servida para los dominios indicados
/// (por ejemplo un "404 host" que actúa de comodín).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ErrorPage {
    pub id: i64,
    pub domains: Vec<String>,
    /// Código HTTP que se devuelve (400-599).
    pub status: u16,
    /// Cuerpo HTML que se sirve.
    pub html: String,
    pub created_at: i64,
}

/// Alta/edición de una página de error.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ErrorPageInput {
    pub domains: Vec<String>,
    pub status: u16,
    pub html: String,
}

/// Regla de proxy de bytes: escucha en un puerto y reenvía a un upstream.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct StreamRule {
    pub id: i64,
    pub name: String,
    pub protocol: StreamProtocol,
    pub listen_port: u16,
    pub upstream_host: String,
    pub upstream_port: u16,
    /// IPs o rangos CIDR permitidos (vacío = todas).
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    pub enabled: bool,
    pub created_at: i64,
}

/// Alta/edición de una regla de stream.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct StreamRuleInput {
    pub name: String,
    pub protocol: StreamProtocol,
    pub listen_port: u16,
    pub upstream_host: String,
    pub upstream_port: u16,
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    pub enabled: bool,
}

/// Consumo local de emisiones ACME para un conjunto exacto de dominios.
///
/// FerroProxy solo cuenta sus propias emisiones: la CA también cuenta las de
/// otros programas del mismo dominio, así que estos números son una cota
/// inferior del consumo real.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct AcmeUsage {
    /// Directorio ACME (producción, staging y CA personalizadas tienen cupos distintos).
    pub directory: String,
    /// Conjunto exacto de dominios, normalizado y ordenado.
    pub domains: Vec<String>,
    /// Emisiones locales de este conjunto dentro de la ventana.
    pub exact_count: u32,
    /// Dominio registrado aproximado al que pertenecen.
    pub registered_domain: String,
    /// Emisiones locales para ese dominio registrado dentro de la ventana.
    pub registered_count: u32,
}

/// Resumen del consumo ACME local con los límites aplicados.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct AcmeUsageView {
    /// Ventana móvil en segundos (7 días).
    pub window_secs: i64,
    pub exact_limit: u32,
    pub domain_limit: u32,
    /// Umbral a partir del cual se pide confirmación.
    pub exact_warn_at: u32,
    pub domain_warn_at: u32,
    pub sets: Vec<AcmeUsage>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct StatusView {
    pub version: String,
    pub proxy_hosts: usize,
    pub certificates: usize,
    pub certificates_expiring: usize,
    pub default_cert: Option<CertSummary>,
    pub ca_fingerprint: String,
    pub http_port: u16,
    pub https_port: u16,
    pub admin_port: u16,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PasswordChange {
    pub current_password: String,
    pub new_password: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SessionUser {
    pub username: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ApiError {
    pub error: String,
}

impl ApiError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            error: message.into(),
        }
    }
}

/// Normaliza un dominio: minúsculas, sin esquema, sin ruta y sin puerto.
///
/// Solo asigna una vez en el caso habitual (dominio ya en minúsculas) y dos
/// cuando hay que convertir a minúsculas. Antes asignaba en cada paso, lo que
/// era una fuente constante de asignaciones en la ruta caliente del proxy.
pub fn normalize_domain(raw: &str) -> String {
    let trimmed = raw.trim();
    let lowered: Cow<'_, str> = if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(trimmed.to_ascii_lowercase())
    } else {
        Cow::Borrowed(trimmed)
    };
    let raw_value = lowered.as_ref();

    let value = raw_value
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(raw_value);
    let value = value.split('/').next().unwrap_or("");

    // IPv6 entre corchetes: [::1]:8080
    if let Some(stripped) = value.strip_prefix('[') {
        if let Some(end) = stripped.find(']') {
            return format!("[{}]", &stripped[..end]);
        }
    }

    let value = if value.bytes().filter(|&b| b == b':').count() == 1 {
        value.split(':').next().unwrap_or("")
    } else {
        value
    };
    value.trim_end_matches('.').to_string()
}

/// Comparación sin asignar: exige que `pattern` y `host` ya estén normalizados.
pub fn domain_matches_normalized(pattern: &str, host: &str) -> bool {
    if pattern == host {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        return host
            .strip_suffix(suffix)
            .is_some_and(|prefix| prefix.ends_with('.') && prefix.len() > 1);
    }
    false
}

/// Semántica X.509: un SAN `*.example.com` cubre **un solo label**.
/// `domain_matches_normalized` es multi-nivel para enrutado, pero un certificado
/// con ese SAN no sirve para `a.b.example.com` y el navegador lo rechazaría.
pub fn wildcard_cert_matches(pattern: &str, host: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        return host
            .strip_suffix(suffix)
            .and_then(|prefix| prefix.strip_suffix('.'))
            .is_some_and(|label| !label.is_empty() && !label.contains('.'));
    }
    pattern == host
}

/// `true` si `pattern` (dominio exacto o comodín `*.example.com`) cubre `host`.
pub fn domain_matches(pattern: &str, host: &str) -> bool {
    let pattern = normalize_domain(pattern);
    let host = normalize_domain(host);
    domain_matches_normalized(&pattern, &host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_cert_matches_only_one_label() {
        assert!(wildcard_cert_matches("*.example.com", "app.example.com"));
        assert!(!wildcard_cert_matches("*.example.com", "a.b.example.com"));
        assert!(!wildcard_cert_matches("*.example.com", "example.com"));
        assert!(wildcard_cert_matches("app.example.com", "app.example.com"));
    }

    #[test]
    fn wildcard_matching() {
        assert!(domain_matches("*.example.com", "app.example.com"));
        assert!(domain_matches("*.example.com", "a.b.example.com"));
        assert!(!domain_matches("*.example.com", "example.com"));
        assert!(!domain_matches("*.example.com", "notexample.com"));
        assert!(domain_matches("Example.COM:8443", "example.com"));
        assert!(domain_matches(
            "https://app.example.com/x",
            "app.example.com"
        ));
    }
}
