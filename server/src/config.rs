use std::{
    env,
    net::SocketAddr,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use serde::Serialize;

#[derive(Clone, Debug)]
pub struct Config {
    pub data_dir: PathBuf,
    pub ui_dir: PathBuf,
    pub http_addr: SocketAddr,
    pub https_addr: SocketAddr,
    pub admin_addr: SocketAddr,
    /// Habilita el listener HTTP/3 (QUIC sobre UDP) en `https_addr`.
    pub http3: bool,
    /// Segundos para completar el handshake TLS (0 = sin límite).
    pub tls_handshake_secs: u64,
    /// Segundos para recibir las cabeceras HTTP (0 = sin límite).
    pub header_timeout_secs: u64,
    /// Segundos de inactividad tolerados en una conexión (0 = sin límite).
    pub body_idle_timeout_secs: u64,
    /// Conexiones simultáneas máximas (0 = sin límite).
    pub max_connections: usize,
    /// Conexiones simultáneas máximas por IP (0 = sin límite).
    pub max_connections_per_ip: usize,
    /// Segundos máximos para completar la primera petición de una conexión (0 = sin límite).
    pub first_request_secs: u64,
    /// Tamaño máximo de la lista de cabeceras HTTP/2 en bytes (0 = default de hyper).
    pub max_header_bytes: u32,
    /// Intervalo de keepalive de HTTP/2 en segundos (0 = desactivado).
    pub h2_keepalive_secs: u64,
    /// Timeout de respuesta al keepalive de HTTP/2 en segundos.
    pub h2_keepalive_timeout_secs: u64,
    /// Tope del cuerpo que HTTP/3 bufferiza antes de reenviar (bytes).
    pub http3_max_body_bytes: usize,
    pub admin_user: String,
    pub admin_password: Option<String>,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        Ok(Self {
            data_dir: path_var("PM_DATA_DIR", "data"),
            ui_dir: path_var("PM_UI_DIR", "ui/dist"),
            http_addr: addr_var("PM_HTTP_ADDR", "0.0.0.0:80")?,
            https_addr: addr_var("PM_HTTPS_ADDR", "0.0.0.0:443")?,
            admin_addr: addr_var("PM_ADMIN_ADDR", "0.0.0.0:81")?,
            http3: bool_var("PM_HTTP3", false),
            tls_handshake_secs: num_var("PM_TLS_HANDSHAKE_SECS", 10),
            header_timeout_secs: num_var("PM_HEADER_TIMEOUT_SECS", 15),
            body_idle_timeout_secs: num_var("PM_BODY_IDLE_TIMEOUT_SECS", 60),
            max_connections: num_var("PM_MAX_CONNECTIONS", 4096),
            max_connections_per_ip: num_var("PM_MAX_CONNECTIONS_PER_IP", 128),
            first_request_secs: num_var("PM_FIRST_REQUEST_SECS", 60),
            max_header_bytes: num_var("PM_MAX_HEADER_BYTES", 32_768),
            h2_keepalive_secs: num_var("PM_H2_KEEPALIVE_SECS", 30),
            h2_keepalive_timeout_secs: num_var("PM_H2_KEEPALIVE_TIMEOUT_SECS", 10),
            http3_max_body_bytes: num_var("PM_HTTP3_MAX_BODY_BYTES", 8 * 1024 * 1024),
            admin_user: env::var("PM_ADMIN_USER").unwrap_or_else(|_| "admin".into()),
            admin_password: env::var("PM_ADMIN_PASSWORD").ok().filter(|v| !v.is_empty()),
        })
    }

    pub fn certs_dir(&self) -> PathBuf {
        self.data_dir.join("certs")
    }

    pub fn cert_dir(&self, id: i64) -> PathBuf {
        self.certs_dir().join(id.to_string())
    }

    pub fn ca_dir(&self) -> PathBuf {
        self.data_dir.join("ca")
    }

    pub fn state_file(&self) -> PathBuf {
        self.data_dir.join("state.json")
    }

    /// Ruta de los ficheros PEM de un certificado gestionado.
    pub fn cert_files(&self, id: i64) -> (PathBuf, PathBuf) {
        let dir = self.cert_dir(id);
        (dir.join("cert.pem"), dir.join("key.pem"))
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        std::fs::create_dir_all(&self.data_dir)
            .with_context(|| format!("no se pudo crear {}", self.data_dir.display()))?;
        std::fs::create_dir_all(self.certs_dir())?;
        std::fs::create_dir_all(self.ca_dir())?;
        Ok(())
    }
}

fn path_var(name: &str, default: &str) -> PathBuf {
    env::var_os(name)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(default))
}

fn addr_var(name: &str, default: &str) -> Result<SocketAddr> {
    let raw = env::var(name).unwrap_or_else(|_| default.to_string());
    raw.parse()
        .with_context(|| format!("{name} inválido: {raw} (formato esperado ip:puerto)"))
}

/// Booleanos por entorno: `1`, `true`, `yes` u `on` (sin distinguir mayúsculas).
fn bool_var(name: &str, default: bool) -> bool {
    env::var(name)
        .map(|raw| {
            matches!(
                raw.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(default)
}

/// Números por entorno; si falta o no parsea, se usa el valor por defecto.
fn num_var<T: std::str::FromStr>(name: &str, default: T) -> T {
    env::var(name)
        .ok()
        .and_then(|raw| raw.trim().parse().ok())
        .unwrap_or(default)
}

/// Escribe un fichero con permisos restrictivos (0600 en Unix).
pub fn write_private(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, contents)?;
    set_private(path);
    Ok(())
}

/// Serializa directamente al fichero con un buffer pequeño, sin construir un
/// `Vec` con todo el estado en memoria. Mantiene el modo 0600 en Unix.
pub fn write_private_json<T: Serialize>(path: &Path, value: &T) -> std::io::Result<()> {
    use std::io::{BufWriter, Write};

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file = std::fs::File::create(path)?;
    set_private(path);
    {
        let mut writer = BufWriter::with_capacity(16 * 1024, file);
        serde_json::to_writer_pretty(&mut writer, value)
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
        writer.flush()?;
    } // el BufWriter se suelta antes de que el llamador haga `rename`
    Ok(())
}

fn set_private(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}
