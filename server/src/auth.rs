use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use argon2::{password_hash::SaltString, Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use axum::{
    extract::FromRequestParts,
    http::{header::COOKIE, request::Parts, HeaderMap, StatusCode},
    Json,
};
use shared::ApiError;

use crate::{state::AppState, util};

pub const COOKIE_NAME: &str = "pm_session";
const SESSION_TTL: i64 = 7 * 86_400;

pub fn hash_password(password: &str) -> anyhow::Result<String> {
    let salt_bytes = util::random_bytes(16);
    let salt =
        SaltString::encode_b64(&salt_bytes).map_err(|e| anyhow::anyhow!("sal inválida: {e}"))?;
    let result = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| anyhow::anyhow!("no se pudo hashear la contraseña: {e}"));
    // argon2id reserva ~19 MiB de trabajo: se devuelven al SO al terminar.
    crate::alloc::trim();
    result
}

pub fn verify_password(hash: &str, password: &str) -> bool {
    let ok = PasswordHash::new(hash).ok().is_some_and(|parsed| {
        Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok()
    });
    crate::alloc::trim();
    ok
}

struct SessionEntry {
    /// `Arc` para que validar una sesión no copie el nombre de usuario en cada
    /// petición autenticada del panel.
    username: Arc<str>,
    expires_at: i64,
}

pub struct Sessions {
    inner: Mutex<HashMap<String, SessionEntry>>,
}

impl Sessions {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
        }
    }

    pub fn create(&self, username: &str) -> String {
        let token = util::random_token(32);
        let now = util::now();
        let mut map = self.inner.lock().expect("sesiones envenenadas");
        map.retain(|_, entry| entry.expires_at > now);
        map.insert(
            token.clone(),
            SessionEntry {
                username: Arc::from(username),
                expires_at: now + SESSION_TTL,
            },
        );
        token
    }

    pub fn validate(&self, token: &str) -> Option<Arc<str>> {
        let now = util::now();
        let mut map = self.inner.lock().expect("sesiones envenenadas");
        // Si la sesión caducó, se elimina aquí mismo: antes solo se filtraba
        // y las entradas vencidas seguían ocupando memoria hasta un nuevo login.
        if map.get(token).is_some_and(|entry| entry.expires_at <= now) {
            map.remove(token);
            return None;
        }
        map.get(token).map(|entry| entry.username.clone())
    }

    pub fn remove(&self, token: &str) {
        self.inner
            .lock()
            .expect("sesiones envenenadas")
            .remove(token);
    }

    /// Cierra todas las sesiones del usuario salvo, opcionalmente, `keep`.
    pub fn invalidate_user(&self, username: &str, keep: Option<&str>) {
        let mut map = self.inner.lock().expect("sesiones envenenadas");
        map.retain(|token, entry| {
            entry.username.as_ref() != username || Some(token.as_str()) == keep
        });
    }
}

impl Default for Sessions {
    fn default() -> Self {
        Self::new()
    }
}

pub fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers.get_all(COOKIE).iter().find_map(|value| {
        let raw = value.to_str().ok()?;
        raw.split(';').find_map(|pair| {
            let (key, value) = pair.trim().split_once('=')?;
            (key == name).then(|| value.to_string())
        })
    })
}

pub fn session_cookie(token: &str) -> String {
    format!("{COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_TTL}")
}

pub fn clear_cookie() -> String {
    format!("{COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0")
}

/// Decodifica base64 estándar (con o sin relleno `=`). No acepta caracteres
/// fuera del alfabeto: una cabecera malformada simplemente no autentica.
fn base64_decode(input: &str) -> Option<Vec<u8>> {
    fn value(byte: u8) -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some((byte - b'A') as u32),
            b'a'..=b'z' => Some((byte - b'a' + 26) as u32),
            b'0'..=b'9' => Some((byte - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }

    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for byte in input.bytes() {
        if byte == b'=' {
            break;
        }
        buffer = (buffer << 6) | value(byte)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    Some(out)
}

/// Extrae usuario y contraseña de `Authorization: Basic ...`.
pub fn basic_credentials(header: &str) -> Option<(String, String)> {
    let encoded = header
        .strip_prefix("Basic ")
        .or_else(|| header.strip_prefix("basic "))?;
    let decoded = base64_decode(encoded.trim())?;
    let text = String::from_utf8(decoded).ok()?;
    let (username, password) = text.split_once(':')?;
    Some((username.to_string(), password.to_string()))
}

/// Verifica credenciales contra los usuarios de un host.
///
/// Recorre todos los hashes aunque el usuario no exista, para no revelar por
/// tiempo de respuesta qué nombres están dados de alta.
pub fn verify_host_credentials(
    users: &[shared::HostAuthUser],
    username: &str,
    password: &str,
) -> bool {
    let mut ok = false;
    for user in users {
        let matches = verify_password(&user.password_hash, password);
        ok |= matches && user.username == username;
    }
    ok
}

/// Extractor que exige una sesión válida.
pub struct AuthUser(pub Arc<str>);

fn unauthorized() -> (StatusCode, Json<ApiError>) {
    (
        StatusCode::UNAUTHORIZED,
        Json(ApiError::new("sesión requerida")),
    )
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = (StatusCode, Json<ApiError>);

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = cookie_value(&parts.headers, COOKIE_NAME).ok_or_else(unauthorized)?;
        let username = state.sessions.validate(&token).ok_or_else(unauthorized)?;
        Ok(AuthUser(username))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shared::HostAuthUser;

    #[test]
    fn base64_estandar_con_y_sin_relleno() {
        assert_eq!(base64_decode("dXNlcjpwYXNz"), Some(b"user:pass".to_vec()));
        assert_eq!(base64_decode("dXNlcjpwYXNz"), Some(b"user:pass".to_vec()));
        // Caracteres fuera del alfabeto: no autentica en vez de adivinar.
        assert_eq!(base64_decode("no-válido!"), None);
    }

    #[test]
    fn credenciales_basic() {
        assert_eq!(
            basic_credentials("Basic dXNlcjpwYXNz"),
            Some(("user".to_string(), "pass".to_string()))
        );
        assert_eq!(basic_credentials("Bearer abc"), None);
        assert_eq!(basic_credentials("Basic"), None);
    }

    #[test]
    fn verifica_solo_el_usuario_correcto() {
        let users = vec![HostAuthUser {
            username: "ana".into(),
            password_hash: hash_password("secreta").unwrap(),
        }];
        assert!(verify_host_credentials(&users, "ana", "secreta"));
        assert!(!verify_host_credentials(&users, "ana", "otra"));
        assert!(!verify_host_credentials(&users, "luis", "secreta"));
    }
}
