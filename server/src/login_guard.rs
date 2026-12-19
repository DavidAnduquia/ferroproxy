//! Límite de intentos fallidos de login, en memoria y con memoria acotada.
//!
//! No añade dependencias: una entrada por (IP, usuario), podadas cuando el
//! mapa crece. Mientras la entrada está bloqueada el handler devuelve 429 sin
//! llamar a Argon2, así que tampoco se reservan los ~19 MiB del hash.

use std::{collections::HashMap, sync::Mutex};

const MAX_FAILURES: u8 = 3;
const LOCKOUT_SECS: i64 = 60;
const MAX_ENTRIES: usize = 512;

#[derive(Default)]
struct Entry {
    failures: u8,
    locked_until: i64,
    last_seen: i64,
}

#[derive(Default)]
pub struct LoginGuard {
    inner: Mutex<HashMap<String, Entry>>,
}

impl LoginGuard {
    pub fn new() -> Self {
        Self::default()
    }

    /// Segundos de bloqueo restantes, o `None` si se puede intentar.
    pub fn check(&self, key: &str, now: i64) -> Option<i64> {
        let mut map = self.inner.lock().expect("rate limit envenenado");
        let remaining = map
            .get(key)
            .filter(|entry| entry.locked_until > now)
            .map(|entry| entry.locked_until - now);
        self.prune(&mut map, now);
        remaining
    }

    /// Registra un fallo. Al tercero, bloquea durante `LOCKOUT_SECS` y
    /// reinicia el contador para que, tras el bloqueo, haya otros 3 intentos.
    pub fn note_failure(&self, key: &str, now: i64) {
        let mut map = self.inner.lock().expect("rate limit envenenado");
        {
            let entry = map.entry(key.to_string()).or_default();
            entry.last_seen = now;
            if entry.locked_until > now {
                return;
            }
            entry.failures += 1;
            if entry.failures >= MAX_FAILURES {
                entry.failures = 0;
                entry.locked_until = now + LOCKOUT_SECS;
            }
        }
        self.prune(&mut map, now);
    }

    /// Un login correcto limpia el historial de esa clave.
    pub fn clear(&self, key: &str) {
        self.inner
            .lock()
            .expect("rate limit envenenado")
            .remove(key);
    }

    /// Solo se poda cuando el mapa crece: coste cero en el día a día.
    fn prune(&self, map: &mut HashMap<String, Entry>, now: i64) {
        if map.len() <= MAX_ENTRIES {
            return;
        }
        map.retain(|_, entry| entry.locked_until > now || now - entry.last_seen < 3600);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bloquea_tras_tres_fallos() {
        let guard = LoginGuard::new();
        assert_eq!(guard.check("ip|admin", 0), None);
        guard.note_failure("ip|admin", 0);
        guard.note_failure("ip|admin", 1);
        assert_eq!(guard.check("ip|admin", 2), None);
        guard.note_failure("ip|admin", 2);
        assert_eq!(guard.check("ip|admin", 2), Some(LOCKOUT_SECS));
        assert_eq!(guard.check("ip|admin", 30), Some(32));
    }

    #[test]
    fn se_libera_tras_el_bloqueo() {
        let guard = LoginGuard::new();
        for t in 0..3 {
            guard.note_failure("ip|admin", t);
        }
        assert_eq!(guard.check("ip|admin", LOCKOUT_SECS + 2), None);
    }

    #[test]
    fn un_login_correcto_limpia_el_contador() {
        let guard = LoginGuard::new();
        guard.note_failure("ip|admin", 0);
        guard.note_failure("ip|admin", 1);
        guard.clear("ip|admin");
        guard.note_failure("ip|admin", 2);
        assert_eq!(guard.check("ip|admin", 2), None);
    }

    #[test]
    fn las_claves_no_se_mezclan() {
        let guard = LoginGuard::new();
        for t in 0..3 {
            guard.note_failure("ip|admin", t);
        }
        assert_eq!(guard.check("otra-ip|admin", 3), None);
    }
}
