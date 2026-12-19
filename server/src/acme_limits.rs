//! Salvaguarda local contra los rate limits de las CA ACME.
//!
//! La CA impone los límites reales y cuenta *todas* las emisiones del dominio,
//! incluidas las de otros programas. FerroProxy solo puede contar las que emite
//! él mismo, así que este registro es una cota inferior: si aquí se alcanza el
//! tope, la CA también lo habrá alcanzado; si aquí no, la CA podría estar peor
//! por emisiones ajenas.
//!
//! Nunca modifica certificados existentes: solo decide si vale la pena enviar
//! una nueva solicitud. Los cupos se cuentan por directorio ACME, porque
//! producción y staging son límites distintos.

use serde::{Deserialize, Serialize};
use shared::{AcmeUsage, AcmeUsageView};

/// Ventana móvil de los límites de Let's Encrypt: 7 días.
pub const WINDOW_SECS: i64 = 7 * 86_400;
/// Máximo de certificados para un mismo conjunto exacto de dominios.
pub const EXACT_LIMIT: u32 = 5;
/// Máximo de certificados por dominio registrado.
pub const DOMAIN_LIMIT: u32 = 50;
/// Desde aquí la UI/API piden confirmación explícita.
pub const EXACT_WARN_AT: u32 = 4;
/// Desde aquí la UI/API piden confirmación explícita.
pub const DOMAIN_WARN_AT: u32 = 45;

/// Una emisión ACME exitosa registrada por esta instalación.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AcmeIssuance {
    /// Segundos UNIX de la emisión.
    pub at: i64,
    /// URL del directorio ACME (distingue producción, staging y CA personalizadas).
    #[serde(default)]
    pub directory: String,
    /// Dominios exactos del certificado.
    pub domains: Vec<String>,
}

/// Normaliza un conjunto exacto de dominios: minúsculas, sin espacios ni
/// duplicados y ordenado, para comparar emisiones equivalentes.
pub fn normalize_set(domains: &[String]) -> Vec<String> {
    let mut set: Vec<String> = domains
        .iter()
        .map(|domain| shared::normalize_domain(domain))
        .filter(|domain| !domain.is_empty())
        .collect();
    set.sort();
    set.dedup();
    set
}

/// Dominio registrado aproximado (`incus.eidosframe.com` → `eidosframe.com`).
///
/// Heurística de las dos últimas etiquetas: no reconoce sufijos compuestos
/// (p. ej. `.com.ar` o `.co.uk`), donde agruparía de más. Sirve como aviso,
/// no como contabilidad exacta de la CA.
pub fn registered_domain(domain: &str) -> String {
    let domain = shared::normalize_domain(domain);
    let labels: Vec<&str> = domain
        .split('.')
        .filter(|label| !label.is_empty())
        .collect();
    match labels.len() {
        0 | 1 => domain,
        n => labels[n - 2..].join("."),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Por debajo del umbral de aviso.
    Allowed,
    /// Cerca del límite: la API pide confirmación explícita.
    Warn,
    /// En o por encima del límite: no se envía la solicitud.
    Blocked,
}

fn verdict_for_exact(count: u32) -> Verdict {
    if count >= EXACT_LIMIT {
        Verdict::Blocked
    } else if count >= EXACT_WARN_AT {
        Verdict::Warn
    } else {
        Verdict::Allowed
    }
}

fn verdict_for_domain(count: u32) -> Verdict {
    if count >= DOMAIN_LIMIT {
        Verdict::Blocked
    } else if count >= DOMAIN_WARN_AT {
        Verdict::Warn
    } else {
        Verdict::Allowed
    }
}

fn combine(exact: Verdict, registered: Verdict) -> Verdict {
    match (exact, registered) {
        (Verdict::Blocked, _) | (_, Verdict::Blocked) => Verdict::Blocked,
        (Verdict::Warn, _) | (_, Verdict::Warn) => Verdict::Warn,
        _ => Verdict::Allowed,
    }
}

/// Evalúa un conjunto de dominios contra el historial de una CA concreta.
pub fn check(
    domains: &[String],
    directory: &str,
    history: &[AcmeIssuance],
    now: i64,
) -> (Verdict, AcmeUsage) {
    let set = normalize_set(domains);
    let start = now - WINDOW_SECS;
    let recent: Vec<&AcmeIssuance> = history
        .iter()
        .filter(|entry| entry.at > start && entry.directory == directory)
        .collect();

    let exact_count = recent
        .iter()
        .filter(|entry| normalize_set(&entry.domains) == set)
        .count() as u32;
    let registered = registered_domain(set.first().map(String::as_str).unwrap_or(""));
    let registered_count = recent
        .iter()
        .filter(|entry| {
            entry
                .domains
                .iter()
                .any(|domain| registered_domain(domain) == registered)
        })
        .count() as u32;

    let verdict = combine(
        verdict_for_exact(exact_count),
        verdict_for_domain(registered_count),
    );

    (
        verdict,
        AcmeUsage {
            directory: directory.to_string(),
            domains: set,
            exact_count,
            registered_domain: registered,
            registered_count,
        },
    )
}

/// Vista para la UI: consumo por cada conjunto exacto y CA de la ventana.
pub fn usage_view(history: &[AcmeIssuance], now: i64) -> AcmeUsageView {
    let start = now - WINDOW_SECS;
    let mut keys: Vec<(String, Vec<String>)> = Vec::new();
    for entry in history.iter().filter(|entry| entry.at > start) {
        let set = normalize_set(&entry.domains);
        if set.is_empty() {
            continue;
        }
        let key = (entry.directory.clone(), set);
        if !keys.contains(&key) {
            keys.push(key);
        }
    }
    keys.sort();

    AcmeUsageView {
        window_secs: WINDOW_SECS,
        exact_limit: EXACT_LIMIT,
        domain_limit: DOMAIN_LIMIT,
        exact_warn_at: EXACT_WARN_AT,
        domain_warn_at: DOMAIN_WARN_AT,
        sets: keys
            .into_iter()
            .map(|(directory, set)| check(&set, &directory, history, now).1)
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIR: &str = "https://acme-v02.api.letsencrypt.org/directory";
    const DAY: i64 = 86_400;

    fn issuance(at: i64, domains: &[&str]) -> AcmeIssuance {
        AcmeIssuance {
            at,
            directory: DIR.to_string(),
            domains: domains.iter().map(|d| d.to_string()).collect(),
        }
    }

    fn domains(values: &[&str]) -> Vec<String> {
        values.iter().map(|d| d.to_string()).collect()
    }

    #[test]
    fn normalize_set_ordena_y_deduplica() {
        let set = normalize_set(&domains(&[
            "WWW.Example.com",
            "example.com",
            "example.com ",
        ]));
        assert_eq!(set, vec!["example.com", "www.example.com"]);
    }

    #[test]
    fn registered_domain_usa_las_dos_ultimas_etiquetas() {
        assert_eq!(registered_domain("incus.eidosframe.com"), "eidosframe.com");
        assert_eq!(registered_domain("eidosframe.com"), "eidosframe.com");
        assert_eq!(registered_domain("127.0.0.1"), "0.1");
        // Limitación documentada: los sufijos compuestos se agrupan de más.
        assert_eq!(registered_domain("app.example.com.ar"), "com.ar");
    }

    #[test]
    fn umbrales_de_duplicados() {
        let now = 1_000 * DAY;
        let base = now - DAY;
        for (count, expected) in [
            (3u32, Verdict::Allowed),
            (4, Verdict::Warn),
            (5, Verdict::Blocked),
        ] {
            let history: Vec<AcmeIssuance> = (0..count)
                .map(|_| issuance(base, &["incus.eidosframe.com"]))
                .collect();
            let (verdict, usage) = check(&domains(&["incus.eidosframe.com"]), DIR, &history, now);
            assert_eq!(verdict, expected, "con {count} emisiones");
            assert_eq!(usage.exact_count, count);
        }
    }

    #[test]
    fn umbrales_por_dominio_registrado() {
        let now = 1_000 * DAY;
        let base = now - DAY;
        // 45 emisiones repartidas en subdominios distintos (cada conjunto es único).
        let history: Vec<AcmeIssuance> = (0..45)
            .map(|i| {
                issuance(
                    base,
                    &[Box::leak(format!("s{i}.eidosframe.com").into_boxed_str())],
                )
            })
            .collect();
        let (verdict, usage) = check(&domains(&["nuevo.eidosframe.com"]), DIR, &history, now);
        assert_eq!(verdict, Verdict::Warn);
        assert_eq!(usage.registered_count, 45);
        assert_eq!(usage.exact_count, 0);
    }

    #[test]
    fn ventana_de_siete_dias_y_separacion_por_ca() {
        let now = 1_000 * DAY;
        let history = vec![
            // Fuera de la ventana: no cuenta.
            issuance(now - 8 * DAY, &["incus.eidosframe.com"]),
            // Otra CA: no cuenta para producción.
            AcmeIssuance {
                at: now - DAY,
                directory: "https://acme-staging-v02.api.letsencrypt.org/directory".into(),
                domains: domains(&["incus.eidosframe.com"]),
            },
            issuance(now - DAY, &["incus.eidosframe.com"]),
        ];
        let (verdict, usage) = check(&domains(&["incus.eidosframe.com"]), DIR, &history, now);
        assert_eq!(verdict, Verdict::Allowed);
        assert_eq!(usage.exact_count, 1);
    }

    #[test]
    fn usage_view_agrupa_por_conjunto() {
        let now = 1_000 * DAY;
        let history = vec![
            issuance(now - DAY, &["incus.eidosframe.com"]),
            issuance(now - DAY, &["incus.eidosframe.com"]),
            issuance(now - DAY, &["otro.eidosframe.com"]),
        ];
        let view = usage_view(&history, now);
        assert_eq!(view.sets.len(), 2);
        let incus = view
            .sets
            .iter()
            .find(|set| set.domains == domains(&["incus.eidosframe.com"]))
            .expect("conjunto incus");
        assert_eq!(incus.exact_count, 2);
        assert_eq!(incus.registered_count, 3);
    }
}
