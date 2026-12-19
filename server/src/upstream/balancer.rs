//! Pool de upstreams con balanceo round-robin ponderado y salud pasiva.
//!
//! Sin locks en el camino caliente: un cursor atómico reparte turnos y cada
//! destino lleva su propio estado de salud en atómicos.

use std::sync::{
    atomic::{AtomicI64, AtomicUsize, Ordering},
    Arc,
};

use shared::UpstreamTarget;

/// Fallos consecutivos antes de marcar un destino como caído.
const FAIL_THRESHOLD: usize = 3;
/// Tiempo que un destino caído se salta antes de reintentarlo.
const DOWN_SECS: i64 = 60;

pub struct Target {
    pub upstream: UpstreamTarget,
    /// `host:puerto` listo para la URL (IPv6 entre corchetes).
    authority: String,
    /// Hasta qué epoch está caído (0 = sano).
    down_until: AtomicI64,
    failures: AtomicUsize,
}

impl Target {
    pub fn authority(&self) -> &str {
        &self.authority
    }

    pub fn scheme(&self) -> &str {
        &self.upstream.scheme
    }

    pub fn tls_verify(&self) -> bool {
        self.upstream.tls_verify
    }
}

pub struct UpstreamPool {
    targets: Vec<Arc<Target>>,
    total_weight: usize,
    cursor: AtomicUsize,
}

impl UpstreamPool {
    pub fn new(upstreams: Vec<UpstreamTarget>) -> Self {
        let targets: Vec<Arc<Target>> = upstreams
            .into_iter()
            .map(|upstream| {
                let authority = super::authority(&upstream.host, upstream.port);
                Arc::new(Target {
                    upstream,
                    authority,
                    down_until: AtomicI64::new(0),
                    failures: AtomicUsize::new(0),
                })
            })
            .collect();
        let total_weight = targets
            .iter()
            .map(|target| target.upstream.weight.max(1) as usize)
            .sum();
        Self {
            targets,
            total_weight,
            cursor: AtomicUsize::new(0),
        }
    }

    /// Elige un destino sano por round-robin ponderado.
    /// `None` si no hay destinos o todos están caídos.
    pub fn pick(&self, now: i64) -> Option<Arc<Target>> {
        if self.total_weight == 0 {
            return None;
        }
        let start = self.cursor.fetch_add(1, Ordering::Relaxed) % self.total_weight;
        for offset in 0..self.total_weight {
            let slot = (start + offset) % self.total_weight;
            if let Some(target) = self.slot_target(slot) {
                if target.down_until.load(Ordering::Relaxed) <= now {
                    return Some(target);
                }
            }
        }
        None
    }

    fn slot_target(&self, slot: usize) -> Option<Arc<Target>> {
        let mut acc = 0usize;
        for target in &self.targets {
            acc += target.upstream.weight.max(1) as usize;
            if slot < acc {
                return Some(target.clone());
            }
        }
        None
    }

    pub fn report_failure(&self, target: &Target, now: i64) {
        if target.failures.fetch_add(1, Ordering::Relaxed) + 1 >= FAIL_THRESHOLD {
            target.down_until.store(now + DOWN_SECS, Ordering::Relaxed);
        }
    }

    pub fn report_success(&self, target: &Target) {
        target.failures.store(0, Ordering::Relaxed);
        target.down_until.store(0, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(host: &str, port: u16, weight: u32) -> UpstreamTarget {
        UpstreamTarget {
            scheme: "http".into(),
            host: host.into(),
            port,
            tls_verify: true,
            weight,
        }
    }

    fn authorities(pool: &UpstreamPool, now: i64, n: usize) -> Vec<String> {
        (0..n)
            .map(|_| pool.pick(now).expect("destino").authority().to_string())
            .collect()
    }

    #[test]
    fn reparte_round_robin() {
        let pool = UpstreamPool::new(vec![target("a.test", 1, 1), target("b.test", 2, 1)]);
        assert_eq!(
            authorities(&pool, 0, 4),
            vec!["a.test:1", "b.test:2", "a.test:1", "b.test:2"]
        );
    }

    #[test]
    fn respeta_los_pesos() {
        let pool = UpstreamPool::new(vec![target("a.test", 1, 2), target("b.test", 2, 1)]);
        assert_eq!(
            authorities(&pool, 0, 6),
            vec!["a.test:1", "a.test:1", "b.test:2", "a.test:1", "a.test:1", "b.test:2"]
        );
    }

    #[test]
    fn salta_destinos_caidos_y_se_recupera() {
        let pool = UpstreamPool::new(vec![target("a.test", 1, 1), target("b.test", 2, 1)]);
        let a = pool.pick(0).expect("a");
        assert_eq!(a.authority(), "a.test:1");
        for _ in 0..FAIL_THRESHOLD {
            pool.report_failure(&a, 100);
        }
        // A está caído: solo devuelve B.
        for _ in 0..4 {
            assert_eq!(pool.pick(100).expect("b").authority(), "b.test:2");
        }
        // Pasado el tiempo de castigo, A vuelve.
        let after = 100 + DOWN_SECS + 1;
        let seen: Vec<String> = (0..4)
            .map(|_| pool.pick(after).expect("destino").authority().to_string())
            .collect();
        assert!(seen.contains(&"a.test:1".to_string()), "{seen:?}");
    }

    #[test]
    fn sin_destinos_sanos_devuelve_none() {
        let pool = UpstreamPool::new(vec![target("a.test", 1, 1)]);
        let a = pool.pick(0).expect("a");
        for _ in 0..FAIL_THRESHOLD {
            pool.report_failure(&a, 0);
        }
        assert!(pool.pick(1).is_none());
        // Un éxito lo devuelve al servicio.
        pool.report_success(&a);
        assert!(pool.pick(1).is_some());
    }

    #[test]
    fn pool_vacio_no_elige() {
        let pool = UpstreamPool::new(Vec::new());
        assert!(pool.pick(0).is_none());
    }
}
