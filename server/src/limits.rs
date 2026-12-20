//! Protección de recursos frente a agotamiento por conexiones.
//!
//! - `ConnectionLimits`: tope global y por IP con permiso RAII.
//! - `IdleTimeoutIo`: corta una conexión si pasa demasiado tiempo sin bytes.
//!
//! Ambas estructuras están acotadas: el mapa de IPs nunca supera el número de
//! conexiones vivas (que ya está limitado), y las entradas se eliminan al
//! liberar el permiso.

use std::{
    collections::HashMap,
    future::Future,
    io,
    net::IpAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{Instant, Sleep},
};

#[derive(Clone)]
pub struct ConnectionLimits(Arc<LimitsInner>);

struct LimitsInner {
    global: Option<Arc<Semaphore>>,
    per_ip_max: usize,
    per_ip: Mutex<HashMap<IpAddr, usize>>,
    counts: std::sync::atomic::AtomicUsize,
}

/// Permiso RAII: libera su cupo al soltarse (incluso si la tarea panica).
pub struct ConnectionPermit {
    limits: ConnectionLimits,
    ip: IpAddr,
    global: Option<OwnedSemaphorePermit>,
}

impl ConnectionLimits {
    /// `max_total` y `per_ip` con `0` significan "sin límite".
    pub fn new(max_total: usize, per_ip: usize) -> Self {
        Self(Arc::new(LimitsInner {
            global: (max_total > 0).then(|| Arc::new(Semaphore::new(max_total))),
            per_ip_max: per_ip,
            per_ip: Mutex::new(HashMap::new()),
            counts: std::sync::atomic::AtomicUsize::new(0),
        }))
    }

    /// Reserva una conexión para `ip`. `None` si se superó algún tope: el
    /// llamador debe cerrar la conexión sin gastar más recursos.
    pub fn try_acquire(&self, ip: IpAddr) -> Option<ConnectionPermit> {
        let inner = &self.0;

        if inner.per_ip_max > 0 {
            let mut map = inner.per_ip.lock().expect("límites envenenados");
            let count = map.entry(ip).or_insert(0);
            if *count >= inner.per_ip_max {
                return None;
            }
            *count += 1;
        }

        let global = match &inner.global {
            Some(semaphore) => match semaphore.clone().try_acquire_owned() {
                Ok(permit) => Some(permit),
                Err(_) => {
                    // Revierte el cupo por IP para no dejar contadores sueltos.
                    if inner.per_ip_max > 0 {
                        let mut map = inner.per_ip.lock().expect("límites envenenados");
                        if let Some(count) = map.get_mut(&ip) {
                            *count -= 1;
                            if *count == 0 {
                                map.remove(&ip);
                            }
                        }
                    }
                    return None;
                }
            },
            None => None,
        };

        inner
            .counts
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Some(ConnectionPermit {
            limits: self.clone(),
            ip,
            global,
        })
    }

    /// Conexiones vivas (útil para métricas y tests).
    pub fn active(&self) -> usize {
        self.0.counts.load(std::sync::atomic::Ordering::Relaxed)
    }
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        let inner = &self.limits.0;
        if let Some(permit) = self.global.take() {
            drop(permit);
        }
        if inner.per_ip_max > 0 {
            let mut map = inner.per_ip.lock().expect("límites envenenados");
            if let Some(count) = map.get_mut(&self.ip) {
                *count -= 1;
                if *count == 0 {
                    map.remove(&self.ip);
                }
            }
        }
        inner
            .counts
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// IO que corta la conexión si pasan `idle` sin leer ni escribir.
///
/// Además, si se indica `first_request`, la conexión debe completar su primera
/// petición (marcada con `progress()`) antes de ese plazo: así un goteo lento de
/// cabeceras no puede mantenerla viva indefinidamente enviando bytes.
pub struct IdleTimeoutIo<T> {
    inner: T,
    idle: Option<Duration>,
    first_request: Option<Instant>,
    progress: RequestProgress,
    timer: Pin<Box<Sleep>>,
}

/// Marca compartida de "ya se atendió la primera petición".
#[derive(Clone, Default)]
pub struct RequestProgress(Arc<std::sync::atomic::AtomicBool>);

impl RequestProgress {
    pub fn mark_served(&self) {
        self.0.store(true, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn is_served(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::Relaxed)
    }
}

impl<T> IdleTimeoutIo<T> {
    pub fn new(inner: T, idle: Option<Duration>, first_request: Option<Duration>) -> Self {
        let first_request = first_request.map(|limit| Instant::now() + limit);
        let mut this = Self {
            inner,
            idle,
            first_request,
            progress: RequestProgress::default(),
            timer: Box::pin(tokio::time::sleep(Duration::from_secs(86_400))),
        };
        this.renew();
        this
    }

    /// Identidad compartida con el servicio para marcar la primera respuesta.
    pub fn progress(&self) -> RequestProgress {
        self.progress.clone()
    }

    fn renew(&mut self) {
        // Sin timeouts configurados no hay nada que renovar (evita resetear el
        // temporizador en cada lectura/escritura).
        if self.idle.is_none() && self.first_request.is_none() {
            return;
        }
        let now = Instant::now();
        let mut next = self.idle.map(|idle| now + idle);
        if !self.progress.is_served() {
            if let Some(deadline) = self.first_request {
                next = Some(next.map_or(deadline, |current| current.min(deadline)));
            }
        }
        let deadline = next.unwrap_or(now + Duration::from_secs(86_400));
        self.timer.as_mut().reset(deadline);
    }

    fn expired(&mut self, cx: &mut Context<'_>) -> bool {
        if self.idle.is_none() && self.first_request.is_none() {
            return false;
        }
        if self.timer.as_mut().poll(cx).is_ready() {
            if !self.progress.is_served() {
                return true;
            }
            self.renew();
        }
        false
    }
}

fn idle_error() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "conexión inactiva")
}

impl<T: AsyncRead + Unpin> AsyncRead for IdleTimeoutIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.expired(cx) {
            return Poll::Ready(Err(idle_error()));
        }
        let before = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                if buf.filled().len() > before {
                    this.renew();
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for IdleTimeoutIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.expired(cx) {
            return Poll::Ready(Err(idle_error()));
        }
        match Pin::new(&mut this.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                if n > 0 {
                    this.renew();
                }
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Ejecuta un futuro con timeout opcional (`secs == 0` = sin límite).
pub async fn with_timeout<F, T, E>(secs: u64, future: F) -> Result<T, E>
where
    F: Future<Output = Result<T, E>>,
    E: From<io::Error>,
{
    if secs == 0 {
        future.await
    } else {
        match tokio::time::timeout(Duration::from_secs(secs), future).await {
            Ok(result) => result,
            Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "tiempo agotado").into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    #[test]
    fn limita_por_ip_y_global_y_libera() {
        let limits = ConnectionLimits::new(2, 1);

        let a = limits.try_acquire(ip("10.0.0.1")).expect("primera de A");
        assert!(limits.try_acquire(ip("10.0.0.1")).is_none(), "segunda de A");
        let b = limits.try_acquire(ip("10.0.0.2")).expect("primera de B");
        assert!(limits.try_acquire(ip("10.0.0.3")).is_none(), "tope global");
        assert_eq!(limits.active(), 2);

        drop(a);
        assert_eq!(limits.active(), 1);
        let _c = limits.try_acquire(ip("10.0.0.3")).expect("libre tras drop");
        drop(b);
    }

    #[test]
    fn sin_limites_permite_todo() {
        let limits = ConnectionLimits::new(0, 0);
        let mut permits = Vec::new();
        for _ in 0..100 {
            permits.push(limits.try_acquire(ip("192.168.1.5")).expect("sin tope"));
        }
        assert_eq!(limits.active(), 100);
    }

    #[tokio::test]
    async fn el_io_se_corta_por_inactividad() {
        let (mut client, server) = tokio::io::duplex(64);
        let mut io = IdleTimeoutIo::new(server, Some(Duration::from_millis(60)), None);

        // Actividad antes del timeout: se lee bien y renueva.
        client.write_all(b"hola").await.unwrap();
        let mut buf = [0u8; 4];
        io.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hola");

        // Sin actividad, la siguiente lectura falla por timeout.
        let err = io.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn el_io_sin_timeout_no_corta() {
        let (mut client, server) = tokio::io::duplex(64);
        let mut io = IdleTimeoutIo::new(server, None, None);
        client.write_all(b"ok").await.unwrap();
        let mut buf = [0u8; 2];
        io.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");
    }

    #[tokio::test]
    async fn corta_la_primera_peticion_lenta_aunque_haya_bytes() {
        let (mut client, server) = tokio::io::duplex(64);
        // Idle generoso, pero la primera petición debe completarse en 100 ms.
        let mut io = IdleTimeoutIo::new(
            server,
            Some(Duration::from_millis(500)),
            Some(Duration::from_millis(100)),
        );
        // Goteo: un byte cada 20 ms, nunca completa nada.
        let feed = tokio::spawn(async move {
            for _ in 0..20 {
                if client.write_all(b"x").await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });

        let mut buf = [0u8; 1];
        let started = std::time::Instant::now();
        loop {
            match io.read(&mut buf).await {
                Ok(0) => break,
                Ok(_) => assert!(started.elapsed() < Duration::from_secs(2), "no cortó"),
                Err(err) => {
                    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
                    break;
                }
            }
        }
        feed.abort();
    }

    #[tokio::test]
    async fn tras_servir_solo_aplica_el_idle() {
        let (mut client, server) = tokio::io::duplex(64);
        let mut io = IdleTimeoutIo::new(
            server,
            Some(Duration::from_millis(80)),
            Some(Duration::from_millis(30)),
        );
        io.progress().mark_served();

        client.write_all(b"a").await.unwrap();
        let mut buf = [0u8; 1];
        io.read_exact(&mut buf).await.unwrap();

        // Pasado el plazo inicial, pero con actividad reciente, sigue vivo.
        tokio::time::sleep(Duration::from_millis(50)).await;
        client.write_all(b"b").await.unwrap();
        io.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"b");
    }

    #[tokio::test]
    async fn with_timeout_respeta_cero_y_corta_lo_lento() {
        let ok: Result<u32, io::Error> = with_timeout(0, async { Ok(7) }).await;
        assert_eq!(ok.unwrap(), 7);

        let slow: Result<(), io::Error> = with_timeout(1, async {
            tokio::time::sleep(Duration::from_secs(30)).await;
            Ok(())
        })
        .await;
        assert!(slow.is_err());
    }
}
