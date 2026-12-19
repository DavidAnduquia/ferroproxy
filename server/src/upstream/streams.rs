//! Proxy de bytes TCP/UDP (streams).
//!
//! Cada regla activa levanta un listener en su puerto. TCP reenvía cada
//! conexión al upstream con `copy_bidirectional`; UDP mantiene una sesión por
//! cliente con expiración por inactividad, acotada en memoria.

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use shared::{StreamProtocol, StreamRule};
use tokio::{
    io::copy_bidirectional,
    net::{TcpListener, TcpStream, UdpSocket},
    task::AbortHandle,
};

use crate::limits::{ConnectionLimits, IdleTimeoutIo};

/// Sesiones UDP máximas por regla (el mapa es acotado y expira solo).
const UDP_MAX_SESSIONS: usize = 512;
const UDP_IDLE: Duration = Duration::from_secs(60);

#[derive(Default)]
pub struct StreamManager {
    running: Mutex<HashMap<i64, Running>>,
}

struct Running {
    abort: AbortHandle,
    /// Configuración con la que se levantó; si cambia, se reinicia.
    signature: String,
}

impl StreamManager {
    /// Sincroniza los listeners con las reglas dadas: arranca las nuevas,
    /// reinicia las que cambiaron y detiene las eliminadas o desactivadas.
    /// Devuelve los errores de bind por id de regla.
    pub fn reload(
        &self,
        rules: Vec<StreamRule>,
        limits: ConnectionLimits,
        idle: Option<Duration>,
    ) -> Vec<(i64, String)> {
        let mut errors = Vec::new();
        let desired: Vec<StreamRule> = rules.into_iter().filter(|rule| rule.enabled).collect();
        let mut running = self.running.lock().expect("streams envenenado");

        running.retain(|id, entry| {
            let keep = desired
                .iter()
                .any(|rule| rule.id == *id && signature(rule) == entry.signature);
            if !keep {
                entry.abort.abort();
            }
            keep
        });

        for rule in desired {
            if running.contains_key(&rule.id) {
                continue;
            }
            match start(&rule, limits.clone(), idle) {
                Ok(abort) => {
                    running.insert(
                        rule.id,
                        Running {
                            abort,
                            signature: signature(&rule),
                        },
                    );
                }
                Err(err) => errors.push((rule.id, err)),
            }
        }
        errors
    }
}

fn signature(rule: &StreamRule) -> String {
    format!(
        "{}:{}:{}:{}:{}",
        rule.protocol.as_str(),
        rule.listen_port,
        rule.upstream_host,
        rule.upstream_port,
        rule.allowed_ips.join(",")
    )
}

fn start(
    rule: &StreamRule,
    limits: ConnectionLimits,
    idle: Option<Duration>,
) -> Result<AbortHandle, String> {
    let bind: SocketAddr = (std::net::Ipv4Addr::UNSPECIFIED, rule.listen_port).into();
    match rule.protocol {
        StreamProtocol::Tcp => {
            let listener = std::net::TcpListener::bind(bind)
                .map_err(|err| format!("no se pudo escuchar TCP en {}: {err}", rule.listen_port))?;
            listener
                .set_nonblocking(true)
                .map_err(|err| err.to_string())?;
            let listener = TcpListener::from_std(listener).map_err(|err| err.to_string())?;
            let rule = rule.clone();
            Ok(tokio::spawn(run_tcp(rule, listener, limits, idle)).abort_handle())
        }
        StreamProtocol::Udp => {
            let socket = std::net::UdpSocket::bind(bind)
                .map_err(|err| format!("no se pudo escuchar UDP en {}: {err}", rule.listen_port))?;
            socket
                .set_nonblocking(true)
                .map_err(|err| err.to_string())?;
            let socket = UdpSocket::from_std(socket).map_err(|err| err.to_string())?;
            let rule = rule.clone();
            Ok(tokio::spawn(run_udp(rule, Arc::new(socket))).abort_handle())
        }
    }
}

fn ip_allowed(rule: &StreamRule, ip: std::net::IpAddr) -> bool {
    rule.allowed_ips.is_empty()
        || rule
            .allowed_ips
            .iter()
            .any(|cidr| crate::util::ip_in_cidr(ip, cidr))
}

async fn run_tcp(
    rule: StreamRule,
    listener: TcpListener,
    limits: ConnectionLimits,
    idle: Option<Duration>,
) {
    loop {
        let Ok((inbound, peer)) = listener.accept().await else {
            continue;
        };
        if !ip_allowed(&rule, peer.ip()) {
            continue;
        }
        // Mismo tope global y por IP que el proxy HTTP: sin él, un cliente
        // podría abrir miles de conexiones y agotar el host.
        let Some(permit) = limits.try_acquire(peer.ip()) else {
            continue;
        };
        let upstream = format!("{}:{}", rule.upstream_host, rule.upstream_port);
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(mut outbound) = TcpStream::connect(&upstream).await else {
                return;
            };
            // Idle timeout también aquí: una conexión muda no se acumula.
            let mut inbound = IdleTimeoutIo::new(inbound, idle, None);
            let _ = copy_bidirectional(&mut inbound, &mut outbound).await;
        });
    }
}

async fn run_udp(rule: StreamRule, socket: Arc<UdpSocket>) {
    let upstream_addr = format!("{}:{}", rule.upstream_host, rule.upstream_port);
    let sessions: Arc<Mutex<HashMap<SocketAddr, Arc<UdpSocket>>>> = Arc::default();
    let mut buffer = vec![0u8; 65_535];

    loop {
        let Ok((len, client)) = socket.recv_from(&mut buffer).await else {
            continue;
        };
        if !ip_allowed(&rule, client.ip()) {
            continue;
        }

        let existing = {
            let map = sessions.lock().expect("sesiones UDP envenenadas");
            map.get(&client).cloned()
        };
        let upstream = match existing {
            Some(sock) => sock,
            None => {
                let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
                    continue;
                };
                if sock.connect(&upstream_addr).await.is_err() {
                    continue;
                }
                let sock = Arc::new(sock);
                {
                    let mut map = sessions.lock().expect("sesiones UDP envenenadas");
                    if map.len() >= UDP_MAX_SESSIONS {
                        continue;
                    }
                    map.insert(client, sock.clone());
                }

                // Retorno de respuestas con expiración por inactividad.
                let reply = socket.clone();
                let sessions_task = sessions.clone();
                let upstream_task = sock.clone();
                tokio::spawn(async move {
                    // Buffer pequeño por sesión que solo crece si el datagrama lo
                    // llena: así cientos de sesiones no reservan 64 KB cada una.
                    let mut buf = vec![0u8; 2048];
                    while let Ok(Ok(n)) =
                        tokio::time::timeout(UDP_IDLE, upstream_task.recv(&mut buf)).await
                    {
                        if n == buf.len() && buf.len() < 65_535 {
                            buf.resize((buf.len() * 2).min(65_535), 0);
                        }
                        if reply.send_to(&buf[..n], client).await.is_err() {
                            break;
                        }
                    }
                    sessions_task
                        .lock()
                        .expect("sesiones UDP envenenadas")
                        .remove(&client);
                });
                sock
            }
        };

        let _ = upstream.send(&buffer[..len]).await;
    }
}
