//! Listener y servicio HTTP/3 (QUIC) que reutiliza el mismo router HTTPS.
//!
//! Se activa con `PM_HTTP3=1` y escucha UDP en la misma dirección/puerto que
//! HTTPS. Cada petición se convierte en una `http::Request` normal y se envía
//! al router de axum, así que la lógica del proxy no se duplica.

use std::{net::SocketAddr, sync::Arc};

use anyhow::{anyhow, Context, Result};
use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{Request, Response},
    Router,
};
use bytes::{Buf as _, Bytes};
use http_body_util::BodyExt;
use tower::ServiceExt;

use crate::proxy::Scheme;

/// Arranca el endpoint QUIC y atiende conexiones hasta que se cierre.
pub async fn serve(
    addr: SocketAddr,
    router: Router,
    tls: Arc<rustls::ServerConfig>,
    idle_timeout_secs: u64,
    limits: crate::limits::ConnectionLimits,
    max_body: usize,
) -> Result<()> {
    let endpoint = endpoint(addr, tls, idle_timeout_secs)?;
    serve_endpoint(endpoint, router, limits, max_body).await
}

/// Crea el endpoint QUIC con el mismo certificado que HTTPS y ALPN `h3`.
pub fn endpoint(
    addr: SocketAddr,
    tls: Arc<rustls::ServerConfig>,
    idle_timeout_secs: u64,
) -> Result<quinn::Endpoint> {
    let mut tls = (*tls).clone();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .map_err(|err| anyhow!("HTTP/3 requiere TLS 1.3: {err}"))?;

    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic));
    let mut transport = quinn::TransportConfig::default();
    if idle_timeout_secs > 0 {
        transport.max_idle_timeout(Some(
            quinn::IdleTimeout::try_from(std::time::Duration::from_secs(idle_timeout_secs))
                .map_err(|_| anyhow!("timeout de inactividad HTTP/3 inválido"))?,
        ));
    }
    transport.max_concurrent_bidi_streams(256u32.into());
    server_config.transport_config(Arc::new(transport));

    let endpoint = quinn::Endpoint::server(server_config, addr)
        .with_context(|| format!("no se pudo escuchar UDP en {addr}"))?;
    tracing::info!(%addr, "HTTP/3 (QUIC) escuchando");
    Ok(endpoint)
}

/// Bucle de aceptación de conexiones QUIC.
pub async fn serve_endpoint(
    endpoint: quinn::Endpoint,
    router: Router,
    limits: crate::limits::ConnectionLimits,
    max_body: usize,
) -> Result<()> {
    while let Some(incoming) = endpoint.accept().await {
        // Mismo tope global y por IP que en TCP.
        let Some(permit) = limits.try_acquire(incoming.remote_address().ip()) else {
            continue;
        };
        let router = router.clone();
        tokio::spawn(async move {
            let _permit = permit;
            match incoming.await {
                Ok(connection) => {
                    if let Err(err) = serve_connection(connection, router, max_body).await {
                        tracing::debug!(%err, "conexión HTTP/3 terminada");
                    }
                }
                Err(err) => tracing::debug!(%err, "handshake HTTP/3 fallido"),
            }
        });
    }
    Ok(())
}

async fn serve_connection(
    connection: quinn::Connection,
    router: Router,
    max_body: usize,
) -> Result<()> {
    let peer = connection.remote_address();
    let mut h3 = h3::server::Connection::new(h3_quinn::Connection::new(connection))
        .await
        .context("abriendo conexión HTTP/3")?;

    // Secuencial por conexión: enviar la respuesta exige `&mut` del Connection.
    // Varias conexiones siguen atendiéndose en paralelo.
    loop {
        match h3.accept().await {
            Ok(Some(resolver)) => serve_request(resolver, &router, peer, max_body).await?,
            Ok(None) => break,
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

async fn serve_request(
    resolver: h3::server::RequestResolver<h3_quinn::Connection, Bytes>,
    router: &Router,
    peer: SocketAddr,
    max_body: usize,
) -> Result<()> {
    let (request, mut stream) = resolver
        .resolve_request()
        .await
        .context("leyendo petición HTTP/3")?;

    // Cuerpo bufferizado y acotado (el límite por host se aplica después).
    // El tope viene de `PM_HTTP3_MAX_BODY_BYTES` (8 MB por defecto).
    let mut buffer = Vec::new();
    while let Some(chunk) = stream.recv_data().await? {
        let data = chunk.chunk();
        if buffer.len() + data.len() > max_body {
            return Err(anyhow!("cuerpo HTTP/3 demasiado grande"));
        }
        buffer.extend_from_slice(data);
    }

    let (mut parts, _) = request.into_parts();
    // Mismo contrato que el listener HTTPS: el handler espera estas extensiones.
    parts.extensions.insert(ConnectInfo(peer));
    parts.extensions.insert(Scheme::Https);
    // QUIC aún no verifica certificado de cliente: los hosts mTLS se rechazan.
    parts
        .extensions
        .insert(crate::proxy::ClientCertPresent(false));
    let request = Request::from_parts(parts, Body::from(buffer));

    let response = router
        .clone()
        .oneshot(request)
        .await
        .map_err(|err| anyhow!("router HTTPS: {err}"))?;

    // La respuesta se envía por el mismo stream de la petición.
    let (parts, mut body) = response.into_parts();
    stream
        .send_response(Response::from_parts(parts, ()))
        .await?;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|err| anyhow!("cuerpo de respuesta: {err}"))?;
        if let Ok(data) = frame.into_data() {
            stream.send_data(data).await?;
        }
    }
    stream.finish().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;
    use rcgen::{CertificateParams, DistinguishedName, KeyPair};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    /// Ida y vuelta completa: cliente QUIC real -> listener h3 -> router axum.
    #[allow(deprecated)]
    #[tokio::test]
    async fn peticion_http3_de_punta_a_punta() -> Result<()> {
        let _ = rustls::crypto::ring::default_provider().install_default();

        // Certificado autofirmado para localhost.
        let mut params = CertificateParams::new(vec!["localhost".to_string()])?;
        params.distinguished_name = DistinguishedName::new();
        let key = KeyPair::generate()?;
        let cert = params.self_signed(&key)?;
        let cert_der: CertificateDer<'static> = cert.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));

        let mut server_tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)?;
        server_tls.alpn_protocols = vec![b"h3".to_vec()];

        let endpoint = endpoint("127.0.0.1:0".parse()?, Arc::new(server_tls), 0)?;
        let addr = endpoint.local_addr()?;
        // El handler exige la extensión que inserta el listener h3: así se
        // verifica de verdad que llega por el camino QUIC.
        async fn marcado(
            axum::extract::Extension(cert): axum::extract::Extension<
                crate::proxy::ClientCertPresent,
            >,
        ) -> &'static str {
            // El listener h3 nunca presenta certificado de cliente.
            if cert.0 {
                "con certificado"
            } else {
                "sin certificado h3"
            }
        }
        let router = Router::new().route("/", get(marcado));
        tokio::spawn(async move {
            let _ = serve_endpoint(
                endpoint,
                router,
                crate::limits::ConnectionLimits::new(0, 0),
                8 * 1024 * 1024,
            )
            .await;
        });

        // Cliente QUIC que confía en ese certificado.
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der)?;
        let mut client_tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_tls.alpn_protocols = vec![b"h3".to_vec()];
        let client_config = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(client_tls)?,
        ));
        let client_endpoint = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
        let connection = client_endpoint
            .connect_with(client_config, addr, "localhost")?
            .await?;

        let (mut driver, mut send_request) =
            h3::client::new(h3_quinn::Connection::new(connection)).await?;
        tokio::spawn(async move {
            let _ = driver.wait_idle().await;
        });

        let request = Request::builder().uri("https://localhost/").body(())?;
        let mut stream = send_request.send_request(request).await?;
        stream.finish().await?;
        let response = stream.recv_response().await?;
        assert_eq!(response.status(), 200);

        let mut body = Vec::new();
        while let Some(chunk) = stream.recv_data().await? {
            body.extend_from_slice(chunk.chunk());
        }
        assert_eq!(String::from_utf8(body)?, "sin certificado h3");
        Ok(())
    }
}
