//! Reenvío HTTP/HTTPS al upstream: cabeceras, límites de cuerpo, upgrade a
//! WebSocket y cabeceras extra de respuesta.

use std::net::IpAddr;

use anyhow::Context;
use axum::{
    body::Body,
    extract::Request,
    http::{
        header::{CONNECTION, CONTENT_LENGTH, HOST, STRICT_TRANSPORT_SECURITY, UPGRADE},
        HeaderName, HeaderValue, StatusCode,
    },
    response::{IntoResponse, Response},
};
use hyper_util::rt::TokioIo;
use shared::ProxyHost;

use crate::{proxy::Scheme, state::AppState};

pub async fn forward(
    state: &AppState,
    scheme: Scheme,
    client_ip: IpAddr,
    mut req: Request,
    host: &ProxyHost,
    target: &super::balancer::Target,
    original_host: &str,
) -> anyhow::Result<Response> {
    let upstream_scheme = if target.scheme().eq_ignore_ascii_case("https") {
        "https"
    } else {
        "http"
    };
    let authority = target.authority();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let uri = format!("{upstream_scheme}://{authority}{path_and_query}");

    let wants_upgrade = host.websocket && is_upgrade(&req);
    let on_upgrade = wants_upgrade.then(|| hyper::upgrade::on(&mut req));

    // Se mutan las cabeceras en sitio: antes se clonaba todo el mapa por
    // petición y se reconstruía la petición, con asignaciones innecesarias.
    {
        let headers = req.headers_mut();
        headers.remove(HOST);
        for name in [
            "keep-alive",
            "proxy-authenticate",
            "proxy-authorization",
            "te",
            "trailer",
            "transfer-encoding",
        ] {
            headers.remove(name);
        }
        if host.websocket {
            headers.insert(CONNECTION, HeaderValue::from_static("upgrade"));
        } else {
            headers.remove(CONNECTION);
            headers.remove(UPGRADE);
        }

        // No confiamos en el X-Forwarded-For entrante: es falsificable y las
        // apps suelen tomar el valor más a la izquierda. Solo propagamos la IP
        // real del cliente (ya validada si viene de Cloudflare).
        let forwarded_for = client_ip.to_string();
        if let Ok(value) = HeaderValue::from_str(&forwarded_for) {
            headers.insert(HeaderName::from_static("x-forwarded-for"), value);
        }
        headers.insert(
            HeaderName::from_static("x-forwarded-proto"),
            HeaderValue::from_static(scheme.as_str()),
        );
        if let Ok(value) = HeaderValue::from_str(original_host) {
            headers.insert(HeaderName::from_static("x-forwarded-host"), value);
        }
        // Preservamos el Host original para que las apps generen URLs correctas.
        if let Ok(value) = HeaderValue::from_str(original_host) {
            headers.insert(HOST, value);
        }
    }

    // Límite de tamaño del cuerpo: se rechaza temprano si Content-Length ya lo
    // supera, y se recorta en streaming (cuando el cliente no lo declara).
    let body_limit = host.max_body_bytes;
    if body_limit > 0 {
        if let Some(length) = req
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok())
        {
            if length > body_limit {
                return Ok((
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!(
                        "FerroProxy: el cuerpo ({length} bytes) supera el máximo de {body_limit}\n"
                    ),
                )
                    .into_response());
            }
        }
    }

    // Se reutilizan partes y cuerpo originales; solo cambia la URI.
    let (mut parts, body) = req.into_parts();
    parts.uri = uri.parse().context("URI del upstream inválida")?;
    let body = if body_limit > 0 {
        axum::body::Body::new(http_body_util::Limited::new(body, body_limit as usize))
    } else {
        body
    };
    let request = hyper::Request::from_parts(parts, body);

    let mut response = if target.tls_verify() {
        state.proxy_client.request(request).await?
    } else {
        state.proxy_client_insecure.request(request).await?
    };

    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        if let Some(on_upgrade) = on_upgrade {
            let on_upstream = hyper::upgrade::on(&mut response);
            tokio::spawn(async move {
                if let (Ok(downstream), Ok(upstream)) = (on_upgrade.await, on_upstream.await) {
                    let mut downstream = TokioIo::new(downstream);
                    let mut upstream = TokioIo::new(upstream);
                    let _ = tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await;
                }
            });
        }
    }

    let (parts, body) = response.into_parts();
    let upgraded = parts.status == StatusCode::SWITCHING_PROTOCOLS;
    let mut response = Response::from_parts(parts, Body::new(body));
    if !upgraded {
        response.headers_mut().remove(CONNECTION);
        response.headers_mut().remove(UPGRADE);
    }
    for name in [
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
    ] {
        response.headers_mut().remove(name);
    }
    if host.hsts && scheme == Scheme::Https {
        response.headers_mut().insert(
            STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    // Anuncia HTTP/3 (Alt-Svc) cuando el listener QUIC está activo, salvo en
    // hosts mTLS: por QUIC aún no se exige el certificado de cliente y sería
    // anunciarles un transporte que luego se rechaza.
    if state.config.http3 && scheme == Scheme::Https && !host.mtls_enabled {
        if let Ok(value) = HeaderValue::from_str(&format!(
            "h3=\":{}\"; ma=86400",
            state.config.https_addr.port()
        )) {
            response
                .headers_mut()
                .insert(HeaderName::from_static("alt-svc"), value);
        }
    }
    // Cabeceras extra configuradas por el administrador (ya validadas al
    // guardar); nunca se aplican sobre una respuesta de upgrade.
    if !upgraded {
        for header in &host.response_headers {
            if let (Ok(name), Ok(value)) = (
                HeaderName::from_bytes(header.name.as_bytes()),
                HeaderValue::from_str(&header.value),
            ) {
                response.headers_mut().insert(name, value);
            }
        }
    }
    Ok(response)
}

fn is_upgrade(req: &Request) -> bool {
    req.headers()
        .get(CONNECTION)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.to_ascii_lowercase().contains("upgrade"))
        && req.headers().contains_key(UPGRADE)
}
