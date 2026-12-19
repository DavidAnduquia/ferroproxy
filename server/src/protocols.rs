//! Origen de cada capacidad por versión de HTTP.
//!
//! Sirve para no duplicar lógica al añadir soporte de una versión nueva: cada
//! capacidad declara en qué versiones existe y la nota indica qué cambia. La
//! implementación vive en un solo sitio por capacidad:
//!
//! - `proxy.rs`: enrutado, acceso y reglas comunes (independientes de la versión).
//! - `upstream/http.rs`: reenvío HTTP (cabeceras, límites, upgrade).
//! - `http3.rs`: listener/servicio HTTP/3 (QUIC) que reutiliza el mismo router.
//! - `tls.rs`: certificados y ALPN para HTTP/1.1 y HTTP/2.
//!
//! Regla práctica: si una capacidad es común, se implementa una vez y las
//! versiones solo aportan su transporte; si es específica de una versión, va en
//! el módulo del transporte correspondiente.

/// Versiones que FerroProxy puede atender.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HttpVersion {
    Http1,
    Http2,
    Http3,
}

impl HttpVersion {
    /// Las tres versiones, para recorrerlas sin duplicar código.
    pub const ALL: [Self; 3] = [Self::Http1, Self::Http2, Self::Http3];

    pub fn label(self) -> &'static str {
        match self {
            Self::Http1 => "HTTP/1.1",
            Self::Http2 => "HTTP/2",
            Self::Http3 => "HTTP/3",
        }
    }

    /// Transporte sobre el que corre la versión.
    pub fn transport(self) -> &'static str {
        match self {
            Self::Http1 | Self::Http2 => "TCP + TLS",
            Self::Http3 => "QUIC (UDP) + TLS 1.3",
        }
    }
}

/// Nivel de soporte de una capacidad en una versión.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Support {
    Yes,
    Partial,
    No,
}

impl Support {
    pub fn label(self) -> &'static str {
        match self {
            Self::Yes => "sí",
            Self::Partial => "parcial",
            Self::No => "no",
        }
    }
}

/// Una capacidad HTTP y su soporte por versión.
pub struct Capability {
    pub name: &'static str,
    pub support: [Support; 3],
    pub note: &'static str,
}

const fn cap(name: &'static str, support: [Support; 3], note: &'static str) -> Capability {
    Capability {
        name,
        support,
        note,
    }
}

/// Tabla única de referencia (HTTP/1.1, HTTP/2, HTTP/3).
pub const CAPABILITIES: &[Capability] = &[
    cap(
        "Cabecera Host",
        [Support::Yes, Support::No, Support::No],
        "HTTP/2 y HTTP/3 usan :authority; el proxy ya acepta ambas (proxy.rs).",
    ),
    cap(
        "Authority (:authority)",
        [Support::No, Support::Yes, Support::Yes],
        "Se lee de la URI cuando no hay Host.",
    ),
    cap(
        "Multiplexación de peticiones",
        [Support::No, Support::Yes, Support::Yes],
        "Varias peticiones por conexión.",
    ),
    cap(
        "Upgrade / WebSocket",
        [Support::Yes, Support::Partial, Support::Partial],
        "En HTTP/2-3 es CONNECT extendido, no Upgrade; el toggle de WebSocket aplica en todos.",
    ),
    cap(
        "Streaming de cuerpo (petición y respuesta)",
        [Support::Yes, Support::Yes, Support::Yes],
        "Código común en upstream/http.rs.",
    ),
    cap(
        "Trailers",
        [Support::Yes, Support::Yes, Support::Yes],
        "Se aceptan y se descartan hoy.",
    ),
    cap(
        "Compresión de cabeceras",
        [Support::No, Support::Yes, Support::Yes],
        "HPACK (h2) / QPACK (h3): la manejan las librerías.",
    ),
    cap(
        "Server push",
        [Support::No, Support::Yes, Support::Yes],
        "Deprecado en navegadores; no se implementa.",
    ),
    cap(
        "0-RTT (reanudación)",
        [Support::No, Support::No, Support::Yes],
        "Propiedad de QUIC.",
    ),
    cap(
        "Evita head-of-line blocking",
        [Support::No, Support::Partial, Support::Yes],
        "En h2 depende de la pérdida TCP; en h3 cada stream es independiente.",
    ),
    cap(
        "ALPN",
        [Support::Partial, Support::Yes, Support::Yes],
        "h1 puede ir sin ALPN; h2 y h3 lo exigen (h3 usa \"h3\").",
    ),
];

fn index(version: HttpVersion) -> usize {
    match version {
        HttpVersion::Http1 => 0,
        HttpVersion::Http2 => 1,
        HttpVersion::Http3 => 2,
    }
}

/// Soporte de una capacidad concreta en una versión.
pub fn supports(version: HttpVersion, name: &str) -> Option<Support> {
    CAPABILITIES
        .iter()
        .find(|capability| capability.name == name)
        .map(|capability| capability.support[index(version)])
}

/// Registra en el log las capacidades de cada versión habilitada.
///
/// El catálogo se consulta aquí de verdad: así el compilador verifica que se
/// usa y la tabla no puede quedar desincronizada del código sin avisar.
pub fn log_capabilities(http3: bool) {
    for version in HttpVersion::ALL {
        if version == HttpVersion::Http3 && !http3 {
            continue;
        }
        let detail = CAPABILITIES
            .iter()
            .map(|capability| {
                let support = supports(version, capability.name)
                    .unwrap_or(Support::No)
                    .label();
                format!("{}={support} ({})", capability.name, capability.note)
            })
            .collect::<Vec<_>>()
            .join("; ");
        tracing::debug!(
            version = version.label(),
            transport = version.transport(),
            %detail,
            "capacidades HTTP"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_y_authority_son_excluyentes() {
        assert_eq!(
            supports(HttpVersion::Http1, "Cabecera Host"),
            Some(Support::Yes)
        );
        assert_eq!(
            supports(HttpVersion::Http2, "Cabecera Host"),
            Some(Support::No)
        );
        assert_eq!(
            supports(HttpVersion::Http2, "Authority (:authority)"),
            Some(Support::Yes)
        );
        assert_eq!(
            supports(HttpVersion::Http1, "Authority (:authority)"),
            Some(Support::No)
        );
    }

    #[test]
    fn http3_es_el_unico_sobre_udp() {
        assert_eq!(HttpVersion::Http1.transport(), "TCP + TLS");
        assert_eq!(HttpVersion::Http3.transport(), "QUIC (UDP) + TLS 1.3");
        assert_eq!(
            supports(HttpVersion::Http3, "0-RTT (reanudación)"),
            Some(Support::Yes)
        );
        assert_eq!(
            supports(HttpVersion::Http2, "0-RTT (reanudación)"),
            Some(Support::No)
        );
    }

    #[test]
    fn streaming_es_comun_a_todas() {
        for version in [HttpVersion::Http1, HttpVersion::Http2, HttpVersion::Http3] {
            assert_eq!(
                supports(version, "Streaming de cuerpo (petición y respuesta)"),
                Some(Support::Yes),
                "{}",
                version.label()
            );
        }
    }

    #[test]
    fn capacidad_desconocida() {
        assert_eq!(supports(HttpVersion::Http2, "no existe"), None);
    }
}
