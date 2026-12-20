# syntax=docker/dockerfile:1

# Imagen OCI de FerroProxy: compila servidor + UI desde el código fuente.
# El CLI de Dioxus se descarga como binario oficial para no pagar el coste de
# `cargo install dioxus-cli` dentro de cada build.

# ---------- builder ----------
FROM rust:1.100-trixie AS builder

ARG TARGETARCH=amd64
ARG DX_VERSION=0.7.9

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        curl \
        perl \
        pkg-config \
    && rm -rf /var/lib/apt/lists/*

# dx 0.7.9 (la versión que fija el proyecto; 0.7.10/0.7.11 no existen).
# El .sha256 de la release trae una línea por asset (tar.gz y zip): se filtra
# la del tarball antes de verificar.
RUN set -eux; \
    case "${TARGETARCH}" in \
        amd64) DX_ARCH=x86_64 ;; \
        arm64) DX_ARCH=aarch64 ;; \
        *) echo "arquitectura no soportada: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    BASE="https://github.com/DioxusLabs/dioxus/releases/download/v${DX_VERSION}"; \
    curl -fsSL "${BASE}/dx-${DX_ARCH}-unknown-linux-gnu.tar.gz" -o /tmp/dx.tar.gz; \
    curl -fsSL "${BASE}/dx-${DX_ARCH}-unknown-linux-gnu.sha256" -o /tmp/dx.sha256; \
    EXPECTED="$(grep " dx-${DX_ARCH}-unknown-linux-gnu.tar.gz$" /tmp/dx.sha256 | awk '{print $1}')"; \
    test -n "${EXPECTED}"; \
    echo "${EXPECTED}  /tmp/dx.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/dx.tar.gz -C /usr/local/bin dx; \
    chmod +x /usr/local/bin/dx; \
    rm -f /tmp/dx.tar.gz /tmp/dx.sha256; \
    dx --version

WORKDIR /src
COPY . .

RUN rustup target add wasm32-unknown-unknown
RUN cargo build --release -p pm-server \
    && cd /src/ui && dx build --web --release \
    && mkdir -p /out/ui \
    && cp -r /src/target/dx/pm-ui/release/web/public/. /out/ui/ \
    && cp /src/target/release/ferroproxy /out/ferroproxy

# ---------- runtime ----------
FROM debian:trixie-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        libcap2-bin \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --home /var/lib/ferroproxy --shell /usr/sbin/nologin ferroproxy \
    && mkdir -p /var/lib/ferroproxy /opt/ferroproxy/ui \
    && chown -R ferroproxy:ferroproxy /var/lib/ferroproxy /opt/ferroproxy

COPY --from=builder /out/ferroproxy /usr/local/bin/ferroproxy
COPY --from=builder /out/ui /opt/ferroproxy/ui
# La licencia y el NOTICE viajan con la imagen (Apache-2.0 lo exige al redistribuir).
COPY --from=builder /src/LICENSE /usr/share/doc/ferroproxy/LICENSE
COPY --from=builder /src/NOTICE /usr/share/doc/ferroproxy/NOTICE

# Puertos 80/443 son privilegiados: damos solo esa capacidad al binario y
# corremos como usuario sin shell. Docker incluye NET_BIND_SERVICE por defecto.
RUN chmod 755 /usr/local/bin/ferroproxy \
    && setcap 'cap_net_bind_service=+ep' /usr/local/bin/ferroproxy

ENV PM_DATA_DIR=/var/lib/ferroproxy \
    PM_UI_DIR=/opt/ferroproxy/ui \
    PM_HTTP_ADDR=0.0.0.0:80 \
    PM_HTTPS_ADDR=0.0.0.0:443 \
    PM_ADMIN_ADDR=0.0.0.0:81 \
    RUST_LOG=info

VOLUME ["/var/lib/ferroproxy"]
EXPOSE 80 443 81

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:81/api/health || exit 1

USER ferroproxy
CMD ["/usr/local/bin/ferroproxy"]
