# <img src="ui/assets/logo-1.png" width="28" alt="FerroProxy"> FerroProxy

[![Release](https://img.shields.io/github/v/release/DavidAnduquia/ferroproxy?label=release)](https://github.com/DavidAnduquia/ferroproxy/releases)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)
[![Docker](https://img.shields.io/badge/docker-ferroproxy-blue?logo=docker)](https://hub.docker.com/r/DavidAnduquia/ferroproxy)

> [!WARNING]
> **Software temprano.** FerroProxy está en 0.x: puede tener errores y cambios
> incompatibles. No lo uses como única barrera de un entorno crítico sin
> haberlo probado antes.

FerroProxy es un **proxy inverso con panel de administración y gestor de
certificados TLS**, escrito en Rust. Una alternativa ligera a Nginx Proxy
Manager pensada para homelab, clústeres Incus y servidores caseros:

> **Misión**: que ningún desarrollador ni administrador de sistemas tenga
> que sufrir procesos complejos para gestionar SSL, hosts y (en camino) DDNS
> desde un mismo lugar.

- Un **único binario** con la UI incluida: sin Node, sin base de datos.
- **Estado en un solo JSON** (`state.json`) + PEMs en disco: fácil de respaldar.
- **Ligero de verdad**: desde ~1,8 MB de memoria privada en reposo (build
  release; ~2,9 MB en debug, medidos). Las contraseñas se guardan con
  **argon2id**.

## Capturas

![Panel con estado y certificado por defecto](screenshots/ferro2-panel.png)

<table>
<tr>
<td width="50%"><img src="screenshots/ferro1-login.png" alt="Login del panel"></td>
<td width="50%"><img src="screenshots/ferro3-hosts.png" alt="Proxy hosts"></td>
</tr>
<tr>
<td align="center"><em>Login</em></td>
<td align="center"><em>Proxy hosts</em></td>
</tr>
<tr>
<td width="50%"><img src="screenshots/ferro4-hosts-crear.png" alt="Crear proxy host"></td>
<td width="50%"><img src="screenshots/ferro5-certificados.png" alt="Certificados"></td>
</tr>
<tr>
<td align="center"><em>Crear proxy host</em></td>
<td align="center"><em>Certificados</em></td>
</tr>
<tr>
<td width="50%"><img src="screenshots/ferro6-certificados-crear.png" alt="Crear certificado"></td>
<td width="50%"><img src="screenshots/ferro7-certificados-pem.png" alt="Subir certificado PEM"></td>
</tr>
<tr>
<td align="center"><em>Emitir certificado</em></td>
<td align="center"><em>Subir PEM manual</em></td>
</tr>
<tr>
<td width="50%"><img src="screenshots/ferro8-acmeYDns.png" alt="ACME y DNS"></td>
<td width="50%"><img src="screenshots/ferro9-acmeYDns-crear.png" alt="Configurar ACME y DNS"></td>
</tr>
<tr>
<td align="center"><em>ACME y DNS</em></td>
<td align="center"><em>Configurar cuenta ACME / Cloudflare</em></td>
</tr>
<tr>
<td width="50%"><img src="screenshots/ferro10-listadeacceso.png" alt="Listas de acceso"></td>
<td width="50%"><img src="screenshots/ferro11-listadeacceso-crear.png" alt="Crear lista de acceso"></td>
</tr>
<tr>
<td align="center"><em>Listas de acceso</em></td>
<td align="center"><em>Crear lista de acceso</em></td>
</tr>
<tr>
<td width="50%"><img src="screenshots/ferro12-ajustes.png" alt="Ajustes"></td>
<td width="50%"></td>
</tr>
<tr>
<td align="center"><em>Ajustes</em></td>
<td></td>
</tr>
</table>

## Características

**Proxy HTTP/HTTPS**
- Enrutado por dominio con comodines (`*.midominio.com`), WebSocket y HSTS.
- HTTP/1.1, HTTP/2 y **HTTP/3 opcional** (QUIC sobre UDP).
- Upstream HTTP o HTTPS, con verificación TLS configurable por host.
- Redirección HTTP → HTTPS, cabeceras extra de respuesta, timeout y tamaño
  máximo de subida por host.
- **Rutas por path** (prefijo más largo gana, con opción de quitar el prefijo).
- **Pool de upstreams** con round-robin ponderado y failover pasivo.
- **Rate limit** por host e IP real del cliente.

**Certificados**
- Let's Encrypt (producción y staging), ACME personalizado y **CA interna**.
- **DNS-01 con Cloudflare**; HTTP-01 para lo demás. También subida manual de PEM.
- Renovación automática y **salvaguarda de los rate limits** de la CA.
- La CA interna emite certificados al vuelo por SNI para IPs y nombres locales:
  descarga la raíz en `/api/ca.crt` e instálala en tus dispositivos.

**Acceso y seguridad**
- Basic auth con `argon2id`, allow/deny por IP, reglas por país (vía Cloudflare)
  y listas de acceso reutilizables.
- **mTLS por host** (certificado de cliente).
- **Forward-auth** para delegar en Authelia, Authentik u oauth2-proxy.
- Confianza opcional en las cabeceras de Cloudflare (`CF-Connecting-IP` /
  `CF-IPCountry`) solo desde los rangos del edge.
- Timeouts de handshake/cabeceras/inactividad, topes de conexiones globales y
  por IP, y tamaño máximo de cabeceras.

**Streams TCP/UDP**
- Túneles de bytes en cualquier puerto con filtro por IP de origen.
- Sesiones UDP acotadas con expiración por inactividad.

## Comparación

| Característica | FerroProxy | NPM | Caddy |
|----------------|:----------:|:---:|:-----:|
| UI de administración | ✅ | ✅ | ❌ |
| Binario único | ✅ | ❌ (nginx + Node + BD) | ✅ |
| HTTP/1.1 · HTTP/2 | ✅ | ✅ | ✅ |
| HTTP/3 | ✅ opcional | ⚠️ | ✅ |
| Enrutado por path | ✅ | ⚠️ snippets | ✅ |
| Varios upstreams + balanceo | ✅ básico | ❌ | ✅ |
| Health checks | ⚠️ pasivos | ❌ | ✅ activos |
| Streams TCP/UDP | ✅ | ✅ | ⚠️ plugin |
| ACME automático | ✅ | ✅ | ✅ |
| DNS-01 (Cloudflare) | ✅ | ✅ | ✅ |
| DNS-01 (otros proveedores) | ❌ | ✅ | ✅ |
| CA interna | ✅ | ❌ | ✅ |
| mTLS | ✅ | ⚠️ | ✅ |
| Forward-auth | ✅ | ⚠️ | ✅ |
| Basic auth | ✅ | ✅ | ✅ |
| Allow/deny por IP | ✅ | ✅ | ✅ |
| Reglas por país | ✅ | ⚠️ | ⚠️ |
| Rate limit por host | ✅ | ❌ | ⚠️ |
| Salvaguarda de rate limits ACME | ✅ | ❌ | ❌ |
| Config libre / snippets | ❌ | ✅ | ✅ |
| Plugins | ❌ | ⚠️ | ✅ |
| Multi-usuario | ❌ | ✅ | ❌ |
| Base de datos | Ninguna | Requerida | Ninguna |
| Huella de memoria | ~2-3 MB | Alta | Media |

> Comparación orientativa: las funciones de NPM y Caddy cambian con cada
> versión. NPM usa nginx por debajo; Caddy no trae UI oficial.

## Inicio rápido

### Docker

```yaml
# docker-compose.yml
services:
  ferroproxy:
    image: DavidAnduquia/ferroproxy:latest
    container_name: ferroproxy
    restart: unless-stopped
    ports:
      - "80:80"           # proxy HTTP + reto ACME HTTP-01
      - "443:443"         # proxy HTTPS (y UDP si activas HTTP/3)
      - "127.0.0.1:81:81"  # panel: solo localhost (o tu IP de VPN/LAN)
    environment:
      PM_ADMIN_PASSWORD: "cambiala-ya"
    volumes:
      - ferroproxy-data:/var/lib/ferroproxy

volumes:
  ferroproxy-data:
```

```bash
docker compose up -d
```

Abre el panel en <http://127.0.0.1:81>.

### Incus / LXC

```bash
incus profile create ferroproxy
incus profile edit ferroproxy < deploy/incus-profile.yaml
incus launch images:debian/12 ferroproxy --profile ferroproxy
incus exec ferroproxy -- bash
# dentro: instala el binario (o Docker) y ejecútalo
```

### Desde el código

Requisitos: Rust 1.88+, y `dx` 0.7.9 con el target `wasm32-unknown-unknown` para la UI.

```bash
cargo build --release -p pm-server

cd ui && dx build --web --release && cd ..
mkdir -p ui/dist
cp -r target/dx/pm-ui/release/web/public/. ui/dist/

PM_ADMIN_PASSWORD='cambiala-ya' ./target/release/ferroproxy
```

## Puertos

| Puerto | Uso |
|--------|-----|
| 80 | Proxy HTTP + reto ACME HTTP-01 |
| 443 | Proxy HTTPS (TCP) y HTTP/3 (UDP, opcional) |
| 81 | Panel de administración y API |

## Configuración

Todo por variables de entorno (`0` desactiva el límite correspondiente):

| Variable | Por defecto | Descripción |
|----------|-------------|-------------|
| `PM_DATA_DIR` | `data` | Directorio de estado, certificados y CA |
| `PM_UI_DIR` | `ui/dist` | Archivos de la UI |
| `PM_HTTP_ADDR` / `PM_HTTPS_ADDR` / `PM_ADMIN_ADDR` | `0.0.0.0:80` / `:443` / `:81` | Listeners |
| `PM_ADMIN_USER` | `admin` | Usuario del panel |
| `PM_ADMIN_PASSWORD` | — | Contraseña inicial (si falta, se genera y se imprime en el log) |
| `PM_HTTP3` | `0` | `1` activa HTTP/3 (QUIC/UDP en el puerto HTTPS) |
| `PM_HTTP3_MAX_BODY_BYTES` | `8388608` | Tope del cuerpo bufferizado en HTTP/3 |
| `PM_TLS_HANDSHAKE_SECS` | `10` | Timeout del handshake TLS |
| `PM_HEADER_TIMEOUT_SECS` | `15` | Timeout de cabeceras HTTP/1.1 |
| `PM_BODY_IDLE_TIMEOUT_SECS` | `60` | Inactividad tolerada por conexión |
| `PM_FIRST_REQUEST_SECS` | `60` | Plazo para completar la primera petición |
| `PM_MAX_HEADER_BYTES` | `32768` | Tamaño máximo de cabeceras HTTP/2 |
| `PM_H2_KEEPALIVE_SECS` / `..._TIMEOUT_SECS` | `30` / `10` | Keepalive de HTTP/2 |
| `PM_MAX_CONNECTIONS` / `PM_MAX_CONNECTIONS_PER_IP` | `4096` / `128` | Topes de conexiones |
| `RUST_LOG` | `info` | Nivel de log (`tracing`) |

## DNS y certificados

- **Cloudflare** es el proveedor DNS soportado para DNS-01: configura el token
  en *Acme y DNS* y el dominio debe estar en Cloudflare.
- Para otros proveedores: usa **HTTP-01** (puerto 80 accesible) o sube el PEM
  generado con certbot desde otra máquina.
- Si Cloudflare está delante del proxy, activa *Confiar en cabeceras de
  Cloudflare* en Ajustes para que las reglas por IP/país vean al cliente real.
- Funciona igual con IP pública fija o dinámica (DDNS): la IP pública nunca se
  guarda en la configuración.

## Desarrollo

```bash
cargo check -p pm-server
cargo test -p pm-server          # tests unitarios
cargo clippy -p pm-server -p pm-ui
cargo fmt --all --check

# UI
cd ui && dx build --web --release
```

La UI se sirve desde `ui/dist`; reinicia el proceso y recarga con Ctrl+Shift+R
tras recompilar.

## Releases

Las versiones se publican como **tags + GitHub Releases** (`v0.1.0`, `v0.2.0`…)
y la imagen Docker con el mismo tag. Los binarios y la imagen se pueden adjuntar
a cada release.

## Contribuir

Issues y pull requests son bienvenidos. Antes de abrir un PR:

1. `cargo test`, `cargo clippy` y `cargo fmt --check` deben pasar.
2. Si tocas la UI, compílala con `dx` y pruébala en el navegador.
3. Describe el caso de uso y, si es un bug, cómo reproducirlo.

## Seguridad

- No expongas el puerto 81 a Internet sin protección adicional.
- `data/` contiene la clave de la CA interna y las claves privadas: respáldalo
  **cifrado** y nunca lo publiques en git (ya está en `.gitignore`).
- Reporta vulnerabilidades de forma privada en lugar de abrir un issue público.

## Filosofía

Es gratis. Lo mantendré mientras pueda: este proyecto no busca dinero, solo
cumplir mi deseo de ser recordado en un mundo donde la memoria RAM es accesible
pero nunca suficiente.

Si te preocupan los recursos de tu PC hasta el punto de parecer un tacaño
extremo, de los que se preocupan por cada byte de consumo de RAM y CPU, este
proyecto está pensado para ti.

## Licencia

Apache License 2.0. Ver `LICENSE`.

> La versión 0.1.0 se publicó bajo MIT; desde entonces el proyecto usa Apache-2.0.

---

> **Aviso**: FerroProxy no está afiliado a otros proyectos con el mismo nombre.
> Es un proyecto independiente: cualquier parecido con otros productos o
> repositorios llamados "FerroProxy" es solo coincidencia de nombre.

