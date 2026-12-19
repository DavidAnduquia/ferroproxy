use anyhow::{anyhow, bail, Context, Result};
use hyper::Method;
use serde_json::Value;

use crate::http::{json_request, HttpsClient};

const API: &str = "https://api.cloudflare.com/client/v4";

/// Rangos de borde publicados por Cloudflare (https://www.cloudflare.com/ips/).
///
/// Solo se confía en `CF-Connecting-IP` / `CF-IPCountry` cuando la conexión
/// viene de uno de estos rangos: si no, cualquier cliente podría falsificarlas.
/// Cloudflare los actualiza de vez en cuando; si cambian, actualiza esta lista.
pub const EDGE_RANGES: &[&str] = &[
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];

/// ¿La IP pertenece a un edge de Cloudflare?
pub fn is_edge(ip: std::net::IpAddr) -> bool {
    EDGE_RANGES
        .iter()
        .any(|cidr| crate::util::ip_in_cidr(ip, cidr))
}

/// Cliente mínimo de la API de Cloudflare para DNS-01.
pub struct Cloudflare {
    client: HttpsClient,
    token: String,
}

pub struct TxtRecord {
    pub zone_id: String,
    pub record_id: String,
}

impl Cloudflare {
    pub fn new(client: HttpsClient, token: String) -> Self {
        Self { client, token }
    }

    async fn call(&self, method: Method, path: &str, body: Option<Value>) -> Result<Value> {
        let url = format!("{API}{path}");
        let (status, json) =
            json_request(&self.client, method, &url, Some(&self.token), body).await?;

        if !json
            .get("success")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            let detail = json
                .get("errors")
                .and_then(Value::as_array)
                .map(|errors| {
                    errors
                        .iter()
                        .filter_map(|e| e.get("message").and_then(Value::as_str))
                        .collect::<Vec<_>>()
                        .join("; ")
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("HTTP {status}"));
            bail!("Cloudflare: {detail}");
        }
        Ok(json)
    }

    /// Busca la zona DNS que contiene `fqdn`, probando sufijos de más a menos específico.
    pub async fn find_zone(&self, fqdn: &str) -> Result<(String, String)> {
        let labels: Vec<&str> = fqdn.trim_end_matches('.').split('.').collect();
        for start in 0..labels.len().saturating_sub(1) {
            let candidate = labels[start..].join(".");
            let json = self
                .call(Method::GET, &format!("/zones?name={candidate}"), None)
                .await?;
            if let Some(zone) = json
                .get("result")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
            {
                let id = zone
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow!("zona sin id"))?;
                let name = zone
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or(&candidate);
                return Ok((id.to_string(), name.to_string()));
            }
        }
        bail!("no se encontró una zona de Cloudflare para {fqdn}; revisa el token o el dominio")
    }

    pub async fn create_txt(&self, fqdn: &str, value: &str) -> Result<TxtRecord> {
        let (zone_id, _) = self.find_zone(fqdn).await?;
        let body = serde_json::json!({
            "type": "TXT",
            "name": fqdn,
            "content": value,
            "ttl": 120,
            "comment": "FerroProxy ACME DNS-01",
        });
        let json = self
            .call(
                Method::POST,
                &format!("/zones/{zone_id}/dns_records"),
                Some(body),
            )
            .await
            .context("creando registro TXT")?;
        let record_id = json
            .get("result")
            .and_then(|r| r.get("id"))
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("Cloudflare no devolvió el id del registro"))?;
        Ok(TxtRecord {
            zone_id,
            record_id: record_id.to_string(),
        })
    }

    pub async fn delete_txt(&self, record: &TxtRecord) -> Result<()> {
        self.call(
            Method::DELETE,
            &format!("/zones/{}/dns_records/{}", record.zone_id, record.record_id),
            None,
        )
        .await?;
        Ok(())
    }
}
