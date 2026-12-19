use gloo_net::http::Request;
use serde::{de::DeserializeOwned, Serialize};
use shared::{
    AccessList, AccessListInput, AcmeContactUpdate, AcmeUsageView, ApiError, Certificate,
    CertificateInput, ErrorPage, ErrorPageInput, LoginRequest, ManualCertificateInput,
    PasswordChange, ProxyHost, ProxyHostInput, SessionUser, SettingsUpdate, SettingsView,
    StatusView, StreamRule, StreamRuleInput,
};

#[derive(Debug, Clone)]
pub struct ApiFailure {
    /// Código HTTP de la respuesta (0 si no hubo respuesta).
    pub status: u16,
    pub message: String,
}

impl std::fmt::Display for ApiFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Un único match por código: el mensaje del servidor se usa una sola vez.
        match self.status {
            0 => write!(f, "{}", self.message),
            401 => write!(f, "sesión caducada (401): {}", self.message),
            403 => write!(f, "acceso denegado (403): {}", self.message),
            429 => write!(f, "demasiadas solicitudes (429): {}", self.message),
            status => write!(f, "HTTP {status}: {}", self.message),
        }
    }
}

fn network(err: gloo_net::Error) -> ApiFailure {
    ApiFailure {
        status: 0,
        message: format!("no se pudo contactar con el servidor: {err}"),
    }
}

async fn parse<T: DeserializeOwned>(response: gloo_net::http::Response) -> Result<T, ApiFailure> {
    let status = response.status();
    if (200..300).contains(&status) {
        response.json::<T>().await.map_err(|err| ApiFailure {
            status,
            message: format!("respuesta inválida: {err}"),
        })
    } else {
        let message = response
            .json::<ApiError>()
            .await
            .map(|error| error.error)
            .unwrap_or_else(|_| format!("HTTP {status}"));
        Err(ApiFailure { status, message })
    }
}

async fn expect_empty(response: gloo_net::http::Response) -> Result<(), ApiFailure> {
    let status = response.status();
    if (200..300).contains(&status) {
        Ok(())
    } else {
        let message = response
            .json::<ApiError>()
            .await
            .map(|error| error.error)
            .unwrap_or_else(|_| format!("HTTP {status}"));
        Err(ApiFailure { status, message })
    }
}

async fn get<T: DeserializeOwned>(path: &str) -> Result<T, ApiFailure> {
    let response = Request::get(path).send().await.map_err(network)?;
    parse(response).await
}

async fn post<B: Serialize, T: DeserializeOwned>(path: &str, body: &B) -> Result<T, ApiFailure> {
    let response = Request::post(path)
        .json(body)
        .map_err(network)?
        .send()
        .await
        .map_err(network)?;
    parse(response).await
}

async fn put<B: Serialize, T: DeserializeOwned>(path: &str, body: &B) -> Result<T, ApiFailure> {
    let response = Request::put(path)
        .json(body)
        .map_err(network)?
        .send()
        .await
        .map_err(network)?;
    parse(response).await
}

async fn delete(path: &str) -> Result<(), ApiFailure> {
    let response = Request::delete(path).send().await.map_err(network)?;
    expect_empty(response).await
}

// ---------- endpoints ----------

pub async fn me() -> Result<SessionUser, ApiFailure> {
    get("/api/auth/me").await
}

pub async fn login(username: &str, password: &str) -> Result<SessionUser, ApiFailure> {
    post(
        "/api/auth/login",
        &LoginRequest {
            username: username.to_string(),
            password: password.to_string(),
        },
    )
    .await
}

pub async fn logout() -> Result<(), ApiFailure> {
    let response = Request::post("/api/auth/logout")
        .send()
        .await
        .map_err(network)?;
    expect_empty(response).await
}

pub async fn change_password(current: &str, new: &str) -> Result<(), ApiFailure> {
    let response = Request::post("/api/auth/password")
        .json(&PasswordChange {
            current_password: current.to_string(),
            new_password: new.to_string(),
        })
        .map_err(network)?
        .send()
        .await
        .map_err(network)?;
    expect_empty(response).await
}

pub async fn status() -> Result<StatusView, ApiFailure> {
    get("/api/status").await
}

pub async fn hosts() -> Result<Vec<ProxyHost>, ApiFailure> {
    get("/api/proxy-hosts").await
}

pub async fn create_host(input: &ProxyHostInput) -> Result<ProxyHost, ApiFailure> {
    post("/api/proxy-hosts", input).await
}

pub async fn update_host(id: i64, input: &ProxyHostInput) -> Result<ProxyHost, ApiFailure> {
    put(&format!("/api/proxy-hosts/{id}"), input).await
}

pub async fn delete_host(id: i64) -> Result<(), ApiFailure> {
    delete(&format!("/api/proxy-hosts/{id}")).await
}

pub async fn certificates() -> Result<Vec<Certificate>, ApiFailure> {
    get("/api/certificates").await
}

pub async fn create_certificate(input: &CertificateInput) -> Result<Certificate, ApiFailure> {
    post("/api/certificates", input).await
}

pub async fn issue_certificate(id: i64, force: bool) -> Result<Certificate, ApiFailure> {
    let path = if force {
        format!("/api/certificates/{id}/issue?force=true")
    } else {
        format!("/api/certificates/{id}/issue")
    };
    post(&path, &()).await
}

pub async fn acme_usage() -> Result<AcmeUsageView, ApiFailure> {
    get("/api/acme/usage").await
}

pub async fn access_lists() -> Result<Vec<AccessList>, ApiFailure> {
    get("/api/access-lists").await
}

pub async fn create_access_list(input: &AccessListInput) -> Result<AccessList, ApiFailure> {
    post("/api/access-lists", input).await
}

pub async fn update_access_list(
    id: i64,
    input: &AccessListInput,
) -> Result<AccessList, ApiFailure> {
    put(&format!("/api/access-lists/{id}"), input).await
}

pub async fn delete_access_list(id: i64) -> Result<(), ApiFailure> {
    delete(&format!("/api/access-lists/{id}")).await
}

pub async fn streams() -> Result<Vec<StreamRule>, ApiFailure> {
    get("/api/streams").await
}

pub async fn create_stream(input: &StreamRuleInput) -> Result<StreamRule, ApiFailure> {
    post("/api/streams", input).await
}

pub async fn update_stream(id: i64, input: &StreamRuleInput) -> Result<StreamRule, ApiFailure> {
    put(&format!("/api/streams/{id}"), input).await
}

pub async fn delete_stream(id: i64) -> Result<(), ApiFailure> {
    delete(&format!("/api/streams/{id}")).await
}

pub async fn error_pages() -> Result<Vec<ErrorPage>, ApiFailure> {
    get("/api/error-pages").await
}

pub async fn create_error_page(input: &ErrorPageInput) -> Result<ErrorPage, ApiFailure> {
    post("/api/error-pages", input).await
}

pub async fn update_error_page(id: i64, input: &ErrorPageInput) -> Result<ErrorPage, ApiFailure> {
    put(&format!("/api/error-pages/{id}"), input).await
}

pub async fn delete_error_page(id: i64) -> Result<(), ApiFailure> {
    delete(&format!("/api/error-pages/{id}")).await
}

pub async fn delete_certificate(id: i64) -> Result<(), ApiFailure> {
    delete(&format!("/api/certificates/{id}")).await
}

pub async fn upload_manual(input: &ManualCertificateInput) -> Result<Certificate, ApiFailure> {
    post("/api/certificates/manual", input).await
}

pub async fn settings() -> Result<SettingsView, ApiFailure> {
    get("/api/settings").await
}

pub async fn update_settings(update: &SettingsUpdate) -> Result<SettingsView, ApiFailure> {
    put("/api/settings", update).await
}

pub async fn set_acme_contact(directory_url: &str, email: &str) -> Result<(), ApiFailure> {
    let update = SettingsUpdate {
        acme_contact: Some(AcmeContactUpdate {
            directory_url: directory_url.to_string(),
            email: email.to_string(),
        }),
        ..Default::default()
    };
    let _: SettingsView = put("/api/settings", &update).await?;
    Ok(())
}
