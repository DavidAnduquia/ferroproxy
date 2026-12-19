use dioxus::prelude::*;
use gloo_timers::future::TimeoutFuture;

/// Indicador de carga reutilizable: el anillo (spinner-1) gira y el
/// núcleo (spinner-2) permanece estático. `label` añade un mensaje al lado.
#[component]
pub fn LoadingSpinner(
    #[props(default = 32)] size: u32,
    #[props(default)] label: Option<String>,
) -> Element {
    let aria = label.clone().unwrap_or_else(|| "Cargando".to_string());
    rsx! {
        span {
            class: "spinner-wrap",
            role: "status",
            aria_label: "{aria}",
            span {
                class: "spinner",
                style: "width: {size}px; height: {size}px;",
                img { class: "spinner-ring", src: asset!("/assets/spinner-1.png"), alt: "" }
                img { class: "spinner-core", src: asset!("/assets/spinner-2.png"), alt: "" }
            }
            if let Some(label) = label {
                span { class: "spinner-label", "{label}" }
            }
        }
    }
}

/// Estado de una operación de carga, para colorear la barra superior.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LoadState {
    Idle,
    Loading,
    Success,
    Unchanged,
    Error,
}

impl LoadState {
    pub fn label(self) -> Option<&'static str> {
        match self {
            LoadState::Idle => None,
            LoadState::Loading => Some("Buscando novedades.."),
            LoadState::Success => Some("Actualizado"),
            LoadState::Unchanged => Some("Sin novedades"),
            LoadState::Error => Some("Error al actualizar"),
        }
    }
}

/// Texto que acompaña al refresco: en curso, actualizado, sin cambios o error.
#[component]
pub fn RefreshNote(state: LoadState) -> Element {
    let Some(text) = state.label() else {
        return rsx! {};
    };
    let class = match state {
        LoadState::Error => "refresh-note error",
        LoadState::Success | LoadState::Unchanged => "refresh-note success",
        _ => "refresh-note",
    };
    rsx! {
        span { class: "{class}", "{text}" }
    }
}

#[component]
pub fn LoadingBar(state: LoadState) -> Element {
    let class = match state {
        LoadState::Idle => return rsx! {},
        LoadState::Loading => "loading-bar loading",
        LoadState::Success | LoadState::Unchanged => "loading-bar success",
        LoadState::Error => "loading-bar error",
    };
    rsx! {
        div { class: "{class}", div { class: "loading-bar-fill" } }
    }
}

const TICK_MS: u32 = 100;
const MAX_WAIT_MS: u32 = 20_000;

/// Espera a que el recurso termine mostrando la carga al menos `min_ms`
/// (para que las respuestas instantáneas tengan un mínimo visible).
/// Devuelve el valor final, o `None` si se agotó el tiempo máximo.
pub async fn settle<R: Clone>(resource: Resource<R>, min_ms: u32) -> Option<R> {
    TimeoutFuture::new(TICK_MS).await;
    let mut waited = TICK_MS;
    while waited < min_ms || !resource.finished() {
        if waited >= min_ms.saturating_add(MAX_WAIT_MS) {
            return None;
        }
        TimeoutFuture::new(TICK_MS).await;
        waited += TICK_MS;
    }
    resource.cloned()
}
