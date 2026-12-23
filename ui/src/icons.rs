//! Iconos SVG reutilizables (trazo de 1.8, heredan `currentColor`).

use dioxus::prelude::*;

/// Icono de recarga para botones "Refrescar".
#[component]
pub fn IconRefresh() -> Element {
    rsx! {
        svg {
            view_box: "0 0 24 24",
            fill: "none",
            stroke: "currentColor",
            stroke_width: "1.8",
            stroke_linecap: "round",
            stroke_linejoin: "round",
            path { d: "M21 12a9 9 0 1 1-2.64-6.36" }
            path { d: "M21 3v6h-6" }
        }
    }
}

/// Icono de suma para acciones de creación ("Nuevo…", "Nueva…").
#[component]
pub fn IconPlus() -> Element {
    rsx! {
        svg {
            view_box: "0 0 24 24",
            fill: "none",
            stroke: "currentColor",
            stroke_width: "1.8",
            stroke_linecap: "round",
            stroke_linejoin: "round",
            path { d: "M12 5v14" }
            path { d: "M5 12h14" }
        }
    }
}
