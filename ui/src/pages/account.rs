use dioxus::prelude::*;

use crate::{
    api,
    theme::{self, Theme, ThemeCtx},
};

/// Página de cuenta: usuario de la sesión, apariencia y cambio de contraseña.
#[component]
pub fn Account(username: String) -> Element {
    let theme_ctx = use_context::<ThemeCtx>();
    let mut theme_signal = theme_ctx.0;

    let mut current_password = use_signal(String::new);
    let mut new_password = use_signal(String::new);
    let mut confirm_password = use_signal(String::new);
    let mut password_error = use_signal(|| None::<String>);
    let mut password_ok = use_signal(|| None::<String>);

    let change = move |event: FormEvent| {
        event.prevent_default();
        if new_password() != confirm_password() {
            password_error.set(Some("las contraseñas nuevas no coinciden".into()));
            return;
        }
        if new_password().len() < 8 {
            password_error.set(Some(
                "la nueva contraseña debe tener al menos 8 caracteres".into(),
            ));
            return;
        }
        password_error.set(None);
        password_ok.set(None);
        spawn(async move {
            match api::change_password(&current_password(), &new_password()).await {
                Ok(()) => {
                    current_password.set(String::new());
                    new_password.set(String::new());
                    confirm_password.set(String::new());
                    password_ok.set(Some(
                        "Contraseña actualizada; las demás sesiones se cerraron.".into(),
                    ));
                }
                Err(err) => password_error.set(Some(err.message)),
            }
        });
    };

    rsx! {
        div { class: "page-head", h1 { "Mi cuenta" } }

        div { class: "form-card",
            p { class: "muted small", "Usuario de la sesión" }
            div { class: "mono", "{username}" }
        }

        div { class: "form-card",
            h2 { "Apariencia" }
            label { "Tema",
                select {
                    value: theme_signal().as_str(),
                    onchange: move |event| {
                        let selected = Theme::from_str(&event.value());
                        theme_signal.set(selected);
                        theme::save(selected);
                    },
                    option { value: Theme::Dark.as_str(), selected: theme_signal() == Theme::Dark, "Oscuro" }
                    option { value: Theme::Light.as_str(), selected: theme_signal() == Theme::Light, "Claro" }
                }
            }
        }

        form { class: "form-card", onsubmit: change,
            h2 { "Cambiar contraseña" }
            div { class: "row",
                label { "Contraseña actual",
                    input {
                        r#type: "password",
                        autocomplete: "current-password",
                        value: current_password(),
                        oninput: move |event| current_password.set(event.value())
                    }
                }
                label { "Nueva contraseña",
                    input {
                        r#type: "password",
                        autocomplete: "new-password",
                        value: new_password(),
                        oninput: move |event| new_password.set(event.value())
                    }
                }
                label { "Repetir nueva contraseña",
                    input {
                        r#type: "password",
                        autocomplete: "new-password",
                        value: confirm_password(),
                        oninput: move |event| confirm_password.set(event.value())
                    }
                }
            }
            if let Some(message) = password_error() {
                div { class: "alert err", "{message}" }
            }
            if let Some(message) = password_ok() {
                div { class: "alert ok", "{message}" }
            }
            div { class: "form-actions",
                button { r#type: "submit", class: "primary", "Actualizar contraseña" }
            }
        }
    }
}
