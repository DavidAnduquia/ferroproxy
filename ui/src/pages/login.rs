use dioxus::prelude::*;
use shared::SessionUser;

use crate::{api, theme};

const REMEMBER_KEY: &str = "pm_remember_user";

fn storage() -> Option<web_sys::Storage> {
    web_sys::window()?.local_storage().ok().flatten()
}

fn remembered_user() -> Option<String> {
    storage()?.get_item(REMEMBER_KEY).ok().flatten()
}

fn set_remembered_user(user: Option<&str>) {
    if let Some(storage) = storage() {
        match user {
            Some(user) => {
                let _ = storage.set_item(REMEMBER_KEY, user);
            }
            None => {
                let _ = storage.remove_item(REMEMBER_KEY);
            }
        }
    }
}

fn eye_icon() -> Element {
    rsx! {
        svg {
            view_box: "0 0 24 24",
            fill: "none",
            stroke: "currentColor",
            stroke_width: "1.8",
            stroke_linecap: "round",
            stroke_linejoin: "round",
            path { d: "M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z" }
            circle { cx: "12", cy: "12", r: "3" }
        }
    }
}

fn eye_off_icon() -> Element {
    rsx! {
        svg {
            view_box: "0 0 24 24",
            fill: "none",
            stroke: "currentColor",
            stroke_width: "1.8",
            stroke_linecap: "round",
            stroke_linejoin: "round",
            path { d: "M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24" }
            line { x1: "1", y1: "1", x2: "23", y2: "23" }
        }
    }
}

#[component]
pub fn Login(on_login: EventHandler<SessionUser>) -> Element {
    let theme_signal = use_context::<theme::ThemeCtx>().0;
    let saved_user = remembered_user();
    let mut remember = use_signal(|| saved_user.is_some());
    let mut username = use_signal(|| saved_user.unwrap_or_else(|| "admin".to_string()));
    let mut password = use_signal(String::new);
    let mut show_password = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);
    let mut busy = use_signal(|| false);

    let submit = move |event: FormEvent| {
        event.prevent_default();
        if busy() {
            return;
        }
        busy.set(true);
        error.set(None);
        let user = username();
        let pass = password();
        spawn(async move {
            match api::login(&user, &pass).await {
                Ok(session) => {
                    if remember() {
                        set_remembered_user(Some(&session.username));
                    } else {
                        set_remembered_user(None);
                    }
                    on_login.call(session);
                }
                Err(err) => error.set(Some(err.message)),
            }
            busy.set(false);
        });
    };

    rsx! {
        div { class: "login-wrap",
            div { class: "login-brand",
                if theme_signal() == theme::Theme::Dark {
                    img {
                        class: "login-logo",
                        src: asset!("/assets/background-default-1920x1024-mode-black.png"),
                        alt: "FerroProxy"
                    }
                } else {
                    img {
                        class: "login-logo",
                        src: asset!("/assets/background-default-1920x1024.png"),
                        alt: "FerroProxy"
                    }
                }
            }
            form { class: "card login", onsubmit: submit,
                p { class: "muted login-subtitle", "Proxy inverso y gestor de certificados" }
                label { "Usuario",
                    input {
                        autocomplete: "username",
                        value: username(),
                        oninput: move |event| username.set(event.value())
                    }
                }
                label { "Contraseña",
                    div { class: "password-field",
                        input {
                            r#type: if show_password() { "text" } else { "password" },
                            autocomplete: "current-password",
                            value: password(),
                            oninput: move |event| password.set(event.value())
                        }
                        button {
                            r#type: "button",
                            class: "password-toggle",
                            title: if show_password() { "Ocultar contraseña" } else { "Mostrar contraseña" },
                            onclick: move |_| show_password.set(!show_password()),
                            if show_password() { {eye_icon()} } else { {eye_off_icon()} }
                        }
                    }
                }
                label { class: "check-row spaced",
                    input {
                        r#type: "checkbox",
                        checked: remember(),
                        onchange: move |event| remember.set(event.checked())
                    }
                    "Recordar cuenta"
                }
                if let Some(message) = error() {
                    div { class: "alert err", "{message}" }
                }
                button {
                    r#type: "submit",
                    class: "primary",
                    disabled: busy(),
                    if busy() { "Entrando…" } else { "Entrar" }
                }
            }
        }
    }
}
