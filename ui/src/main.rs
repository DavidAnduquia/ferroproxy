mod api;
mod fmt;
mod icons;
mod pages;
mod spinner;
mod theme;

use dioxus::prelude::*;
use shared::SessionUser;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Page {
    Dashboard,
    Hosts,
    /// Detalle del Access List de un proxy host concreto.
    HostAccess(i64),
    /// Página de listas de acceso; `true` abre el formulario de creación.
    AccessLists(bool),
    Certificates,
    AcmeDns,
    Settings,
    /// Cuenta del usuario de la sesión.
    Account,
}

const CSS: &str = include_str!("style.css");

fn main() {
    theme::apply(theme::load());
    dioxus::launch(App);
}

#[component]
fn App() -> Element {
    let mut session = use_signal(|| None::<SessionUser>);
    let mut checked = use_signal(|| false);
    let mut page = use_signal(|| Page::Dashboard);
    let theme_signal = use_signal(theme::load);

    use_context_provider(|| theme::ThemeCtx(theme_signal));
    use_effect(move || theme::apply(theme_signal()));

    use_effect(move || {
        spawn(async move {
            if let Ok(user) = api::me().await {
                session.set(Some(user));
            }
            checked.set(true);
        });
    });

    let content = if !checked() {
        rsx! { div { class: "empty", "Cargando…" } }
    } else if session().is_none() {
        rsx! {
            pages::Login {
                on_login: move |user| {
                    session.set(Some(user));
                    page.set(Page::Dashboard);
                }
            }
        }
    } else {
        rsx! { Shell { page, session } }
    };

    rsx! {
        document::Link { rel: "icon", r#type: "image/png", href: asset!("/assets/logo-1.png") }
        style { dangerous_inner_html: CSS }
        {content}
    }
}

/// ¿El ítem del sidebar corresponde a la página actual?
fn is_active(current: Page, item: Page) -> bool {
    match (current, item) {
        (Page::AccessLists(_), Page::AccessLists(_)) => true,
        (current, item) => current == item,
    }
}

fn nav_icon(page: Page) -> Element {
    match page {
        Page::Dashboard => rsx! {
            svg {
                view_box: "0 0 24 24",
                fill: "none",
                stroke: "currentColor",
                stroke_width: "1.8",
                stroke_linecap: "round",
                stroke_linejoin: "round",
                rect { x: "3", y: "3", width: "7", height: "7", rx: "1.5" }
                rect { x: "14", y: "3", width: "7", height: "7", rx: "1.5" }
                rect { x: "3", y: "14", width: "7", height: "7", rx: "1.5" }
                rect { x: "14", y: "14", width: "7", height: "7", rx: "1.5" }
            }
        },
        Page::Hosts => rsx! {
            svg {
                view_box: "0 0 24 24",
                fill: "none",
                stroke: "currentColor",
                stroke_width: "1.8",
                stroke_linecap: "round",
                stroke_linejoin: "round",
                rect { x: "3", y: "3", width: "6", height: "6", rx: "1.5" }
                rect { x: "15", y: "3", width: "6", height: "6", rx: "1.5" }
                rect { x: "9", y: "15", width: "6", height: "6", rx: "1.5" }
                path { d: "M6 9v3h12V9" }
                path { d: "M12 12v3" }
            }
        },
        Page::HostAccess(_) => nav_icon(Page::Hosts),
        Page::AccessLists(_) => rsx! {
            svg {
                view_box: "0 0 24 24",
                fill: "none",
                stroke: "currentColor",
                stroke_width: "1.8",
                stroke_linecap: "round",
                stroke_linejoin: "round",
                circle { cx: "7.5", cy: "15.5", r: "5.5" }
                path { d: "m21 2-9.6 9.6" }
                path { d: "m15.5 7.5 3 3L22 7l-3-3" }
            }
        },
        Page::Certificates => rsx! {
            svg {
                view_box: "0 0 24 24",
                fill: "none",
                stroke: "currentColor",
                stroke_width: "1.8",
                stroke_linecap: "round",
                stroke_linejoin: "round",
                path { d: "M12 3l7 3v5c0 4.5-3 8-7 10-4-2-7-5.5-7-10V6l7-3z" }
                path { d: "M9 12l2 2 4-4" }
            }
        },
        Page::AcmeDns => rsx! {
            svg {
                view_box: "0 0 24 24",
                fill: "none",
                stroke: "currentColor",
                stroke_width: "1.8",
                stroke_linecap: "round",
                stroke_linejoin: "round",
                circle { cx: "12", cy: "12", r: "9" }
                path { d: "M3 12h18" }
                path { d: "M12 3c2.5 2.6 3.8 5.7 3.8 9s-1.3 6.4-3.8 9c-2.5-2.6-3.8-5.7-3.8-9S9.5 5.6 12 3z" }
            }
        },
        Page::Account => user_icon(),
        Page::Settings => rsx! {
            svg {
                view_box: "0 0 24 24",
                fill: "none",
                stroke: "currentColor",
                stroke_width: "1.8",
                stroke_linecap: "round",
                stroke_linejoin: "round",
                circle { cx: "12", cy: "12", r: "3" }
                path { d: "M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 9 4.6a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" }
            }
        },
    }
}

fn user_icon() -> Element {
    rsx! {
        svg {
            view_box: "0 0 24 24",
            fill: "none",
            stroke: "currentColor",
            stroke_width: "1.8",
            stroke_linecap: "round",
            stroke_linejoin: "round",
            circle { cx: "12", cy: "8", r: "4" }
            path { d: "M4 21c0-4 3.6-6.5 8-6.5s8 2.5 8 6.5" }
        }
    }
}

fn logout_icon() -> Element {
    rsx! {
        svg {
            view_box: "0 0 24 24",
            fill: "none",
            stroke: "currentColor",
            stroke_width: "1.8",
            stroke_linecap: "round",
            stroke_linejoin: "round",
            path { d: "M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4" }
            polyline { points: "16 17 21 12 16 7" }
            line { x1: "21", y1: "12", x2: "9", y2: "12" }
        }
    }
}

#[component]
fn Shell(page: Signal<Page>, session: Signal<Option<SessionUser>>) -> Element {
    let theme_signal = use_context::<theme::ThemeCtx>().0;
    let username = session
        .read()
        .as_ref()
        .map(|user| user.username.clone())
        .unwrap_or_default();

    // Sidebar móvil: por defecto expandido y se alterna solo a mano.
    // En escritorio el CSS de colapso no aplica, así que esta señal no cambia
    // nada ahí. El estado se conserva al navegar entre pantallas.
    let mut compact = use_signal(|| false);
    let mut nav_more = use_signal(|| false);

    // Observa el desborde de la navegación (no toca el scroll del contenido).
    use_effect(move || {
        let mut eval = dioxus::document::eval(
            r#"
            const nav = document.querySelector('.sidebar nav');
            if (!nav) return;
            let last = null;
            function publish() {
                const overflow = nav.scrollHeight > nav.clientHeight + 1;
                if (overflow === last) return;
                last = overflow;
                dioxus.send(overflow);
            }
            new ResizeObserver(publish).observe(nav);
            publish();
            "#,
        );
        spawn(async move {
            while let Ok(overflow) = eval.recv::<bool>().await {
                nav_more.set(overflow);
            }
        });
    });

    let items = [
        (Page::Dashboard, "Panel"),
        (Page::Hosts, "Hosts"),
        (Page::Certificates, "Certificados"),
        (Page::AcmeDns, "Acme y DNS"),
        (Page::AccessLists(false), "Listas de acceso"),
        (Page::Settings, "Configuración"),
    ];

    rsx! {
        div { class: "layout",
            aside {
                class: if compact() { "sidebar compact" } else { "sidebar" },
                div { class: "brand",
                    img {
                        class: "brand-logo brand-logo-1",
                        src: asset!("/assets/logo-1.png"),
                        alt: "FerroProxy"
                    }
                    if theme_signal() == theme::Theme::Dark {
                        img {
                            class: "brand-logo brand-logo-2",
                            src: asset!("/assets/logo-2-mode-black.png"),
                            alt: "FerroProxy"
                        }
                    } else {
                        img {
                            class: "brand-logo brand-logo-2",
                            src: asset!("/assets/logo-2.png"),
                            alt: "FerroProxy"
                        }
                    }
                }
                nav {
                    for (item, label) in items {
                        button {
                            key: "{label}",
                            class: if is_active(page(), item) { "nav active" } else { "nav" },
                            onclick: move |_| page.set(item),
                            {nav_icon(item)}
                            span { "{label}" }
                        }
                    }
                }
                if nav_more() {
                    div { class: "nav-more",
                        svg {
                            view_box: "0 0 24 24",
                            fill: "none",
                            stroke: "currentColor",
                            stroke_width: "1.8",
                            stroke_linecap: "round",
                            stroke_linejoin: "round",
                            path { d: "M6 9l6 6 6-6" }
                        }
                    }
                }
                button {
                    class: "expand-btn",
                    title: if compact() { "Mostrar el menú" } else { "Ocultar el menú" },
                    aria_label: if compact() { "Mostrar el menú" } else { "Ocultar el menú" },
                    aria_expanded: if compact() { "false" } else { "true" },
                    onclick: move |_| compact.set(!compact()),
                    svg {
                        view_box: "0 0 24 24",
                        fill: "none",
                        stroke: "currentColor",
                        stroke_width: "1.8",
                        stroke_linecap: "round",
                        stroke_linejoin: "round",
                        path { d: "M6 9l6 6 6-6" }
                    }
                }
                div { class: "spacer" }
                div { class: "sidebar-foot",
                    button {
                        class: if is_active(page(), Page::Account) { "nav user active" } else { "nav user" },
                        onclick: move |_| page.set(Page::Account),
                        {user_icon()}
                        span { "{username}" }
                    }
                    button {
                        class: "nav",
                        onclick: move |_| {
                            spawn(async move {
                                let _ = api::logout().await;
                                session.set(None);
                            });
                        },
                        {logout_icon()}
                        span { "Cerrar sesión" }
                    }
                }
            }
            main { class: "content",
                {match page() {
                    Page::Dashboard => rsx! { pages::Dashboard { on_navigate: move |target| page.set(target) } },
                    Page::Hosts => rsx! { pages::ProxySection { on_open_access: move |id| page.set(Page::HostAccess(id)) } },
                    Page::HostAccess(id) => rsx! { pages::HostAccess { host_id: id, on_back: move |_| page.set(Page::Hosts), on_open_lists: move |create| page.set(Page::AccessLists(create)) } },
                    Page::AccessLists(create) => rsx! { pages::AccessLists { create_on_open: create } },
                    Page::Certificates => rsx! { pages::Certificates {} },
                    Page::AcmeDns => rsx! { pages::AcmeDns {} },
                    Page::Settings => rsx! { pages::Settings {} },
                    Page::Account => rsx! { pages::Account { username: username.clone() } },
                }}
            }
        }
    }
}
