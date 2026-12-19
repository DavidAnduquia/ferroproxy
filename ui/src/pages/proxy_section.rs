use dioxus::prelude::*;

use super::{ErrorPages, Hosts, Streams};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Hosts,
    Streams,
    Errors,
}

/// Agrupa el proxy inverso HTTP y los streams TCP/UDP bajo una misma sección,
/// como en NPM (`Hosts -> Proxy Hosts / Streams`).
#[component]
pub fn ProxySection(on_open_access: EventHandler<i64>) -> Element {
    let mut tab = use_signal(|| Tab::Hosts);

    rsx! {
        div { class: "tabs",
            button {
                class: if tab() == Tab::Hosts { "tab active" } else { "tab" },
                onclick: move |_| tab.set(Tab::Hosts),
                "Proxy HTTP/S"
            }
            button {
                class: if tab() == Tab::Streams { "tab active" } else { "tab" },
                onclick: move |_| tab.set(Tab::Streams),
                "Streams TCP/UDP"
            }
            button {
                class: if tab() == Tab::Errors { "tab active" } else { "tab" },
                onclick: move |_| tab.set(Tab::Errors),
                "Páginas de error"
            }
        }
        {
            match tab() {
                Tab::Streams => rsx! { Streams {} },
                Tab::Errors => rsx! { ErrorPages {} },
                Tab::Hosts => rsx! { Hosts { on_open_access } },
            }
        }
    }
}
