use leptos::prelude::*;

fn tone(name: &str) -> &'static str {
    match name {
        "activity" => "sky",
        "alert-circle" | "chart" | "heart-pulse" | "log-out" | "network" | "scroll-text"
        | "share" | "stop" | "trash" | "close" => "rose",
        "building" | "check-circle" | "code" | "compass" | "play" | "route" | "send"
        | "shield-check" | "waypoints" => "mint",
        "asterisk" | "clock" | "cpu" | "hash" | "key" | "restore" | "settings" | "timer"
        | "triangle-alert" | "zap" => "amber",
        _ => "violet",
    }
}

pub fn icon(name: &'static str, class: &'static str) -> impl IntoView {
    let classes = if class.is_empty() {
        "app-icon".to_string()
    } else {
        format!("app-icon {class}")
    };
    view! {
        <span class=classes data-icon=name data-tone=tone(name)>
            <svg class="app-icon-glyph" viewBox="0 0 24 24">
                <use href=format!("#app-icon-{name}")></use>
            </svg>
        </span>
    }
}
