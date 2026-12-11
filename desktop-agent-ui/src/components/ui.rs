use leptos::prelude::*;

pub fn tag(value: String, severity: &'static str) -> impl IntoView {
    let class = format!("p-tag p-tag-{severity}");
    view! {
        <span class=class>
            <span class="p-tag-label">{value}</span>
        </span>
    }
}

pub fn badge(value: String, severity: &'static str) -> impl IntoView {
    let class = format!("p-badge p-badge-{severity}");
    view! { <span class=class>{value}</span> }
}

pub fn toggle(
    label: &'static str,
    checked: impl Fn() -> bool + Copy + Send + 'static,
    on_change: Callback<bool>,
    disabled: impl Fn() -> bool + Send + 'static,
) -> impl IntoView {
    view! {
        <button
            type="button"
            class="p-toggleswitch"
            class:p-toggleswitch-checked=checked
            role="switch"
            aria-label=label
            aria-checked=move || checked().to_string()
            disabled=disabled
            on:click=move |_| on_change.run(!checked())
        >
            <span class="p-toggleswitch-slider">
                <span class="p-toggleswitch-handle"></span>
            </span>
        </button>
    }
}

pub fn number_input(
    value: impl Fn() -> u64 + Copy + Send + Sync + 'static,
    on_change: Callback<u64>,
    disabled: impl Fn() -> bool + Send + Sync + 'static,
    min: Option<u64>,
    max: Option<u64>,
    suffix: &'static str,
) -> impl IntoView {
    let focused = RwSignal::new(false);
    let draft = RwSignal::new(String::new());
    let input = NodeRef::<leptos::html::Input>::new();
    let update = move |raw: String| {
        let digits = raw.chars().filter(char::is_ascii_digit).collect::<String>();
        if digits != raw
            && let Some(input) = input.get_untracked()
        {
            input.set_value(&digits);
        }
        draft.set(digits.clone());
        if let Ok(number) = digits.parse::<u64>()
            && min.is_none_or(|min| number >= min)
            && max.is_none_or(|max| number <= max)
        {
            on_change.run(number);
        }
    };
    view! {
        <span class="p-inputnumber app-number-input">
            <input class="p-inputnumber-input p-inputtext" type="text" inputmode="numeric"
                node_ref=input role="spinbutton"
                aria-valuemin=min.map(|value| value.to_string())
                aria-valuemax=max.map(|value| value.to_string())
                aria-valuenow=move || value().to_string()
                prop:value=move || if focused.get() { draft.get() } else { format!("{}{suffix}", value()) }
                disabled=disabled
                on:focus=move |_| {
                    draft.set(value().to_string());
                    focused.set(true);
                }
                on:input=move |event| update(event_target_value(&event))
                on:blur=move |_| focused.set(false)
                on:keydown=move |event| {
                    let current = draft.get_untracked().parse::<u64>().unwrap_or_else(|_| value());
                    let next = match event.key().as_str() {
                        "ArrowUp" => current.saturating_add(1),
                        "ArrowDown" => current.saturating_sub(1),
                        _ => return,
                    };
                    event.prevent_default();
                    update(next.clamp(min.unwrap_or_default(), max.unwrap_or(u64::MAX)).to_string());
                }
            />
        </span>
    }
}

pub fn select_input(
    label: &'static str,
    value: impl Fn() -> String + Send + Sync + 'static,
    options: Vec<(String, String)>,
    on_change: Callback<String>,
    disabled: impl Fn() -> bool + Send + Sync + 'static,
) -> impl IntoView {
    super::select::select(
        label,
        Signal::derive(value),
        Signal::derive(move || options.clone()),
        Signal::derive(disabled),
        on_change,
    )
}

pub fn text_field(
    value: impl Fn() -> String + Send + Sync + 'static,
    on_change: Callback<String>,
    disabled: impl Fn() -> bool + Send + Sync + 'static,
    placeholder: &'static str,
) -> impl IntoView {
    view! {
        <input
            class="p-inputtext"
            type="text"
            prop:value=move || value()
            placeholder=placeholder
            disabled=disabled
            on:input=move |event| on_change.run(event_target_value(&event))
        />
    }
}
