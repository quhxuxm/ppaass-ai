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

pub fn toggle(checked: bool, on_change: Callback<bool>, disabled: bool) -> impl IntoView {
    let class = if checked {
        "p-toggleswitch p-toggleswitch-checked"
    } else {
        "p-toggleswitch"
    };
    view! {
        <button
            type="button"
            class=class
            disabled=disabled
            on:click=move |_| {
                if !disabled {
                    on_change.run(!checked);
                }
            }
        >
            <span class="p-toggleswitch-slider">
                <span class="p-toggleswitch-handle"></span>
            </span>
        </button>
    }
}

pub fn number_input(
    value: u64,
    on_change: Callback<u64>,
    disabled: bool,
    min: Option<u64>,
    max: Option<u64>,
    suffix: &'static str,
) -> impl IntoView {
    view! {
        <span class="p-inputnumber app-number-input">
            <input
                class="p-inputnumber-input p-inputtext"
                type="number"
                prop:value=value.to_string()
                min=min.map(|value| value.to_string())
                max=max.map(|value| value.to_string())
                disabled=disabled
                on:input=move |event| {
                    if let Ok(parsed) = event_target_value(&event).parse::<u64>() {
                        on_change.run(parsed);
                    }
                }
            />
            <span class="app-number-suffix">{suffix}</span>
        </span>
    }
}

pub fn select_input(
    value: String,
    options: Vec<(String, String)>,
    on_change: Callback<String>,
    disabled: bool,
) -> impl IntoView {
    view! {
        <span class="p-select app-select">
            <select
                class="app-select-native"
                prop:value=value
                disabled=disabled
                on:change=move |event| on_change.run(event_target_value(&event))
            >
                {options
                    .into_iter()
                    .map(|(option_value, label)| {
                        view! { <option value=option_value>{label}</option> }
                    })
                    .collect_view()}
            </select>
        </span>
    }
}

pub fn text_field(
    value: impl Fn() -> String + Send + Sync + 'static,
    on_change: Callback<String>,
    disabled: bool,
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
