use crate::reactive::prelude::*;

pub fn tag(value: String, severity: &'static str) -> Element {
    let class = format!("p-tag p-tag-{severity}");
    rsx! {
        span { class,
            span { class: "p-tag-label", {value} }
        }
    }
}

pub fn badge(value: String, severity: &'static str) -> Element {
    let class = format!("p-badge p-badge-{severity}");
    rsx! {
        span { class, {value} }
    }
}

pub fn toggle(
    label: &'static str,
    checked: impl Fn() -> bool + Copy + 'static,
    on_change: Callback<bool>,
    disabled: impl Fn() -> bool + 'static,
) -> Element {
    use dioxus_primitives::switch::Switch;

    let checked = checked();
    rsx! {
        Switch {
            checked: Some(checked),
            on_checked_change: on_change,
            disabled: disabled(),
            class: classes("p-toggleswitch", &[("p-toggleswitch-checked", checked)]),
            aria_label: label,
            span { class: "p-toggleswitch-slider",
                span { class: "p-toggleswitch-handle" }
            }
        }
    }
}

pub fn number_input(
    value: impl Fn() -> u64 + Copy + 'static,
    on_change: Callback<u64>,
    disabled: impl Fn() -> bool + 'static,
    min: Option<u64>,
    max: Option<u64>,
    suffix: &'static str,
) -> Element {
    rsx! {
        NumberInput {
            value: value(),
            on_change,
            disabled: disabled(),
            min,
            max,
            suffix,
        }
    }
}

#[component]
fn NumberInput(
    value: u64,
    on_change: Callback<u64>,
    disabled: bool,
    min: Option<u64>,
    max: Option<u64>,
    suffix: &'static str,
) -> Element {
    let focused = UiSignal::use_value(|| false);
    let draft = UiSignal::use_value(|| String::new());
    let input = DomRef::<web_sys::HtmlInputElement>::use_ref();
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
            on_change.call(number);
        }
    };
    rsx! {
        span { class: "p-inputnumber app-number-input",
            input {
                r#type: "text",
                inputmode: "numeric",
                onmounted: move |event: MountedEvent| (input).mount(event.data().as_web_event()),
                role: "spinbutton",
                "aria-valuemin": min.map(|value| value.to_string()),
                "aria-valuemax": max.map(|value| value.to_string()),
                "aria-valuenow": value.to_string(),
                value: if focused.get() { draft.get() } else { format!("{}{suffix}", value) },
                disabled,
                onfocus: move |_| {
                    {
                        draft.set(value.to_string());
                        focused.set(true);
                    }
                },
                oninput: move |event: FormEvent| {
                    let event = event.data().as_web_event();
                    update(event_target_value(&event))
                },
                onblur: move |_| { focused.set(false) },
                onkeydown: move |event: KeyboardEvent| {
                    let event = event.data().as_web_event();
                    {
                        let current = draft.get_untracked().parse::<u64>().unwrap_or_else(|_| value);
                        let next = match event.key().as_str() {
                            "ArrowUp" => current.saturating_add(1),
                            "ArrowDown" => current.saturating_sub(1),
                            _ => return,
                        };
                        event.prevent_default();
                        update(
                            next.clamp(min.unwrap_or_default(), max.unwrap_or(u64::MAX)).to_string(),
                        );
                    }
                },
                class: "p-inputnumber-input p-inputtext",

            }
        }
    }
}

pub fn select_input(
    label: &'static str,
    value: impl Fn() -> String + 'static,
    options: Vec<(String, String)>,
    on_change: Callback<String>,
    disabled: impl Fn() -> bool + 'static,
) -> Element {
    use super::select::DesktopSelect;

    rsx! {
        DesktopSelect {
            label,
            value: value(),
            options,
            disabled: disabled(),
            on_select: on_change,
        }
    }
}

pub fn text_field(
    value: impl Fn() -> String + 'static,
    on_change: Callback<String>,
    disabled: impl Fn() -> bool + 'static,
    placeholder: &'static str,
) -> Element {
    rsx! {
        input {
            r#type: "text",
            value: value(),
            placeholder,
            disabled: disabled(),
            oninput: move |event: FormEvent| {
                let event = event.data().as_web_event();
                on_change.call(event_target_value(&event))
            },
            class: "p-inputtext",

        }
    }
}

pub fn use_modal_dialog() -> DomRef<web_sys::HtmlDialogElement> {
    let dialog = DomRef::<web_sys::HtmlDialogElement>::use_ref();
    use_effect(move || {
        if let Some(dialog) = dialog.get() {
            let _ = dialog.show_modal();
        }
    });
    dialog
}
