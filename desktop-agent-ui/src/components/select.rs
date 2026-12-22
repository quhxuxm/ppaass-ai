use dioxus_primitives::select::{Select, SelectList, SelectOption, SelectTrigger};
use wasm_bindgen::JsValue;

use crate::reactive::prelude::*;

use super::icon::icon;

pub type SelectOptions = Vec<(String, String)>;

#[component]
pub fn DesktopSelect(
    label: &'static str,
    value: ReadSignal<String>,
    options: SelectOptions,
    disabled: bool,
    on_select: Callback<String>,
) -> Element {
    let anchor = DomRef::<web_sys::HtmlDivElement>::use_ref();
    let popup = DomRef::<web_sys::HtmlDivElement>::use_ref();
    let position = UiSignal::use_value(PopupPosition::default);
    let open = UiSignal::use_value(|| false);
    let selected = value();
    let caption = options
        .iter()
        .find_map(|(key, label)| (key == &selected).then_some(label.clone()))
        .unwrap_or_default();
    let item_count = options.len();
    let controlled_value = use_memo(move || Some(value()));

    rsx! {
        div {
            class: "desktop-select-anchor",
            onmounted: move |event: MountedEvent| anchor.mount(event.data().as_web_event()),
            Select::<String> {
                value: ReadSignal::new(controlled_value),
                disabled,
                on_value_change: move |next: Option<String>| {
                    if let Some(next) = next {
                        on_select.call(next);
                    }
                },
                on_open_change: move |next: bool| {
                    if next
                        && let Some(trigger) = anchor
                            .get_untracked()
                            .and_then(|element| element.query_selector("button").ok().flatten())
                    {
                        position.set(PopupPosition::for_trigger(&trigger, item_count));
                    }
                    if let Some(popup) = popup.get_untracked() {
                        let supports_popover = js_sys::Reflect::has(
                            &popup, &JsValue::from_str("showPopover"),
                        ).unwrap_or(false);
                        if supports_popover {
                            if next {
                                let _ = popup.show_popover();
                            } else {
                                let _ = popup.hide_popover();
                            }
                        }
                    }
                    open.set(next);
                },
                SelectTrigger {
                    role: "combobox",
                    aria_label: label,
                    class: classes(
                        "p-select desktop-select",
                        &[("p-select-open", open.get()), ("p-disabled", disabled)],
                    ),
                    span { class: "p-select-label", "{caption}" }
                    span { class: "p-select-dropdown",
                        {icon("chevron-down", "p-select-dropdown-icon")}
                    }
                }
                div {
                    class: "desktop-select-popup",
                    popover: "manual",
                    style: position.get().style(),
                    onmounted: move |event: MountedEvent| popup.mount(event.data().as_web_event()),
                    SelectList {
                        aria_label: label,
                        class: "p-select-overlay desktop-select-overlay",
                        div { class: "p-select-list",
                            for (index, (key, caption)) in options.into_iter().enumerate() {
                                SelectOption::<String> {
                                    key: "{key}",
                                    index,
                                    class: classes("p-select-option", &[("p-select-option-selected", key == selected)]),
                                    value: key,
                                    text_value: caption.clone(),
                                    "{caption}"
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[derive(Clone, Copy, Default)]
struct PopupPosition {
    left: f64,
    edge: f64,
    width: f64,
    above: bool,
}

impl PopupPosition {
    fn for_trigger(trigger: &web_sys::Element, item_count: usize) -> Self {
        let bounds = trigger.get_bounding_client_rect();
        let window = web_sys::window();
        let viewport_height = window
            .as_ref()
            .and_then(|window| window.inner_height().ok())
            .and_then(|height| height.as_f64())
            .unwrap_or_default();
        let viewport_width = window
            .as_ref()
            .and_then(|window| window.inner_width().ok())
            .and_then(|width| width.as_f64())
            .unwrap_or(bounds.right());
        let width = bounds
            .width()
            .max(160.0)
            .min((viewport_width - 20.0).max(0.0));
        let below = viewport_height - bounds.bottom();
        let popup_height = (item_count as f64 * 38.0 + 7.5).min(202.0);
        let above = below < popup_height + 2.0 && bounds.top() > below;
        Self {
            left: bounds.left().clamp(0.0, (viewport_width - width).max(0.0)),
            edge: if above {
                bounds.top() - 2.0
            } else {
                bounds.bottom() + 2.0
            },
            width,
            above,
        }
    }

    fn style(self) -> String {
        let transform = if self.above {
            "transform:translateY(-100%);"
        } else {
            ""
        };
        format!(
            "left:{}px;top:{}px;width:{}px;{transform}",
            self.left, self.edge, self.width
        )
    }
}
