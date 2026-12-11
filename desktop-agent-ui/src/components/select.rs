use std::sync::atomic::{AtomicU32, Ordering};

use leptos::{html, portal::Portal, prelude::*};

use super::icon::icon;

pub type SelectOptions = Vec<(String, String)>;

static NEXT_ID: AtomicU32 = AtomicU32::new(1);

pub fn select(
    label: &'static str,
    value: Signal<String>,
    options: Signal<SelectOptions>,
    disabled: Signal<bool>,
    on_select: Callback<String>,
) -> impl IntoView {
    let id = StoredValue::new(format!(
        "desktop-select-{}",
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let trigger = NodeRef::<html::Button>::new();
    let list = NodeRef::<html::Ul>::new();
    let open = RwSignal::new(false);
    let active = RwSignal::new(0usize);
    let position = RwSignal::new((0.0, 0.0, 0.0, false));
    let selected = move || {
        value.with(|value| {
            options.with(|options| {
                options
                    .iter()
                    .position(|(candidate, _)| candidate == value)
                    .unwrap_or(0)
            })
        })
    };

    let show = move || {
        if disabled.get_untracked() || options.with_untracked(Vec::is_empty) {
            return;
        }
        if let Some(trigger) = trigger.get_untracked() {
            let bounds = trigger.get_bounding_client_rect();
            let viewport = web_sys::window()
                .and_then(|window| window.inner_height().ok())
                .and_then(|height| height.as_f64())
                .unwrap_or_default();
            let popup_height = (options.with_untracked(Vec::len) as f64 * 36.0 + 10.0).min(200.0);
            let above = viewport - bounds.bottom() < popup_height
                && bounds.top() > viewport - bounds.bottom();
            let edge = if above { bounds.top() } else { bounds.bottom() };
            position.set((bounds.left(), edge, bounds.width(), above));
            active.set(selected());
            open.set(true);
        }
    };
    let choose = move |index| {
        if !disabled.get_untracked()
            && let Some((value, _)) = options.with_untracked(|items| items.get(index).cloned())
        {
            on_select.run(value);
        }
        open.set(false);
    };
    let keydown = move |event: leptos::ev::KeyboardEvent| {
        let key = event.key();
        if !open.get_untracked() {
            if matches!(key.as_str(), "ArrowDown" | "ArrowUp" | "Enter" | " ") {
                event.prevent_default();
                show();
            }
            return;
        }
        let last = options.with_untracked(Vec::len).saturating_sub(1);
        let next = match key.as_str() {
            "Escape" => {
                event.prevent_default();
                event.stop_propagation();
                open.set(false);
                return;
            }
            "Enter" | " " => {
                event.prevent_default();
                choose(active.get_untracked());
                return;
            }
            "ArrowDown" => (active.get_untracked() + 1).min(last),
            "ArrowUp" => active.get_untracked().saturating_sub(1),
            "Home" => 0,
            "End" => last,
            _ if key.chars().count() == 1 && !event.meta_key() && !event.ctrl_key() => {
                let prefix = key.to_lowercase();
                let Some(index) = options.with_untracked(|items| {
                    items
                        .iter()
                        .position(|(_, label)| label.to_lowercase().starts_with(&prefix))
                }) else {
                    return;
                };
                index
            }
            _ => return,
        };
        event.prevent_default();
        active.set(next);
    };

    Effect::new(move |_| {
        let index = active.get();
        if let Some(list) = list.get()
            && let Some(item) = list
                .query_selector(&format!("[data-option='{index}']"))
                .ok()
                .flatten()
        {
            let item = item.get_bounding_client_rect();
            let viewport = list.get_bounding_client_rect();
            let adjustment = if item.top() < viewport.top() {
                item.top() - viewport.top()
            } else {
                (item.bottom() - viewport.bottom()).max(0.0)
            };
            if adjustment != 0.0 {
                list.set_scroll_top(list.scroll_top() + adjustment.round() as i32);
            }
        }
    });

    view! {
        <button
            type="button"
            class="p-select desktop-select"
            class:p-select-open=open
            class:p-disabled=disabled
            node_ref=trigger
            role="combobox"
            aria-label=label
            aria-expanded=move || open.get().to_string()
            aria-controls=id.get_value()
            aria-activedescendant=move || open.get().then(|| format!("{}-{}", id.get_value(), active.get()))
            disabled=disabled
            on:click=move |_| if open.get_untracked() { open.set(false); } else { show(); }
            on:blur=move |_| open.set(false)
            on:keydown=keydown
        >
            <span class="p-select-label">{move || {
                value.with(|value| options.with(|items| {
                    items.iter().find(|(candidate, _)| candidate == value).map(|(_, label)| label.clone())
                }))
            }}</span>
            <span class="p-select-dropdown">{icon("chevron-down", "p-select-dropdown-icon")}</span>
        </button>
        <Show when=move || open.get() && !disabled.get()>
            <Portal>
                <div
                    class="p-select-overlay desktop-select-overlay"
                    style:left=move || format!("{}px", position.get().0)
                    style:top=move || format!("{}px", position.get().1)
                    style:min-width=move || format!("{}px", position.get().2)
                    style:transform=move || position.get().3.then_some("translateY(-100%)")
                    on:mousedown=|event| event.prevent_default()
                >
                    <ul role="listbox" id=id.get_value() aria-label=label class="p-select-list" node_ref=list>
                        {move || options.get().into_iter().enumerate().map(|(index, (option, label))| {
                            view! {
                                <li
                                    id=format!("{}-{index}", id.get_value())
                                    role="option"
                                    data-option=index
                                    class="p-select-option"
                                    class:p-focus=move || active.get() == index
                                    class:p-select-option-selected=move || value.with(|value| value == &option)
                                    aria-selected=move || (selected() == index).to_string()
                                    on:mouseenter=move |_| active.set(index)
                                    on:click=move |_| choose(index)
                                >{label}</li>
                            }
                        }).collect_view()}
                    </ul>
                </div>
            </Portal>
        </Show>
    }
}
