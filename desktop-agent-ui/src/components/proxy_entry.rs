use std::collections::HashMap;

use crate::reactive::prelude::*;
use serde_json::json;

use crate::bridge::{invoke, spawn};
use crate::desktop::refresh_agent;
use crate::formatters::format_rate;
use crate::models::{ProxyEntry, ProxyEntrySelection, ProxyEntrySpeedResult};
use crate::state::expect_state;

use super::icon::icon;

#[derive(Clone, Copy)]
struct Selection {
    entries: UiSignal<ProxyEntrySelection>,
    pending: UiSignal<Vec<String>>,
    loading: UiSignal<bool>,
    switching: UiSignal<bool>,
    testing: UiSignal<Option<String>>,
    speeds: UiSignal<HashMap<String, String>>,
    error: UiSignal<String>,
}

impl Selection {
    fn new() -> Self {
        Self {
            entries: UiSignal::new(ProxyEntrySelection::default()),
            pending: UiSignal::new(Vec::new()),
            loading: UiSignal::new(false),
            switching: UiSignal::new(false),
            testing: UiSignal::new(None),
            speeds: UiSignal::new(HashMap::new()),
            error: UiSignal::new(String::new()),
        }
    }

    async fn load(self) {
        self.error.set(String::new());
        self.loading.set(true);
        match invoke::<ProxyEntrySelection>("get_agent_proxy_entries", json!({})).await {
            Ok(entries) => {
                self.pending.set(entries.selected_proxy_entry_ids.clone());
                self.entries.set(entries);
            }
            Err(error) => {
                self.pending.set(Vec::new());
                self.entries.set(ProxyEntrySelection::default());
                self.error.set(error);
            }
        }
        self.loading.set(false);
    }

    fn can_confirm(self) -> bool {
        if self.loading.get() || self.switching.get() || self.testing.with(Option::is_some) {
            return false;
        }
        self.pending.with(|pending| {
            !pending.is_empty()
                && self.entries.with(|entries| {
                    let selected = &entries.selected_proxy_entry_ids;
                    pending.len() != selected.len()
                        || pending.iter().any(|id| !selected.contains(id))
                })
        })
    }

    fn toggle(self, id: &str) {
        if self.switching.get_untracked() {
            return;
        }
        self.pending.update(|ids| {
            if let Some(index) = ids.iter().position(|candidate| candidate == id) {
                ids.remove(index);
            } else {
                ids.push(id.to_string());
            }
        });
    }

    async fn test(self, id: String) {
        if self.testing.with_untracked(Option::is_some) || self.switching.get_untracked() {
            return;
        }
        self.testing.set(Some(id.clone()));
        let result = invoke::<ProxyEntrySpeedResult>(
            "speed_test_agent_proxy_entry",
            json!({ "proxyEntryId": &id }),
        )
        .await;
        let label = match result {
            Ok(result) => format!(
                "{} ms · {}",
                result.latency_ms,
                format_rate(result.bytes_per_second)
            ),
            Err(error) => error,
        };
        self.speeds.update(|speeds| {
            speeds.insert(id, label);
        });
        self.testing.set(None);
    }
}

pub fn proxy_entry_selector() -> Element {
    rsx! {
        ProxyEntrySelector {}
    }
}

#[component]
fn ProxyEntrySelector() -> Element {
    let state = expect_state();
    let selection = use_hook(Selection::new);
    let dialog = DomRef::<web_sys::HtmlDialogElement>::use_ref();
    let open = move |_| {
        if let Some(dialog) = dialog.get_untracked() {
            if dialog.show_modal().is_ok() {
                spawn(selection.load());
            }
        }
    };
    let close = move |_| {
        if let Some(dialog) = dialog.get_untracked() {
            dialog.close();
        }
    };
    let confirm = move |_| {
        if !selection.can_confirm() {
            return;
        }
        selection.error.set(String::new());
        selection.switching.set(true);
        let pending = selection.pending.get_untracked();
        spawn(async move {
            let result = invoke::<ProxyEntrySelection>(
                "select_agent_proxy_entry_command",
                json!({ "proxyEntryIds": pending }),
            )
            .await;
            selection.switching.set(false);
            match result {
                Ok(entries) => {
                    selection.entries.set(entries);
                    if let Some(dialog) = dialog.get_untracked() {
                        dialog.close();
                    }
                    refresh_agent(state).await;
                }
                Err(error) => selection.error.set(error),
            }
        });
    };

    rsx! {
        button {
            onclick: move |event: MouseEvent| (open)(event.data().as_web_event()),
            class: "p-button p-button-outlined p-button-secondary proxy-entry-trigger",
            {icon("server", "p-button-icon")}
            span { class: "p-button-label", "节点" }
        }
        dialog {
            onmounted: move |event: MountedEvent| (dialog).mount(event.data().as_web_event()),
            "aria-labelledby": "proxy-entry-title",
            oncancel: move |event: CancelEvent| {
                let event: web_sys::Event = event.data().as_web_event();
                {
                    if selection.switching.get_untracked() {
                        event.prevent_default();
                    }
                }
            },
            class: "p-dialog proxy-entry-dialog",
            header { class: "p-dialog-header",
                div { class: "proxy-entry-dialog-heading",
                    span { {icon("network", "")} }
                    div {

                        h2 { id: "proxy-entry-title", "选择 Proxy Entry" }
                        p { "已选节点置顶；可同时选择多个，至少保留一个" }
                    }
                }
                button {
                    "aria-label": "关闭",
                    disabled: selection.switching.get(),
                    onclick: move |event: MouseEvent| (close)(event.data().as_web_event()),
                    class: "p-button p-button-text p-button-rounded p-button-icon-only dialog-close",
                    {icon("close", "p-button-icon")}
                }
            }
            div { class: "p-dialog-content",
                {
                    (|| {
                        if selection.loading.get() {
                            return rsx! {
                                div { class: "proxy-entry-loading",
                                    {icon("loader", "app-icon-spin")}
                                    span { "正在同步可用节点" }
                                }
                            };
                        }
                        let mut entries = selection.entries.get();
                        if entries.entries.is_empty() {
                            return rsx! {
                                div { class: "proxy-entry-empty",
                                    {icon("server", "")}
                                    strong { "暂无可用 Proxy Entry" }
                                }
                            };
                        }
                        let current = &entries.selected_proxy_entry_ids;
                        entries
                            .entries
                            .sort_by_key(|entry| !current.contains(&entry.proxy_entry_id));
                        rsx! {
                            div {
                                role: "group",
                                "aria-label": "可用 Proxy Entry",
                                class: "proxy-entry-list",
                                {
                                    entries
                                        .entries
                                        .into_iter()
                                        .map(|entry| {
                                            let active = current.contains(&entry.proxy_entry_id);
                                            entry_option(entry, active, selection)
                                        })
                                        .into_iter()
                                }
                            }
                        }
                    })()
                }
                {
                    {
                        let error = selection.error.get();
                        (!error.is_empty()).then(|| rsx! {
                            p { role: "alert", class: "proxy-entry-error", {error} }
                        })
                    }
                }
            }
            footer { class: "p-dialog-footer",
                button {
                    disabled: selection.switching.get(),
                    onclick: move |event: MouseEvent| (close)(event.data().as_web_event()),
                    class: "p-button p-button-secondary p-button-text",
                    "取消"
                }
                button {
                    disabled: !selection.can_confirm(),
                    onclick: move |event: MouseEvent| (confirm)(event.data().as_web_event()),
                    class: "p-button",
                    {if selection.switching.get() { "正在切换…" } else { "确认切换" }}
                }
            }
        }
    }
}

fn entry_option(entry: ProxyEntry, active: bool, selection: Selection) -> Element {
    let id = entry.proxy_entry_id;
    let key_id = id.clone();
    let speed_test_id = id.clone();
    let checked = selection.pending.with(|pending| pending.contains(&id));
    let testing = selection.testing.with(|value| value.as_ref() == Some(&id));
    let speed = selection.speeds.with(|speeds| speeds.get(&id).cloned());
    let show_speed = testing || speed.is_some();
    let online = entry.online != Some(false);
    let icons = [
        "building",
        "globe",
        "cloud",
        "radio-tower",
        "map-pin",
        "server",
    ];
    let hash = entry.icon_key.chars().fold(0i32, |hash, glyph| {
        hash.wrapping_mul(31).wrapping_add(glyph as i32)
    });
    let glyph = icons[hash.unsigned_abs() as usize % icons.len()];
    rsx! {
        div {
            role: "checkbox",
            "aria-checked": checked.to_string(),
            tabindex: "0",
            onclick: move |_| { selection.toggle(&id) },
            onkeydown: move |event: KeyboardEvent| {
                let event = event.data().as_web_event();
                {
                    if matches!(event.key().as_str(), "Enter" | " ") {
                        event.prevent_default();
                        selection.toggle(&key_id);
                    }
                }
            },
            class: classes(
                "proxy-entry-option",
                &[("current", active), ("pending", checked != active)],
            ),
            span { class: "proxy-entry-icon large", {icon(glyph, "")} }
            span { class: "proxy-entry-option-copy",
                strong { {entry.label} }
                span { {entry.description} }
                span { class: "proxy-entry-meta-line",
                    i { class: classes("", &[("offline", !online)]) }
                    {if online { "在线" } else { "状态未知" }}
                    em { class: classes("", &[("visible", active || checked)]),
                        {
                            match (active, checked) {
                                (true, true) => "当前",
                                (true, false) => "待停用",
                                (false, true) => "待启用",
                                (false, false) => "节点状态",
                            }
                        }
                    }
                }
                span { class: classes("proxy-entry-speed-result", &[("visible", show_speed)]),
                    {
                        if testing {
                            "正在测速…".into()
                        } else {
                            speed.unwrap_or_else(|| "测速结果".into())
                        }
                    }
                }
            }
            span { class: "proxy-entry-actions",
                button {
                    disabled: selection.switching.get() || selection.testing.with(Option::is_some),
                    onkeydown: move |event: KeyboardEvent| event.stop_propagation(),
                    onclick: move |event: MouseEvent| {
                        event.stop_propagation();
                        spawn(selection.test(speed_test_id.clone()));
                    },
                    class: "p-button p-button-sm p-button-secondary p-button-outlined",
                    {if testing { "测速中" } else { "测速" }}
                }
            }
        }
    }
}
