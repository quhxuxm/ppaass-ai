use std::collections::HashMap;

use leptos::{html, portal::Portal, prelude::*};
use serde_json::json;

use crate::bridge::{invoke, spawn};
use crate::desktop::refresh_agent;
use crate::formatters::format_rate;
use crate::models::{ProxyEntry, ProxyEntrySelection, ProxyEntrySpeedResult};
use crate::state::expect_state;

use super::icon::icon;

#[derive(Clone, Copy)]
struct Selection {
    entries: RwSignal<ProxyEntrySelection>,
    pending: RwSignal<Vec<String>>,
    loading: RwSignal<bool>,
    switching: RwSignal<bool>,
    testing: RwSignal<Option<String>>,
    speeds: RwSignal<HashMap<String, String>>,
    error: RwSignal<String>,
}

impl Selection {
    fn new() -> Self {
        Self {
            entries: RwSignal::new(ProxyEntrySelection::default()),
            pending: RwSignal::new(Vec::new()),
            loading: RwSignal::new(false),
            switching: RwSignal::new(false),
            testing: RwSignal::new(None),
            speeds: RwSignal::new(HashMap::new()),
            error: RwSignal::new(String::new()),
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

pub fn proxy_entry_selector() -> impl IntoView {
    let state = expect_state();
    let selection = Selection::new();
    let dialog = NodeRef::<html::Dialog>::new();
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

    view! {
        <button class="p-button p-button-outlined p-button-secondary proxy-entry-trigger" on:click=open>
            {icon("server", "p-button-icon")}
            <span class="p-button-label">"节点"</span>
        </button>
        <Portal>
        <dialog
            node_ref=dialog
            class="p-dialog proxy-entry-dialog"
            aria-labelledby="proxy-entry-title"
            on:cancel=move |event: web_sys::Event| {
                if selection.switching.get_untracked() { event.prevent_default(); }
            }
        >
            <header class="p-dialog-header">
                <div class="proxy-entry-dialog-heading">
                    <span>{icon("network", "")}</span>
                    <div>
                        <h2 id="proxy-entry-title">"选择 Proxy Entry"</h2>
                        <p>"已选节点置顶；可同时选择多个，至少保留一个"</p>
                    </div>
                </div>
                <button class="p-button p-button-text p-button-rounded p-button-icon-only dialog-close"
                    aria-label="关闭" disabled=selection.switching on:click=close>
                    {icon("close", "p-button-icon")}
                </button>
            </header>
            <div class="p-dialog-content">
                {move || {
                    if selection.loading.get() {
                        return view! {
                            <div class="proxy-entry-loading">
                                {icon("loader", "app-icon-spin")}
                                <span>"正在同步可用节点"</span>
                            </div>
                        }.into_any();
                    }
                    let mut entries = selection.entries.get();
                    if entries.entries.is_empty() {
                        return view! {
                            <div class="proxy-entry-empty">
                                {icon("server", "")}
                                <strong>"暂无可用 Proxy Entry"</strong>
                            </div>
                        }.into_any();
                    }
                    let current = &entries.selected_proxy_entry_ids;
                    entries.entries.sort_by_key(|entry| !current.contains(&entry.proxy_entry_id));
                    view! {
                        <div class="proxy-entry-list" role="group" aria-label="可用 Proxy Entry">
                            {entries.entries.into_iter().map(|entry| {
                                let active = current.contains(&entry.proxy_entry_id);
                                entry_option(entry, active, selection)
                            }).collect_view()}
                        </div>
                    }.into_any()
                }}
                {move || {
                    let error = selection.error.get();
                    (!error.is_empty()).then(|| view! { <p class="proxy-entry-error" role="alert">{error}</p> })
                }}
            </div>
            <footer class="p-dialog-footer">
                <button class="p-button p-button-secondary p-button-text" disabled=selection.switching on:click=close>"取消"</button>
                <button class="p-button" disabled=move || !selection.can_confirm() on:click=confirm>
                    {move || if selection.switching.get() { "正在切换…" } else { "确认切换" }}
                </button>
            </footer>
        </dialog>
        </Portal>
    }
}

fn entry_option(entry: ProxyEntry, active: bool, selection: Selection) -> impl IntoView {
    let id = StoredValue::new(entry.proxy_entry_id);
    let checked =
        move || id.with_value(|id| selection.pending.with(|pending| pending.contains(id)));
    let testing =
        move || id.with_value(|id| selection.testing.with(|value| value.as_ref() == Some(id)));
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
    view! {
        <div
            class="proxy-entry-option"
            class:current=active
            class:pending=move || checked() != active
            role="checkbox"
            aria-checked=move || checked().to_string()
            tabindex="0"
            on:click=move |_| id.with_value(|id| selection.toggle(id))
            on:keydown=move |event| {
                if matches!(event.key().as_str(), "Enter" | " ") {
                    event.prevent_default();
                    id.with_value(|id| selection.toggle(id));
                }
            }
        >
            <span class="proxy-entry-icon large">{icon(glyph, "")}</span>
            <span class="proxy-entry-option-copy">
                <strong>{entry.label}</strong>
                <span>{entry.description}</span>
                <span class="proxy-entry-meta-line">
                    <i class:offline=!online></i>
                    {if online { "在线" } else { "状态未知" }}
                    <em class:visible=move || active || checked()>
                        {move || match (active, checked()) {
                            (true, true) => "当前", (true, false) => "待停用",
                            (false, true) => "待启用", (false, false) => "节点状态",
                        }}
                    </em>
                </span>
                <span class="proxy-entry-speed-result" class:visible=move || {
                    testing() || id.with_value(|id| selection.speeds.with(|speeds| speeds.contains_key(id)))
                }>
                    {move || if testing() { "正在测速…".into() } else {
                        id.with_value(|id| selection.speeds.with(|speeds| speeds.get(id).cloned()))
                            .unwrap_or_else(|| "测速结果".into())
                    }}
                </span>
            </span>
            <span class="proxy-entry-actions">
                <button
                    class="p-button p-button-sm p-button-info p-button-outlined"
                    disabled=move || selection.switching.get() || selection.testing.with(Option::is_some)
                    on:keydown=|event| event.stop_propagation()
                    on:click=move |event| {
                        event.stop_propagation();
                        spawn(selection.test(id.get_value()));
                    }
                >{move || if testing() { "测速中" } else { "测速" }}</button>
            </span>
        </div>
    }
}
