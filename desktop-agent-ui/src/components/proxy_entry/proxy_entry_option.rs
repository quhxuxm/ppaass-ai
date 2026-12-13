use super::{Selection, default_source};
use crate::components::icon::icon;
use crate::models::ProxyEntry;
use crate::reactive::prelude::*;

pub(super) fn entry_option(entry: ProxyEntry, active: bool, selection: Selection) -> Element {
    let id = entry.proxy_entry_id.clone();
    let key_id = id.clone();
    let speed_test_id = id.clone();
    let option_id = id.clone();
    let source_ips = entry.outbound_source_ips.clone();
    let default_ip = default_source(&entry);
    let selected_ip = selection
        .pending_sources
        .with(|sources| sources.get(&id).cloned())
        .unwrap_or_else(|| default_ip.clone());
    let multiple_source_ips = source_ips.len() > 1;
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
    let click_default_ip = default_ip.clone();
    let key_default_ip = default_ip;
    rsx! {
        div {
            role: "checkbox",
            "aria-checked": checked.to_string(),
            tabindex: "0",
            onclick: move |_| { selection.toggle(&id, &click_default_ip) },
            onkeydown: move |event: KeyboardEvent| {
                let event = event.data().as_web_event();
                {
                    if matches!(event.key().as_str(), "Enter" | " ") {
                        event.prevent_default();
                        selection.toggle(&key_id, &key_default_ip);
                    }
                }
            },
            class: classes(
                "proxy-entry-option",
                &[("current", active), ("pending", checked != active)],
            ),
            span { class: "proxy-entry-icon large", {icon(glyph, "")} }
            div { class: "proxy-entry-body",
                div { class: "proxy-entry-head",
                    strong { {entry.label} }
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
                }
                span { class: "proxy-entry-description", {entry.description} }
                div { class: "proxy-entry-footer",
                    span { class: "proxy-entry-source-line",
                        {
                            if !source_ips.is_empty() {
                                let source_ip_id = option_id.clone();
                                Some(rsx! {
                                    span {
                                        class: "proxy-entry-source-picker",
                                        onclick: move |event: MouseEvent| event.stop_propagation(),
                                        onkeydown: move |event: KeyboardEvent| event.stop_propagation(),
                                        span { class: "proxy-entry-source-label", "出口" }
                                        if multiple_source_ips {
                                            select {
                                                value: selected_ip.clone(),
                                                "aria-label": "出口 IP",
                                                onchange: move |event: FormEvent| {
                                                    event.stop_propagation();
                                                    let value = event_target_value(&event.data().as_web_event());
                                                    selection.set_source(&source_ip_id, value);
                                                },
                                                for source_ip in source_ips.iter() {
                                                    option {
                                                        value: source_ip.clone(),
                                                        selected: source_ip == &selected_ip,
                                                        {source_ip.clone()}
                                                    }
                                                }
                                            }
                                        } else {
                                            span { class: "proxy-entry-source-static", {selected_ip} }
                                        }
                                    }
                                })
                            } else {
                                None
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
                }
            }
        }
    }
}
