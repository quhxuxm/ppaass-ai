use std::collections::{HashMap, HashSet};

use crate::reactive::prelude::*;
use wasm_bindgen::JsCast;

use crate::components::{icon::icon, ui::tag};
use crate::desktop::{add_rules_and_restart, remove_rules_and_restart};
use crate::formatters::{dns_answer_label, dns_record_matches_filter, dns_status_label};
use crate::models::DnsResolutionRecord;
use crate::state::expect_state;

use super::dns_rules::{changes, covers, domain};

type DnsRecordIdentity = (u128, String, String, String);

#[derive(Clone, PartialEq, Eq)]
struct DnsRow {
    key: (DnsRecordIdentity, usize),
    record: DnsResolutionRecord,
}

pub(super) fn dns_records() -> Element {
    rsx! {
        DnsRecords {}
    }
}

#[component]
fn DnsRecords() -> Element {
    let state = expect_state();
    let filter = UiSignal::use_value(|| String::new());
    let selected = UiSignal::use_value(|| HashSet::<String>::new());
    let focused = UiSignal::use_value(|| false);
    let scrolled = UiSignal::use_value(|| false);
    let displayed = UiSignal::use_value(Vec::<DnsRow>::new);
    let list = DomRef::<web_sys::HtmlDivElement>::use_ref();
    let recent = use_memo(move || recent_rows(state.dns_records.get()));
    let pending = UiSignal::use_value(|| 0usize);
    use_effect(move || {
        let latest = recent();
        if focused.get() || scrolled.get() || !selected.with(HashSet::is_empty) {
            let count = displayed.with_untracked(|rows| {
                let current = rows.iter().map(|row| &row.key).collect::<HashSet<_>>();
                latest
                    .iter()
                    .filter(|row| !current.contains(&row.key))
                    .count()
            });
            pending.set(count);
        } else {
            displayed.set(latest);
            pending.set(0);
        }
    });

    let filtered = use_memo(move || {
        let query = filter.get();
        let existing = state.summary().direct_rules;
        displayed.with(|records| {
            records
                .iter()
                .filter(|row| {
                    let record = &row.record;
                    dns_record_matches_filter(record, &query)
                        || !query.trim().is_empty()
                            && ["已直连", "direct"]
                                .iter()
                                .any(|alias| alias.contains(query.trim()))
                            && existing.iter().any(|rule| covers(rule, &domain(record)))
                })
                .cloned()
                .collect::<Vec<_>>()
        })
    });
    let selectable = use_memo(move || {
        filtered.with(|records| {
            records
                .iter()
                .map(|row| domain(&row.record))
                .filter(|name| !name.is_empty())
                .collect::<HashSet<_>>()
        })
    });
    let all_selected = move || {
        selectable.with(|domains| {
            !domains.is_empty() && selected.with(|selected| domains.is_subset(selected))
        })
    };
    let rule_changes = use_memo(move || {
        let existing = state.summary().direct_rules;
        displayed.with(|rows| {
            selected
                .with(|selected| changes(rows.iter().map(|row| &row.record), selected, &existing))
        })
    });
    let toggle_all = move |_| {
        let all = all_selected();
        let selectable = selectable.peek().clone();
        selected.update(|selection| {
            if all {
                selection.retain(|domain| !selectable.contains(domain));
            } else {
                selection.extend(selectable);
            }
        });
    };
    let apply_rules = move |adding| {
        let (add, remove) = rule_changes.peek().clone();
        let rules = if adding { add } else { remove };
        if rules.is_empty() || state.busy.get_untracked() {
            return;
        }
        let submitted = selected.get_untracked();
        crate::bridge::spawn(async move {
            let saved = if adding {
                add_rules_and_restart(state, rules).await
            } else {
                remove_rules_and_restart(state, rules).await
            };
            if saved {
                selected.update(|domains| domains.retain(|domain| !submitted.contains(domain)));
            }
        });
    };
    let active = use_memo(move || state.summary().tun_proxy_dns);
    let any = use_memo(move || !displayed.with(Vec::is_empty));

    rsx! {
        div { class: "dns-records",
            if active() {
                if any() {
                    div { class: "dns-record-content",
                        div { class: "dns-filter-toolbar",
                            label { class: "dns-filter-search",
                                {icon("search", "")}
                                input {
                                    r#type: "search",
                                    autocomplete: "off",
                                    "aria-label": "过滤代理 DNS 记录",
                                    placeholder: "过滤域名、IP、客户端或状态",
                                    value: filter.get(),
                                    oninput: move |event: FormEvent| {
                                        let event = event.data().as_web_event();
                                        filter.set(event_target_value(&event))
                                    },
                                    onkeydown: move |event: KeyboardEvent| {
                                        let event = event.data().as_web_event();
                                        if event.key() == "Escape" {
                                            filter.set(String::new());
                                        }
                                    },
                                    class: "p-inputtext",

                                }
                            }
                            span {

                                {format!("显示 {} / {} 条", filtered.with(Vec::len), displayed.with(Vec::len))}
                            }
                        }
                        div { class: "dns-selection-toolbar",
                            span {

                                {
                                    rule_changes
                                        .with(|(add, remove)| {
                                            format!(
                                                "已选 {} · 待添加 {} 条 · 待移出 {} 条",
                                                selected.with(HashSet::len),
                                                add.len(),
                                                remove.len(),
                                            )
                                        })
                                }
                                {
                                    {
                                        let count = pending.get();
                                        (count != 0).then(|| rsx! {
                                            em { {format!(" · {count} 条新记录待更新")} }
                                        })
                                    }
                                }
                            }
                            button {
                                disabled: selectable.with(HashSet::is_empty),
                                onclick: move |event: MouseEvent| (toggle_all)(event.data().as_web_event()),
                                class: "p-button p-button-secondary p-button-small",
                                {
                                    match (filter.with(|filter| filter.trim().is_empty()), all_selected()) {
                                        (true, true) => "清空",
                                        (true, false) => "全选",
                                        (false, true) => "取消结果",
                                        (false, false) => "全选结果",
                                    }
                                }
                            }
                            button {
                                disabled: state.busy.get() || rule_changes.with(|(add, _)| add.is_empty()),
                                onclick: move |_| { apply_rules(true) },
                                class: "p-button p-button-primary p-button-small",
                                {
                                    if state.agent.with(|agent| agent.running) {
                                        "添加并重启"
                                    } else {
                                        "添加"
                                    }
                                }
                            }
                            button {
                                disabled: state.busy.get() || rule_changes.with(|(_, remove)| remove.is_empty()),
                                onclick: move |_| { apply_rules(false) },
                                class: "p-button p-button-danger p-button-small",
                                {
                                    if state.agent.with(|agent| agent.running) {
                                        "移出并重启"
                                    } else {
                                        "移出"
                                    }
                                }
                            }
                        }
                        div { class: "dns-record-frame",
                            div {
                                onmounted: move |event: MountedEvent| (list).mount(event.data().as_web_event()),
                                onscroll: move |_| {
                                    {
                                        if let Some(list) = list.get_untracked() {
                                            scrolled.set(list.scroll_top() > 4);
                                        }
                                    }
                                },
                                onfocusin: move |_| focused.set(true),
                                onfocusout: move |event: FocusEvent| {
                                    let event = event.data().as_web_event();
                                    {
                                        let inside = event
                                            .related_target()
                                            .and_then(|node| node.dyn_into::<web_sys::Node>().ok())
                                            .is_some_and(|node| {
                                                list.get_untracked().is_some_and(|list| list.contains(Some(&node)))
                                            });
                                        if !inside {
                                            focused.set(false);
                                        }
                                    }
                                },
                                class: "dns-record-list",
                                if filtered.with(Vec::is_empty) {
                                    div { class: "dns-filter-empty",
                                        {icon("search", "")}
                                        span { "没有符合过滤条件的 DNS 记录" }
                                    }
                                }
                                for row in filtered() {
                                    Fragment { key: "{row.key:?}", {dns_row(row.record, selected)} }
                                }
                            }
                        }
                    }
                } else {
                    {empty_dns("globe", "等待经过代理的 DNS 请求")}
                }
            } else {
                {empty_dns("info", "代理 DNS 未启用")}
            }
        }
    }
}

fn recent_rows(mut records: Vec<DnsResolutionRecord>) -> Vec<DnsRow> {
    records.sort_by_key(|record| std::cmp::Reverse(record.timestamp_ms));
    let mut occurrences = HashMap::new();
    records
        .into_iter()
        .take(80)
        .map(|record| {
            let identity = (
                record.timestamp_ms,
                record.client.clone(),
                record.query.clone(),
                record.record_type.clone(),
            );
            // Equal timestamps retain their arrival order. Assign keys before filtering.
            let occurrence = occurrences.entry(identity.clone()).or_insert(0);
            let key = (identity, *occurrence);
            *occurrence += 1;
            DnsRow { key, record }
        })
        .collect()
}

fn empty_dns(glyph: &'static str, message: &'static str) -> Element {
    rsx! {
        div { class: "dns-empty",
            {icon(glyph, "")}
            span { {message} }
        }
    }
}

fn dns_row(record: DnsResolutionRecord, selected: UiSignal<HashSet<String>>) -> Element {
    let state = expect_state();
    let domain = domain(&record);
    let keyboard_domain = domain.clone();
    let checkbox_domain = domain.clone();
    let direct = state
        .summary()
        .direct_rules
        .iter()
        .any(|rule| covers(rule, &domain));
    let checked = selected.with(|selected| selected.contains(&domain));
    let toggle = move |domain: &str| {
        if !domain.is_empty() {
            selected.update(|selected| {
                if !selected.remove(domain) {
                    selected.insert(domain.to_owned());
                }
            });
        }
    };
    let query_title = record.query.clone();
    let answers = dns_answer_label(&record);
    let answers_title = record.answers.join(", ");
    let record_type = record.record_type;
    let status = dns_status_label(&record.status);
    let ok = record.status == "NOERROR";
    let duration = record.duration_ms.max(1);
    rsx! {
        div {
            role: "checkbox",
            tabindex: "0",
            "aria-checked": checked.to_string(),
            title: if direct { "该域名已在直连规则中，点击选择后可移出" } else { "点击选择该域名" },
            onclick: move |_| { toggle(&domain) },
            onkeydown: move |event: KeyboardEvent| {
                let event = event.data().as_web_event();
                if matches!(event.key().as_str(), "Enter" | " ") {
                    event.prevent_default();
                    toggle(&keyboard_domain);
                }
            },
            class: classes("dns-record-row interactive", &[("selected", checked), ("direct", direct)]),
            input {
                r#type: "checkbox",
                tabindex: "-1",
                "aria-hidden": "true",
                checked,
                onclick: move |event: MouseEvent| event.stop_propagation(),
                onchange: move |_| { toggle(&checkbox_domain) },
                class: "dns-record-checkbox",

            }
            div { class: "dns-record-main",
                strong { title: query_title, {record.query} }
                span { title: answers_title, {answers} }
            }
            div { class: "dns-record-meta",
                div { class: "dns-record-tags",
                    if direct {
                        {tag("已直连".into(), "info")}
                    }
                    {
                        (record.resolver == "agent-cache").then(|| tag("缓存命中".into(), "success"))
                    }
                    {(record.resolver == "agent-direct").then(|| tag("直连解析".into(), "info"))}
                    {(record.resolver == "system").then(|| tag("系统 DNS".into(), "warn"))}
                    {tag(record_type, "secondary")}
                }
                div { class: "dns-record-result",
                    span { class: classes("dns-status", &[("ok", ok), ("warn", !ok)]),
                        {status}
                    }
                    span { {format!("· {duration} ms")} }
                }
            }
        }
    }
}
