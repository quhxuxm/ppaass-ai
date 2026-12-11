use std::collections::HashSet;

use leptos::prelude::*;
use wasm_bindgen::JsCast;

use crate::components::{icon::icon, ui::tag};
use crate::desktop::{add_rules_and_restart, remove_rules_and_restart};
use crate::formatters::{dns_answer_label, dns_record_matches_filter, dns_status_label};
use crate::models::DnsResolutionRecord;
use crate::state::expect_state;

use super::dns_rules::{changes, covers, domain};

pub(super) fn dns_records() -> impl IntoView {
    let state = expect_state();
    let filter = RwSignal::new(String::new());
    let selected = RwSignal::new(HashSet::<String>::new());
    let focused = RwSignal::new(false);
    let scrolled = RwSignal::new(false);
    let displayed = RwSignal::new(Vec::<DnsResolutionRecord>::new());
    let list = NodeRef::<leptos::html::Div>::new();
    let recent = Signal::derive(move || {
        let mut records = state.dns_records.get();
        records.sort_by_key(|record| std::cmp::Reverse(record.timestamp_ms));
        records.truncate(80);
        records
    });
    let pending = RwSignal::new(0usize);
    Effect::new(move |_| {
        let latest = recent.get();
        if focused.get() || scrolled.get() || !selected.with(HashSet::is_empty) {
            let count = displayed.with_untracked(|records| {
                let current = records.iter().map(record_key).collect::<HashSet<_>>();
                latest
                    .iter()
                    .filter(|record| !current.contains(&record_key(record)))
                    .count()
            });
            pending.set(count);
        } else {
            displayed.set(latest);
            pending.set(0);
        }
    });

    let filtered = Signal::derive(move || {
        let query = filter.get();
        let existing = state.summary().direct_rules;
        displayed.with(|records| {
            records
                .iter()
                .filter(|record| {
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
    let selectable = Signal::derive(move || {
        filtered.with(|records| {
            records
                .iter()
                .map(domain)
                .filter(|name| !name.is_empty())
                .collect::<HashSet<_>>()
        })
    });
    let all_selected = move || {
        selectable.with(|domains| {
            !domains.is_empty() && selected.with(|selected| domains.is_subset(selected))
        })
    };
    let rule_changes = Memo::new(move |_| {
        let existing = state.summary().direct_rules;
        displayed.with(|records| selected.with(|selected| changes(records, selected, &existing)))
    });
    let toggle_all = move |_| {
        let all = all_selected();
        let selectable = selectable.get_untracked();
        selected.update(|selection| {
            if all {
                selection.retain(|domain| !selectable.contains(domain));
            } else {
                selection.extend(selectable);
            }
        });
    };
    let apply_rules = move |adding| {
        let (add, remove) = rule_changes.get_untracked();
        let rules = if adding { add } else { remove };
        if rules.is_empty() || state.busy.get_untracked() {
            return;
        }
        selected.set(HashSet::new());
        crate::bridge::spawn(async move {
            if adding {
                add_rules_and_restart(state, rules).await;
            } else {
                remove_rules_and_restart(state, rules).await;
            }
        });
    };
    let active = Memo::new(move |_| state.summary().tun_proxy_dns);
    let any = Memo::new(move |_| !displayed.with(Vec::is_empty));

    view! {
        <div class="dns-records">
            <Show when=move || active.get() fallback=|| empty_dns("info", "代理 DNS 未启用")>
                <Show when=move || any.get() fallback=|| empty_dns("globe", "等待经过代理的 DNS 请求")>
                    <div class="dns-record-content">
                        <div class="dns-filter-toolbar">
                            <label class="dns-filter-search">
                                {icon("search", "")}
                                <input type="search" class="p-inputtext" autocomplete="off"
                                    aria-label="过滤代理 DNS 记录" placeholder="过滤域名、IP、客户端或状态"
                                    prop:value=filter on:input=move |event| filter.set(event_target_value(&event))
                                    on:keydown=move |event| if event.key() == "Escape" { filter.set(String::new()); } />
                            </label>
                            <span>{move || format!("显示 {} / {} 条", filtered.with(Vec::len), displayed.with(Vec::len))}</span>
                        </div>
                        <div class="dns-selection-toolbar">
                            <span>
                                {move || rule_changes.with(|(add, remove)| format!(
                                    "已选 {} · 待添加 {} 条 · 待移出 {} 条",
                                    selected.with(HashSet::len), add.len(), remove.len()
                                ))}
                                {move || { let count = pending.get();
                                    (count != 0).then(|| view! { <em>{format!(" · {count} 条新记录待更新")}</em> })
                                }}
                            </span>
                            <button class="p-button p-button-secondary p-button-small"
                                disabled=move || selectable.with(HashSet::is_empty) on:click=toggle_all>
                                {move || match (filter.with(|filter| filter.trim().is_empty()), all_selected()) {
                                    (true, true) => "清空", (true, false) => "全选",
                                    (false, true) => "取消结果", (false, false) => "全选结果",
                                }}
                            </button>
                            <button class="p-button p-button-primary p-button-small"
                                disabled=move || state.busy.get() || rule_changes.with(|(add, _)| add.is_empty())
                                on:click=move |_| apply_rules(true)>
                                {move || if state.agent.with(|agent| agent.running) { "添加并重启" } else { "添加" }}
                            </button>
                            <button class="p-button p-button-danger p-button-small"
                                disabled=move || state.busy.get() || rule_changes.with(|(_, remove)| remove.is_empty())
                                on:click=move |_| apply_rules(false)>
                                {move || if state.agent.with(|agent| agent.running) { "移出并重启" } else { "移出" }}
                            </button>
                        </div>
                        <div class="dns-record-frame">
                            <div class="dns-record-list" node_ref=list
                                on:scroll=move |_| { if let Some(list) = list.get_untracked() { scrolled.set(list.scroll_top() > 4); } }
                                on:focusin=move |_| focused.set(true)
                                on:focusout=move |event| {
                                    let inside = event.related_target().and_then(|node| node.dyn_into::<web_sys::Node>().ok())
                                        .is_some_and(|node| list.get_untracked().is_some_and(|list| list.contains(Some(&node))));
                                    if !inside { focused.set(false); }
                                }>
                                <Show when=move || filtered.with(Vec::is_empty)>
                                    <div class="dns-filter-empty">
                                        {icon("search", "")}<span>"没有符合过滤条件的 DNS 记录"</span>
                                    </div>
                                </Show>
                                <For each=move || filtered.get() key=record_key children=move |record| dns_row(record, selected) />
                            </div>
                        </div>
                    </div>
                </Show>
            </Show>
        </div>
    }
}

fn record_key(record: &DnsResolutionRecord) -> (u128, String, String, String) {
    (
        record.timestamp_ms,
        record.client.clone(),
        record.query.clone(),
        record.record_type.clone(),
    )
}

fn empty_dns(glyph: &'static str, message: &'static str) -> impl IntoView {
    view! { <div class="dns-empty">{icon(glyph, "")}<span>{message}</span></div> }
}

fn dns_row(record: DnsResolutionRecord, selected: RwSignal<HashSet<String>>) -> impl IntoView {
    let state = expect_state();
    let domain = StoredValue::new(domain(&record));
    let direct = move || {
        domain.with_value(|domain| {
            state
                .summary()
                .direct_rules
                .iter()
                .any(|rule| covers(rule, domain))
        })
    };
    let checked =
        move || domain.with_value(|domain| selected.with(|selected| selected.contains(domain)));
    let toggle = move || {
        domain.with_value(|domain| {
            if !domain.is_empty() {
                selected.update(|selected| {
                    if !selected.remove(domain) {
                        selected.insert(domain.clone());
                    }
                });
            }
        })
    };
    let query_title = record.query.clone();
    let answers = dns_answer_label(&record);
    let answers_title = record.answers.join(", ");
    let record_type = record.record_type;
    let status = dns_status_label(&record.status);
    let ok = record.status == "NOERROR";
    let duration = record.duration_ms.max(1);
    view! {
        <div class="dns-record-row interactive" class:selected=checked class:direct=direct role="checkbox"
            tabindex="0" aria-checked=move || checked().to_string()
            title=move || if direct() { "该域名已在直连规则中，点击选择后可移出" } else { "点击选择该域名" }
            on:click=move |_| toggle()
            on:keydown=move |event| if matches!(event.key().as_str(), "Enter" | " ") { event.prevent_default(); toggle(); }>
            <input class="dns-record-checkbox" type="checkbox" tabindex="-1" aria-hidden="true" prop:checked=checked
                on:click=|event| event.stop_propagation() on:change=move |_| toggle() />
            <div class="dns-record-main">
                <strong title=query_title>{record.query}</strong>
                <span title=answers_title>{answers}</span>
            </div>
            <div class="dns-record-meta">
                <div class="dns-record-tags">
                    <Show when=direct>{tag("已直连".into(), "info")}</Show>
                    {(record.resolver == "agent-cache").then(|| tag("缓存命中".into(), "success"))}
                    {(record.resolver == "agent-direct").then(|| tag("直连解析".into(), "info"))}
                    {(record.resolver == "system").then(|| tag("系统 DNS".into(), "warn"))}
                    {tag(record_type, "secondary")}
                </div>
                <div class="dns-record-result">
                    <span class="dns-status" class:ok=ok class:warn=!ok>{status}</span>
                    <span>{format!("· {duration} ms")}</span>
                </div>
            </div>
        </div>
    }
}
