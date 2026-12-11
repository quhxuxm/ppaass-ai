use leptos::prelude::*;
use serde_json::json;

use crate::components::icon::icon;
use crate::components::ui::{number_input, select_input, text_field};
use crate::desktop;
use crate::state::expect_state;

const PRESETS: [(&str, &str, &[&str]); 4] = [
    ("本机", "monitor", &["localhost", "127.0.0.0/8", "::1"]),
    (
        "私网",
        "building",
        &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
    ),
    ("中国", "map-pin", &["*.cn"]),
    ("Microsoft", "cloud", &["*.microsoft.com", "*.bing.com"]),
];

pub fn routing_view() -> impl IntoView {
    let state = expect_state();
    let summary = Memo::new(move |_| state.summary());
    let locked = move || state.config_locked();
    let threads_disabled = move || locked() || !state.can_edit_runtime_threads();

    let add_draft = move |_| {
        let draft = state.rule_draft.get_untracked();
        if draft.trim().is_empty() {
            return;
        }
        let mut rules = state.summary().direct_rules;
        rules.push(draft);
        desktop::set_direct_rules(state, rules, false);
        state.rule_draft.set(String::new());
        state.active_tab.set(crate::models::TabKey::Routing);
    };
    let add_preset = move |rules: Vec<String>| {
        let mut current = state.summary().direct_rules;
        current.extend(rules);
        desktop::set_direct_rules(state, current, false);
    };
    let remove_rule = move |rule: String| {
        let rules: Vec<String> = state
            .summary()
            .direct_rules
            .into_iter()
            .filter(|item| item != &rule)
            .collect();
        desktop::set_direct_rules(state, rules, false);
    };

    view! {
        <div class="content-grid">
            <section class="card-group span-12">
                <div class="card-group-heading">
                    <div>
                        <h2>"系统运行参数"</h2>
                        <p>{move || format!(
                            "{} · {} 线程",
                            summary.get().log_level,
                            summary.get().effective_runtime_threads,
                        )}</p>
                    </div>
                    <span class="p-tag p-tag-secondary">"全局"</span>
                </div>
                <div class="panel p-card">
                    <h2>"运行参数"</h2>
                    <div class="field-pair">
                        <label class="field">
                            <span>{icon("scroll-text", "")}"日志"</span>
                            {select_input(
                                summary.get().log_level,
                                ["trace", "debug", "info", "warn", "error"]
                                    .into_iter()
                                    .map(|value| (value.to_string(), value.to_string()))
                                    .collect(),
                                Callback::new(move |value| {
                                    desktop::set_field(state, "log_level", json!(value))
                                }),
                                locked(),
                            )}
                        </label>
                        <label class="field">
                            <span>{icon("cpu", "")}"线程"</span>
                            {number_input(
                                summary.get().effective_runtime_threads as u64,
                                Callback::new(move |value: u64| {
                                    if !threads_disabled() {
                                        desktop::set_field(state, "runtime_threads", json!(value));
                                    }
                                }),
                                threads_disabled(),
                                Some(1),
                                None,
                                "",
                            )}
                        </label>
                    </div>
                </div>
            </section>

            <section class="card-group span-12">
                <div class="card-group-heading">
                    <div>
                        <h2>"流量策略"</h2>
                        <p>"共享直连策略与规则"</p>
                    </div>
                    <span class="p-tag p-tag-info">{move || direct_mode_label(&summary.get().direct_mode)}</span>
                </div>
                <div class="panel p-card">
                    <div class="panel-heading inline">
                        <h2>"共享直连策略"</h2>
                        <span class="p-tag p-tag-info">{move || direct_mode_label(&summary.get().direct_mode)}</span>
                    </div>
                    <div class="policy-grid">
                        <label class="field direct-mode-field">
                            <span>{icon("route", "")}"模式"</span>
                            {select_input(
                                summary.get().direct_mode,
                                vec![
                                    ("proxy_all".to_string(), "代理".to_string()),
                                    ("direct_all".to_string(), "直连".to_string()),
                                    ("rules".to_string(), "规则".to_string()),
                                ],
                                Callback::new(move |value| {
                                    desktop::set_field(state, "direct_mode", json!(value))
                                }),
                                locked(),
                            )}
                        </label>
                        <div class="policy-facts">
                            <div class="policy-fact">
                                <span>"规则数量"</span>
                                <strong>{move || format!("{} 条", summary.get().direct_rules.len())}</strong>
                            </div>
                            <div class="policy-fact">
                                <span>"当前入口"</span>
                                <strong>{move || summary.get().listen_addr}</strong>
                            </div>
                        </div>
                    </div>

                    <div class="direct-rule-composer">
                        <label class="field">
                            <span>{icon("plus", "")}"添加直连规则"</span>
                            {text_field(
                                move || state.rule_draft.get(),
                                Callback::new(move |value| state.rule_draft.set(value)),
                                locked(),
                                "example.com 或 192.168.0.0/16",
                            )}
                        </label>
                        <button class="p-button" disabled=move || locked() on:click=add_draft>
                            {icon("plus", "")}
                            <span>"添加"</span>
                        </button>
                    </div>
                    <div class="preset-row">
                        {PRESETS
                            .into_iter()
                            .map(|(label, icon_name, rules)| {
                                let rules: Vec<String> =
                                    rules.iter().map(|rule| rule.to_string()).collect();
                                let rules_for_click = rules.clone();
                                view! {
                                    <button
                                        class="p-button p-button-outlined p-button-secondary"
                                        disabled=move || locked()
                                        on:click=move |_| add_preset(rules_for_click.clone())
                                    >
                                        {icon(icon_name, "")}
                                        <span>{label}</span>
                                    </button>
                                }
                            })
                            .collect_view()}
                    </div>

                    <div class="direct-rule-list">
                        {move || {
                            let rules = summary.get().direct_rules;
                            if rules.is_empty() {
                                view! { <div class="empty-state">"暂无直连规则"</div> }
                                    .into_any()
                            } else {
                                rules
                                    .into_iter()
                                    .map(|rule| {
                                        let rule_for_click = rule.clone();
                                        view! {
                                            <div class="direct-rule-row">
                                                <span>{rule.clone()}</span>
                                                <button
                                                    class="p-button p-button-text p-button-danger"
                                                    disabled=move || locked()
                                                    on:click=move |_| remove_rule(rule_for_click.clone())
                                                >
                                                    {icon("trash", "")}
                                                </button>
                                            </div>
                                        }
                                    })
                                    .collect_view()
                                    .into_any()
                            }
                        }}
                    </div>
                </div>
            </section>
        </div>
    }
}

fn direct_mode_label(value: &str) -> &'static str {
    match value {
        "direct_all" => "全量直连",
        "rules" => "按规则",
        _ => "全走代理",
    }
}
