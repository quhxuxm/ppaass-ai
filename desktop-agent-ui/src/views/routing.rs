use leptos::prelude::*;
use serde_json::json;

use super::overview::forwarding_label;
use crate::components::icon::icon;
use crate::components::ui::{number_input, select_input};
use crate::desktop;
use crate::state::expect_state;

mod presets;
mod rule_manager;

pub fn routing_view() -> impl IntoView {
    let state = expect_state();
    let summary = Memo::new(move |_| state.summary());
    let locked = move || state.config_locked();
    let threads_disabled = move || locked() || !state.can_edit_runtime_threads();

    view! {
        <div class="content-grid">
            <Show when=move || state.can_edit_runtime_threads()>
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
                                "日志",
                                move || summary.get().log_level,
                                ["trace", "debug", "info", "warn", "error"]
                                    .into_iter()
                                    .map(|value| (value.to_string(), value.to_string()))
                                    .collect(),
                                Callback::new(move |value| {
                                    desktop::set_field(state, "log_level", json!(value))
                                }),
                                locked,
                            )}
                        </label>
                        <label class="field">
                            <span>{icon("cpu", "")}"线程"</span>
                            {number_input(
                                move || summary.get().effective_runtime_threads as u64,
                                Callback::new(move |value: u64| {
                                    if !threads_disabled() {
                                        desktop::set_field(state, "runtime_threads", json!(value));
                                    }
                                }),
                                threads_disabled,
                                Some(1),
                                None,
                                "",
                            )}
                        </label>
                    </div>
                </div>
            </section>
            </Show>

            <section class="card-group span-12">
                <div class="card-group-heading">
                    <div>
                        <h2>"流量策略"</h2>
                    </div>
                    <span class="p-tag p-tag-info">{move || direct_mode_label(&summary.get().direct_mode)}</span>
                </div>
                <div class="content-grid">
                <div class="panel p-card span-12">
                    <div class="panel-heading inline">
                        <h2>"共享直连策略"</h2>
                        <span class="p-tag p-tag-info">{move || direct_mode_label(&summary.get().direct_mode)}</span>
                    </div>
                    <div class="policy-grid">
                        <div class="field direct-mode-field">
                            <span>{icon("route", "")}"模式"</span>
                            <div class="p-selectbutton" role="group" aria-label="直连模式">
                                {[("proxy_all", "代理"), ("direct_all", "直连"), ("rules", "规则")]
                                    .into_iter()
                                    .map(|(value, label)| view! {
                                        <button
                                            type="button"
                                            class="p-togglebutton"
                                            class:p-togglebutton-checked=move || summary.get().direct_mode == value
                                            aria-pressed=move || (summary.get().direct_mode == value).to_string()
                                            disabled=locked
                                            on:click=move |_| desktop::set_field(state, "direct_mode", json!(value))
                                        ><span class="p-togglebutton-content">{label}</span></button>
                                    })
                                    .collect_view()}
                            </div>
                        </div>
                        <div class="policy-facts">
                            <div class="policy-fact">
                                <span>"当前转发"</span>
                                <strong>{move || forwarding_label(summary.get().tun_enabled)}</strong>
                            </div>
                            <div class="policy-fact">
                                <span>"规则数量"</span>
                                <strong>{move || format!("{} 条", summary.get().direct_rules.len())}</strong>
                            </div>
                        </div>
                    </div>
                    <div class="forwarding-methods">
                        <div class="forwarding-method">
                            {icon("server", "")}
                            <div><span>"HTTP / SOCKS5 代理"</span><strong>{move || summary.get().listen_addr}</strong></div>
                        </div>
                        <div class="forwarding-method">
                            {icon("compass", "")}
                            <div><span>"TUN 模式"</span><strong>{move || {
                                let config = summary.get();
                                format!("{} · {}", if config.tun_enabled { "已启用" } else { "未启用" }, config.tun_name)
                            }}</strong></div>
                        </div>
                    </div>
                    <div class="rule-scope-grid">
                        {rule_scope("globe", "代理入口填域名", "HTTP", "SOCKS5", "HTTP/SOCKS5 支持域名规则，如 example.com、*.example.com。", "info", "info")}
                        {rule_scope("hash", "TUN 优先填 IP/CIDR", "TUN", "IP/CIDR", "TUN 建议使用固定 IP/CIDR，如 192.168.0.0/16。", "success", "secondary")}
                        {rule_scope("database", "TUN 域名规则", "TUN", "需代理 DNS", "域名规则需开启代理 DNS，并在 DNS 缓存命中后生效。", "success", "warn")}
                    </div>
                </div>

                <div class="panel p-card span-12">
                    <div class="panel-heading inline">
                        <h2>"规则管理"</h2>
                        <span class="p-tag p-tag-info">{move || format!("{} 条", summary.get().direct_rules.len())}</span>
                    </div>
                    {rule_manager::rule_manager()}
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

fn rule_scope(
    glyph: &'static str,
    title: &'static str,
    first: &'static str,
    second: &'static str,
    detail: &'static str,
    first_kind: &'static str,
    second_kind: &'static str,
) -> impl IntoView {
    view! {
        <div class="rule-scope-item">
            {icon(glyph, "")}
            <div>
                <span>{title}</span>
                <div class="rule-scope-modes">
                    <span class=format!("p-tag p-tag-rounded p-tag-{first_kind}")>{first}</span>
                    <span class=format!("p-tag p-tag-rounded p-tag-{second_kind}")>{second}</span>
                </div>
                <p>{detail}</p>
            </div>
        </div>
    }
}
