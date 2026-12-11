use crate::reactive::prelude::*;
use serde_json::json;

use super::overview::forwarding_label;
use crate::components::icon::icon;
use crate::components::ui::{number_input, select_input};
use crate::desktop;
use crate::state::expect_state;

mod presets;
mod rule_manager;

pub fn routing_view() -> Element {
    rsx! {
        RoutingView {}
    }
}

#[component]
fn RoutingView() -> Element {
    let state = expect_state();
    let summary = use_memo(move || state.summary());
    let locked = move || state.config_locked();
    let threads_disabled = move || locked() || !state.can_edit_runtime_threads();

    rsx! {
        div { class: "content-grid",
            if state.can_edit_runtime_threads() {
                section { class: "card-group span-12",
                    div { class: "card-group-heading",
                        div {

                            h2 { "系统运行参数" }
                            p {

                                {
                                    format!(
                                        "{} · {} 线程",
                                        summary().log_level,
                                        summary().effective_runtime_threads,
                                    )
                                }
                            }
                        }
                        span { class: "p-tag p-tag-secondary", "全局" }
                    }
                    div { class: "panel p-card",
                        h2 { "运行参数" }
                        div { class: "field-pair",
                            label { class: "field",
                                span {

                                    {icon("scroll-text", "")}
                                    "日志"
                                }
                                {
                                    select_input(
                                        "日志",
                                        move || summary().log_level,
                                        ["trace", "debug", "info", "warn", "error"]
                                            .into_iter()
                                            .map(|value| (value.to_string(), value.to_string()))
                                            .collect(),
                                        Callback::new(move |value| {
                                            desktop::set_field(state, "log_level", json!(value))
                                        }),
                                        locked,
                                    )
                                }
                            }
                            label { class: "field",
                                span {

                                    {icon("cpu", "")}
                                    "线程"
                                }
                                {
                                    number_input(
                                        move || summary().effective_runtime_threads as u64,
                                        Callback::new(move |value: u64| {
                                            if !threads_disabled() {
                                                desktop::set_field(state, "runtime_threads", json!(value));
                                            }
                                        }),
                                        threads_disabled,
                                        Some(1),
                                        None,
                                        "",
                                    )
                                }
                            }
                        }
                    }
                }
            }
            section { class: "card-group span-12",
                div { class: "card-group-heading",
                    div {

                        h2 { "流量策略" }
                    }
                    span { class: "p-tag p-tag-info", {direct_mode_label(&summary().direct_mode)} }
                }
                div { class: "content-grid",
                    div { class: "panel p-card span-12",
                        div { class: "panel-heading inline",
                            h2 { "共享直连策略" }
                            span { class: "p-tag p-tag-info",
                                {direct_mode_label(&summary().direct_mode)}
                            }
                        }
                        div { class: "policy-grid",
                            div { class: "field direct-mode-field",
                                span {

                                    {icon("route", "")}
                                    "模式"
                                }
                                div {
                                    role: "group",
                                    "aria-label": "直连模式",
                                    class: "p-selectbutton",
                                    {
                                        [("proxy_all", "代理"), ("direct_all", "直连"), ("rules", "规则")]
                                            .into_iter()
                                            .map(|(value, label)| rsx! {
                                                button {
                                                    r#type: "button",
                                                    "aria-pressed": (summary().direct_mode == value).to_string(),
                                                    disabled: locked(),
                                                    onclick: move |_| { desktop::set_field(state, "direct_mode", json!(value)) },
                                                    class: classes(
                                                        "p-togglebutton",
                                                        &[("p-togglebutton-checked", summary().direct_mode == value)],
                                                    ),
                                                    span { class: "p-togglebutton-content", {label} }
                                                }
                                            })
                                            .into_iter()
                                    }
                                }
                            }
                            div { class: "policy-facts",
                                div { class: "policy-fact",
                                    span { "当前转发" }
                                    strong { {forwarding_label(summary().tun_enabled)} }
                                }
                                div { class: "policy-fact",
                                    span { "规则数量" }
                                    strong { {format!("{} 条", summary().direct_rules.len())} }
                                }
                            }
                        }
                        div { class: "forwarding-methods",
                            div { class: "forwarding-method",
                                {icon("server", "")}
                                div {

                                    span { "HTTP / SOCKS5 代理" }
                                    strong { {summary().listen_addr} }
                                }
                            }
                            div { class: "forwarding-method",
                                {icon("compass", "")}
                                div {

                                    span { "TUN 模式" }
                                    strong {

                                        {
                                            {
                                                let config = summary();
                                                format!(
                                                    "{} · {}",
                                                    if config.tun_enabled { "已启用" } else { "未启用" },
                                                    config.tun_name,
                                                )
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        div { class: "rule-scope-grid",
                            {
                                rule_scope(
                                    "globe",
                                    "代理入口填域名",
                                    "HTTP",
                                    "SOCKS5",
                                    "HTTP/SOCKS5 支持域名规则，如 example.com、*.example.com。",
                                    "info",
                                    "info",
                                )
                            }
                            {
                                rule_scope(
                                    "hash",
                                    "TUN 优先填 IP/CIDR",
                                    "TUN",
                                    "IP/CIDR",
                                    "TUN 建议使用固定 IP/CIDR，如 192.168.0.0/16。",
                                    "success",
                                    "secondary",
                                )
                            }
                            {
                                rule_scope(
                                    "database",
                                    "TUN 域名规则",
                                    "TUN",
                                    "需代理 DNS",
                                    "域名规则需开启代理 DNS，并在 DNS 缓存命中后生效。",
                                    "success",
                                    "warn",
                                )
                            }
                        }
                    }
                    div { class: "panel p-card span-12",
                        div { class: "panel-heading inline",
                            h2 { "规则管理" }
                            span { class: "p-tag p-tag-info",
                                {format!("{} 条", summary().direct_rules.len())}
                            }
                        }
                        {rule_manager::rule_manager()}
                    }
                }
            }
        }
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
) -> Element {
    rsx! {
        div { class: "rule-scope-item",
            {icon(glyph, "")}
            div {

                span { {title} }
                div { class: "rule-scope-modes",
                    span { class: format!("p-tag p-tag-rounded p-tag-{first_kind}"),
                        {first}
                    }
                    span { class: format!("p-tag p-tag-rounded p-tag-{second_kind}"),
                        {second}
                    }
                }
                p { {detail} }
            }
        }
    }
}
