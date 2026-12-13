use crate::reactive::prelude::*;

use crate::components::icon::icon;
use crate::desktop;
use crate::formatters::{connectivity_result_label, format_timestamp, short_proxy_url};
use crate::state::{AppState, expect_state};

pub fn diagnostics_view() -> Element {
    rsx! {
        DiagnosticsView {}
    }
}

#[component]
fn DiagnosticsView() -> Element {
    let state = expect_state();
    let run = move |_| {
        crate::bridge::spawn(desktop::run_diagnostics(state));
    };

    rsx! {
        div { class: "content-grid",
            section { class: "panel p-card span-5",
                div { class: "panel-heading inline",
                    div {

                        h2 { "链路诊断" }
                        p {

                            {
                                {
                                    let summary = state.summary();
                                    if summary.tun_enabled {
                                        format!("{} · TUN", summary.tun_name)
                                    } else {
                                        summary.listen_addr
                                    }
                                }
                            }
                        }
                    }
                    button {
                        disabled: state.diagnostics_running.get(),
                        onclick: move |event: MouseEvent| (run)(event.data().as_web_event()),
                        class: "p-button diagnostic-run-button",
                        {
                            {
                                icon(
                                    if state.diagnostics_running.get() { "loader" } else { "play" },
                                    if state.diagnostics_running.get() {
                                        "p-button-icon app-icon-spin"
                                    } else {
                                        "p-button-icon"
                                    },
                                )
                            }
                        }
                        span { class: "p-button-label",
                            {if state.diagnostics_running.get() { "测试中" } else { "运行测试" }}
                        }
                    }
                }
                div { class: "diagnostic-summary",
                    div { class: "metric-tile",
                        {
                            if state
                                .diagnostics
                                .with(|report| report.as_ref().is_some_and(|report| report.agent_reachable))
                            {
                                icon("check-circle", "semantic-success")
                            } else {
                                icon("alert-circle", "semantic-danger")
                            }
                        }
                        span { "本地入口" }
                        strong {

                            {
                                {
                                    match state.diagnostics.get() {
                                        None => "待测试".to_string(),
                                        Some(report) => {
                                            match (report.tun_enabled, report.agent_reachable) {
                                                (true, true) => "代理已通",
                                                (true, false) => "已暂停",
                                                (false, true) => "可访问",
                                                (false, false) => "离线",
                                            }
                                                .to_string()
                                        }
                                    }
                                }
                            }
                        }
                    }
                    div { class: "metric-tile",
                        {icon("globe", "")}
                        span { "站点" }
                        strong { "Google / YouTube" }
                    }
                    div { class: "metric-tile",
                        {icon("compass", "")}
                        span { "TUN" }
                        strong {

                            {
                                state
                                    .diagnostics
                                    .with(|report| {
                                        match report.as_ref() {
                                            None => "待测试".into(),
                                            Some(report) if !report.tun_enabled => "未启用".into(),
                                            Some(report) if !report.tun_ready => "未就绪".into(),
                                            Some(report) if report.tun_results.is_empty() => "无测试".into(),
                                            Some(report) => {
                                                format!(
                                                    "{}/{}",
                                                    report
                                                        .tun_results
                                                        .iter()
                                                        .filter(|result| result.success)
                                                        .count(),
                                                    report.tun_results.len(),
                                                )
                                            }
                                        }
                                    })
                            }
                        }
                    }
                    div { class: "metric-tile",
                        {icon("shield-check", "")}
                        span { "结果" }
                        strong {

                            {
                                {
                                    state
                                        .diagnostics
                                        .get()
                                        .map(|report| {
                                            let total = report.results.len() + report.tun_results.len();
                                            let passed = report
                                                .results
                                                .iter()
                                                .filter(|item| item.success)
                                                .count()
                                                + report.tun_results.iter().filter(|item| item.success).count();
                                            format!("{passed}/{total}")
                                        })
                                        .unwrap_or_else(|| "—".to_string())
                                }
                            }
                        }
                    }
                }
            }
            section { class: "panel p-card span-7",
                div { class: "panel-heading inline",
                    h2 { "链路结果" }
                    span {

                        {
                            {
                                state
                                    .diagnostics
                                    .get()
                                    .map(|report| format_timestamp(report.generated_at_ms))
                                    .unwrap_or_else(|| "—".to_string())
                            }
                        }
                    }
                }
                div { class: "diagnostic-list", {diagnostic_results(state)} }
            }
        }
    }
}

fn diagnostic_results(state: AppState) -> Element {
    if state.diagnostics_running.get() {
        return rsx! {
            div { class: "diagnostic-row muted",
                div {
                    strong { "后台测试中" }
                    span { "Google / YouTube · HTTP / SOCKS5 / TUN / QUIC" }
                }
                span { "等待结果" }
            }
        };
    }
    let Some(report) = state.diagnostics.get() else {
        let summary = state.summary();
        let (tun_device, tun_status) = if summary.tun_enabled {
            (summary.tun_name, "未测试")
        } else {
            ("未启用".to_owned(), "跳过")
        };
        return rsx! {
            {diagnostic_placeholder("Google", "HTTP / SOCKS5", "未测试")}
            {diagnostic_placeholder("YouTube", "HTTP / SOCKS5", "未测试")}
            {diagnostic_placeholder("TUN", tun_device, tun_status)}
            {diagnostic_placeholder("QUIC", "UDP/443 Version Negotiation", tun_status)}
        };
    };
    let rows = report
        .results
        .iter()
        .chain(&report.tun_results)
        .map(|item| {
            let class = if item.success {
                "diagnostic-row ok"
            } else {
                "diagnostic-row fail"
            };
            rsx! {
                div { class,
                    div {
                        strong { "{item.target} · {item.protocol}" }
                        span { title: item.proxy_url.clone(), {short_proxy_url(&item.proxy_url)} }
                    }
                    div { class: "diagnostic-result",
                        strong { {connectivity_result_label(item)} }
                        span { "{item.duration_ms.max(1)} ms" }
                    }
                    if let Some(error) = &item.error {
                        p { "{error}" }
                    }
                }
            }
        });
    rsx! {
        if !report.tun_enabled {
            {diagnostic_placeholder("TUN", "未启用", "跳过")}
        }
        {rows}
    }
}

fn diagnostic_placeholder(
    target: &'static str,
    detail: impl Into<String>,
    status: &'static str,
) -> Element {
    rsx! {
        div { class: "diagnostic-row muted",
            div {

                strong { {target} }
                span { {detail.into()} }
            }
            span { {status} }
        }
    }
}
