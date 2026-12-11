use leptos::prelude::*;

use crate::components::icon::icon;
use crate::desktop;
use crate::formatters::{connectivity_result_label, format_timestamp, short_proxy_url};
use crate::state::expect_state;

pub fn diagnostics_view() -> impl IntoView {
    let state = expect_state();
    let run = move |_| {
        leptos::task::spawn_local(desktop::run_diagnostics(state));
    };

    view! {
        <div class="content-grid">
            <section class="panel p-card span-5">
                <div class="panel-heading inline">
                    <div>
                        <h2>"链路诊断"</h2>
                        <p>{move || {
                            let summary = state.summary();
                            if summary.tun_enabled {
                                format!("{} · TUN", summary.tun_name)
                            } else {
                                summary.listen_addr
                            }
                        }}</p>
                    </div>
                    <button
                        class="p-button diagnostic-run-button"
                        disabled=move || state.diagnostics_running.get()
                        on:click=run
                    >
                        {move || {
                            icon(
                                if state.diagnostics_running.get() { "loader" } else { "play" },
                                if state.diagnostics_running.get() { "p-button-icon app-icon-spin" } else { "p-button-icon" },
                            )
                        }}
                        <span class="p-button-label">{move || if state.diagnostics_running.get() { "测试中" } else { "运行测试" }}</span>
                    </button>
                </div>
                <div class="diagnostic-summary">
                    <div class="metric-tile">
                        {move || if state.diagnostics.with(|report| report.as_ref().is_some_and(|report| report.agent_reachable)) { icon("check-circle", "semantic-success") } else { icon("alert-circle", "semantic-danger") }}
                        <span>"本地入口"</span>
                        <strong>{move || {
                            match state.diagnostics.get() {
                                None => "待测试".to_string(),
                                Some(report) => {
                                    match (report.tun_enabled, report.agent_reachable) {
                                        (true, true) => "代理已通", (true, false) => "已暂停",
                                        (false, true) => "可访问", (false, false) => "离线",
                                    }.to_string()
                                }
                            }
                        }}</strong>
                    </div>
                    <div class="metric-tile">
                        {icon("globe", "")}
                        <span>"站点"</span>
                        <strong>"Google / YouTube"</strong>
                    </div>
                    <div class="metric-tile">
                        {icon("compass", "")}
                        <span>"TUN"</span>
                        <strong>{move || state.diagnostics.with(|report| {
                            match report.as_ref() {
                                None => "待测试".into(),
                                Some(report) if !report.tun_enabled => "未启用".into(),
                                Some(report) if !report.tun_ready => "未就绪".into(),
                                Some(report) if report.tun_results.is_empty() => "无测试".into(),
                                Some(report) => format!("{}/{}",
                                    report.tun_results.iter().filter(|result| result.success).count(),
                                    report.tun_results.len()),
                            }
                        })}</strong>
                    </div>
                    <div class="metric-tile">
                        {icon("shield-check", "")}
                        <span>"结果"</span>
                        <strong>{move || {
                            state
                                .diagnostics
                                .get()
                                .map(|report| {
                                    let total = report.results.len() + report.tun_results.len();
                                    let passed = report.results.iter().filter(|item| item.success).count()
                                        + report.tun_results.iter().filter(|item| item.success).count();
                                    format!("{passed}/{total}")
                                })
                                .unwrap_or_else(|| "—".to_string())
                        }}</strong>
                    </div>
                </div>
            </section>

            <section class="panel p-card span-7">
                <div class="panel-heading inline">
                    <h2>"链路结果"</h2>
                    <span>{move || {
                        state
                            .diagnostics
                            .get()
                            .map(|report| format_timestamp(report.generated_at_ms))
                            .unwrap_or_else(|| "—".to_string())
                    }}</span>
                </div>
                <div class="diagnostic-list">
                    {move || {
                        if state.diagnostics_running.get() {
                            return view! {
                                <div class="diagnostic-row muted">
                                    <div>
                                        <strong>"后台测试中"</strong>
                                        <span>"Google / YouTube · HTTP / SOCKS5 / TUN / QUIC"</span>
                                    </div>
                                    <span>"等待结果"</span>
                                </div>
                            }
                                .into_any();
                        }
                        let Some(report) = state.diagnostics.get() else {
                            let summary = state.summary();
                            let tun_status = if summary.tun_enabled { "未测试" } else { "跳过" };
                            let tun_device = if summary.tun_enabled { summary.tun_name } else { "未启用".into() };
                            return view! {
                                {diagnostic_placeholder("Google", "HTTP / SOCKS5", "未测试")}
                                {diagnostic_placeholder("YouTube", "HTTP / SOCKS5", "未测试")}
                                {diagnostic_placeholder("TUN", tun_device, tun_status)}
                                {diagnostic_placeholder("QUIC", "UDP/443 Version Negotiation", tun_status)}
                            }.into_any();
                        };
                        let mut rows = Vec::new();
                        for item in report.results.iter().chain(report.tun_results.iter()) {
                            let class = if item.success {
                                "diagnostic-row ok"
                            } else {
                                "diagnostic-row fail"
                            };
                            rows.push(view! {
                                <div class=class>
                                    <div>
                                        <strong>{format!("{} · {}", item.target, item.protocol)}</strong>
                                        <span title=item.proxy_url.clone()>{short_proxy_url(&item.proxy_url)}</span>
                                    </div>
                                    <div class="diagnostic-result">
                                        <strong>{connectivity_result_label(item)}</strong>
                                        <span>{format!("{} ms", item.duration_ms.max(1))}</span>
                                    </div>
                                    {item.error.clone().map(|error| view! { <p>{error}</p> })}
                                </div>
                            });
                        }
                        view! {
                            {(!report.tun_enabled).then(|| diagnostic_placeholder("TUN", "未启用", "跳过"))}
                            {rows.into_iter().collect_view()}
                        }.into_any()
                    }}
                </div>
            </section>
        </div>
    }
}

fn diagnostic_placeholder(
    target: &'static str,
    detail: impl Into<String>,
    status: &'static str,
) -> impl IntoView {
    view! {
        <div class="diagnostic-row muted">
            <div><strong>{target}</strong><span>{detail.into()}</span></div>
            <span>{status}</span>
        </div>
    }
}
