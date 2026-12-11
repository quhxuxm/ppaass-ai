use leptos::prelude::*;

use crate::components::icon::icon;
use crate::formatters::{format_bytes, format_rate, hour_label, local_date_key};
use crate::state::expect_state;

pub fn overview_view() -> impl IntoView {
    let state = expect_state();
    view! {
        <div class="content-grid overview-grid">
            <section class="panel overview-card" style="--overview-card-span: 6">
                <div class="panel-heading inline overview-card-heading">
                    <div class="overview-card-title">
                        <h2>"运行状态"</h2>
                        <p>"当前代理进程与转发"</p>
                    </div>
                    <span class=move || {
                        format!(
                            "p-tag p-tag-{}",
                            if state.agent.get().running { "success" } else { "secondary" },
                        )
                    }>
                        {move || if state.agent.get().running { "运行中" } else { "空闲" }}
                    </span>
                </div>
                <div class="status-board">
                    <div class="metric-tile">
                        {icon("network", "")}
                        <span>"当前转发"</span>
                        <strong>{move || state.summary().listen_addr}</strong>
                    </div>
                    <div class="metric-tile">
                        {icon("globe", "")}
                        <span>"代理入口"</span>
                        <strong>{move || state.summary().listen_addr}</strong>
                    </div>
                    <div class="metric-tile">
                        {icon("activity", "")}
                        <span>"传输策略"</span>
                        <strong>{move || transport_label(&state.summary().transport_mode)}</strong>
                    </div>
                    <div class="metric-tile">
                        {icon("package-2", "")}
                        <span>"压缩"</span>
                        <strong>{move || state.summary().compression_mode}</strong>
                    </div>
                    <div class="metric-tile">
                        {icon("scroll-text", "")}
                        <span>"日志"</span>
                        <strong>{move || state.summary().log_level}</strong>
                    </div>
                </div>
            </section>

            <section class="panel overview-card" style="--overview-card-span: 6">
                <div class="panel-heading inline overview-card-heading">
                    <div class="overview-card-title">
                        <h2>"代理入口"</h2>
                        <p>"本地监听信息"</p>
                    </div>
                    <span class="p-tag p-tag-success">"HTTP / SOCKS5"</span>
                </div>
                <div class="kv-list">
                    <div class="kv-row"><span>"监听"</span><strong>{move || state.summary().listen_addr}</strong></div>
                    <div class="kv-row"><span>"协议"</span><strong>"HTTP / SOCKS5"</strong></div>
                    <div class="kv-row"><span>"运行线程"</span><strong>{move || state.summary().effective_runtime_threads}</strong></div>
                </div>
            </section>

            <section class="panel overview-card" style="--overview-card-span: 6">
                <div class="panel-heading inline overview-card-heading">
                    <div class="overview-card-title">
                        <h2>"实时速度"</h2>
                        <p>"系统网卡流量"</p>
                    </div>
                    <span class="p-tag p-tag-info">"系统"</span>
                </div>
                <div class="speed-gauges">
                    <div class="speed-gauge">
                        <strong class="speed-value">{move || format_rate(state.traffic.get().download_bps)}</strong>
                        <span>"下载"</span>
                    </div>
                    <div class="speed-gauge">
                        <strong class="speed-value">{move || format_rate(state.traffic.get().upload_bps)}</strong>
                        <span>"上传"</span>
                    </div>
                </div>
            </section>

            <section class="panel overview-card" style="--overview-card-span: 6">
                <div class="panel-heading inline overview-card-heading">
                    <div class="overview-card-title">
                        <h2>"今日流量"</h2>
                        <p>"每小时上传与下载"</p>
                    </div>
                    <span>{move || {
                        let date = &state.traffic.get().date;
                        if date.is_empty() { local_date_key() } else { date.clone() }
                    }}</span>
                </div>
                {move || traffic_chart(state.traffic.get())}
            </section>

            <section class="panel overview-card" style="--overview-card-span: 12">
                <div class="panel-heading inline overview-card-heading">
                    <div class="overview-card-title">
                        <h2>"DNS 解析"</h2>
                        <p>"最近的 DNS 解析记录"</p>
                    </div>
                    <span class="p-tag p-tag-info">{move || state.dns_records.get().len()}</span>
                </div>
                <div class="dns-record-list">
                    {move || {
                        let records = state.dns_records.get();
                        if records.is_empty() {
                            view! { <div class="empty-state">"暂无 DNS 解析记录"</div> }
                                .into_any()
                        } else {
                            records
                                .iter()
                                .rev()
                                .take(12)
                                .map(|record| {
                                    let status = crate::formatters::dns_status_label(&record.status);
                                    view! {
                                        <div class="dns-record-row">
                                            <span class="dns-time">{crate::formatters::format_timestamp(record.timestamp_ms)}</span>
                                            <span class="dns-domain">{record.query.clone()}</span>
                                            <span class="dns-type">{record.record_type.clone()}</span>
                                            <span class="dns-answers">{crate::formatters::dns_answer_label(record)}</span>
                                            <span class="p-tag p-tag-secondary">{status}</span>
                                        </div>
                                    }
                                })
                                .collect_view()
                                .into_any()
                        }
                    }}
                </div>
            </section>

            <section class="panel overview-card" style="--overview-card-span: 6">
                <div class="panel-heading inline overview-card-heading">
                    <div class="overview-card-title">
                        <h2>"TUN 模式"</h2>
                        <p>"虚拟网卡与路由"</p>
                    </div>
                    <span class=move || format!(
                        "p-tag p-tag-{}",
                        if state.summary().tun_enabled { "success" } else { "secondary" },
                    )>
                        {move || if state.summary().tun_enabled { "已启用" } else { "未启用" }}
                    </span>
                </div>
                <div class="kv-list">
                    <div class="kv-row"><span>"设备"</span><strong>{move || state.summary().tun_name}</strong></div>
                    <div class="kv-row"><span>"地址"</span><strong>{move || state.summary().tun_ipv4}</strong></div>
                    <div class="kv-row"><span>"MTU"</span><strong>{move || state.summary().tun_mtu}</strong></div>
                </div>
            </section>

            <section class="panel overview-card" style="--overview-card-span: 6">
                <div class="panel-heading inline overview-card-heading">
                    <div class="overview-card-title">
                        <h2>"分流策略"</h2>
                        <p>"直连与代理规则"</p>
                    </div>
                    <span class="p-tag p-tag-info">{move || direct_mode_label(&state.summary().direct_mode)}</span>
                </div>
                <div class="kv-list">
                    <div class="kv-row"><span>"直连规则"</span><strong>{move || state.summary().direct_rules.len()}</strong></div>
                    <div class="kv-row"><span>"TUN 代理 UDP"</span><strong>{move || if state.summary().tun_proxy_udp { "是" } else { "否" }}</strong></div>
                    <div class="kv-row"><span>"TUN 代理 DNS"</span><strong>{move || if state.summary().tun_proxy_dns { "是" } else { "否" }}</strong></div>
                </div>
            </section>
        </div>
    }
}

fn traffic_chart(traffic: crate::state::TrafficState) -> impl IntoView {
    let max = traffic
        .hourly_download
        .iter()
        .chain(traffic.hourly_upload.iter())
        .copied()
        .max()
        .unwrap_or(0)
        .max(1);
    let points = |values: &[u64; 24]| -> String {
        values
            .iter()
            .enumerate()
            .map(|(hour, value)| {
                let x = 18.0 + (hour as f64 / 23.0) * 684.0;
                let y = 154.0 - (*value as f64 / max as f64) * 132.0;
                format!("{x:.1},{y:.1}")
            })
            .collect::<Vec<_>>()
            .join(" ")
    };
    let downloads = points(&traffic.hourly_download);
    let uploads = points(&traffic.hourly_upload);
    view! {
        <div class="hourly-chart">
            <div class="hourly-totals">
                <span class="p-tag p-tag-info">{format!("下载 {}", format_bytes(traffic.day_download_bytes))}</span>
                <span class="p-tag p-tag-success">{format!("上传 {}", format_bytes(traffic.day_upload_bytes))}</span>
            </div>
            <div class="traffic-trend">
                <svg viewBox="0 0 720 180" role="img" aria-label="今日每小时上传与下载流量趋势">
                    <line x1="18" y1="22" x2="702" y2="22" class="traffic-grid-line"></line>
                    <line x1="18" y1="66" x2="702" y2="66" class="traffic-grid-line"></line>
                    <line x1="18" y1="110" x2="702" y2="110" class="traffic-grid-line"></line>
                    <line x1="18" y1="154" x2="702" y2="154" class="traffic-grid-line"></line>
                    <polyline points=downloads class="traffic-line download"></polyline>
                    <polyline points=uploads class="traffic-line upload"></polyline>
                    {[0u32, 6, 12, 18, 23]
                        .into_iter()
                        .map(|hour| {
                            view! {
                                <text x=format!("{:.1}", 18.0 + (hour as f64 / 23.0) * 684.0) y="176" class="traffic-axis-label">
                                    {hour_label(hour)}
                                </text>
                            }
                        })
                        .collect_view()}
                </svg>
            </div>
            <div class="hourly-legend">
                <span><i class="legend-dot download"></i>"每小时下载"</span>
                <span><i class="legend-dot upload"></i>"每小时上传"</span>
            </div>
        </div>
    }
}

fn transport_label(value: &str) -> &'static str {
    match value {
        "tcp" => "TCP",
        "quic" => "QUIC",
        _ => "普通 UDP",
    }
}

fn direct_mode_label(value: &str) -> &'static str {
    match value {
        "direct_all" => "全部直连",
        "proxy_all" => "全部代理",
        _ => "自定义",
    }
}
