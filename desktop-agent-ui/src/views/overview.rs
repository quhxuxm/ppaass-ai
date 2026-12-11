use leptos::prelude::*;

use crate::components::icon::icon;
use crate::formatters::{local_date_key, short_path};
use crate::state::expect_state;

mod charts;
mod dns;
mod dns_rules;
mod drag;
mod layout;

use charts::{speed_gauge, traffic_chart};
use drag::OverviewDrag;
use layout::OverviewLayout;

pub fn overview_view() -> impl IntoView {
    let layout = OverviewLayout::new();
    let drag = OverviewDrag::new(layout);
    view! {
        <div
            class="content-grid overview-grid"
            class:overview-dragging=move || drag.ghost.with(Option::is_some)
            node_ref=drag.grid
            on:pointerdown=move |event| drag.start(event)
            on:pointermove=move |event| drag.update(event)
            on:pointerup=move |event| drag.finish(event, false)
            on:pointercancel=move |event| drag.finish(event, true)
            on:lostpointercapture=move |event: web_sys::PointerEvent| drag.finish(event, true)
        >
            <For each=move || layout.order.get() key=|key| *key children=move |key| overview_card(key, layout, drag) />
            {move || drag.ghost.get().map(|ghost| view! {
                <div
                    class="overview-drag-ghost"
                    aria-hidden="true"
                    style:left=format!("{}px", ghost.x)
                    style:top=format!("{}px", ghost.y)
                    style:width=format!("{}px", ghost.width)
                    style:height=format!("{}px", ghost.height)
                >
                    <div class="overview-drag-ghost-heading">
                        <strong>{card_title(ghost.key)}</strong>
                        {icon("move", "")}
                    </div>
                    <div class="overview-drag-ghost-lines">
                        <span></span><span></span><span></span>
                    </div>
                </div>
            })}
        </div>
    }
}

fn card_title(key: &str) -> &'static str {
    match key {
        "status" => "运行状态",
        "proxy" => "HTTP / SOCKS5",
        "speed" => "实时网速",
        "traffic" => "今日流量",
        "dns" => "代理 DNS",
        "tun" => "TUN",
        _ => "共享策略",
    }
}

fn overview_card(key: &'static str, layout: OverviewLayout, drag: OverviewDrag) -> impl IntoView {
    let state = expect_state();
    view! {
        <section
            class="panel p-card overview-card"
            class:dragging=move || drag.ghost.with(|ghost| ghost.is_some_and(|ghost| ghost.key == key))
            class:drop-target=move || drag.hovered.get() == Some(key)
            data-overview-card=key
            style:--overview-card-span=move || layout.span(key)
        >
            <div class="panel-heading inline overview-card-heading">
                <div class="overview-card-title">
                    <h2>{card_title(key)}</h2>
                    {(key == "status").then(|| view! {
                        <p>{move || state.agent.get().binary_path.as_deref().map(|path| short_path(Some(path))).unwrap_or_else(|| "桌面代理".to_string())}</p>
                    })}
                </div>
                <div class="overview-card-actions">
                    {card_badge(key)}
                    <button
                        type="button"
                        class="overview-drag-handle"
                        aria-label="拖动调整顺序"
                        title="拖动调整顺序"
                        on:keydown=move |event| layout.move_with_arrow(key, event)
                    >
                        {icon("move", "")}
                    </button>
                </div>
            </div>
            {card_content(key)}
        </section>
    }
}

fn card_badge(key: &str) -> AnyView {
    use crate::components::ui::{badge, tag};

    let state = expect_state();
    match key {
        "status" => (move || {
            if state.agent.get().running {
                badge("运行中".into(), "success").into_any()
            } else {
                badge("空闲".into(), "secondary").into_any()
            }
        })
        .into_any(),
        "proxy" => tag("随代理启动".into(), "success").into_any(),
        "speed" => tag("系统".into(), "info").into_any(),
        "traffic" => view! { <span>{move || {
            let date = state.traffic.get().date;
            if date.is_empty() { local_date_key() } else { date }
        }}</span> }
        .into_any(),
        "dns" => (move || {
            if state.summary().tun_proxy_dns {
                tag(format!("{} 条", state.dns_records.get().len()), "info").into_any()
            } else {
                tag("系统".into(), "secondary").into_any()
            }
        })
        .into_any(),
        "tun" => (move || {
            if state.summary().tun_enabled {
                tag("已启用".into(), "success").into_any()
            } else {
                tag("未启用".into(), "secondary").into_any()
            }
        })
        .into_any(),
        _ => (move || {
            tag(
                direct_mode_label(&state.summary().direct_mode).into(),
                "info",
            )
        })
        .into_any(),
    }
}

fn card_content(key: &str) -> AnyView {
    let state = expect_state();
    match key {
        "status" => view! {
            <div class="status-board">
                    <div class="metric-tile">
                        {icon("network", "")}
                        <span>"当前转发"</span>
                        <strong>{move || forwarding_label(state.summary().tun_enabled)}</strong>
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
                        {icon("package", "")}
                        <span>"压缩"</span>
                        <strong>{move || state.summary().compression_mode}</strong>
                    </div>
                    <div class="metric-tile">
                        {icon("scroll-text", "")}
                        <span>"日志"</span>
                        <strong>{move || state.summary().log_level}</strong>
                    </div>
                </div>
        }.into_any(),
        "proxy" => view! {
            <div class="kv-list">
                    <div class="kv-row"><span>"监听"</span><strong>{move || state.summary().listen_addr}</strong></div>
                    <div class="kv-row"><span>"协议"</span><strong>"HTTP / SOCKS5"</strong></div>
                </div>
        }.into_any(),
        "speed" => view! {
            <div class="speed-gauges">
                    {speed_gauge(true)}
                    {speed_gauge(false)}
                </div>
        }.into_any(),
        "traffic" => view! {
            {move || traffic_chart(state.traffic.get())}
        }.into_any(),
        "dns" => view! {
            {dns::dns_records()}
        }.into_any(),
        "tun" => view! {
            <div class="kv-list">
                    <div class="kv-row"><span>"设备"</span><strong>{move || state.summary().tun_name}</strong></div>
                    <div class="kv-row"><span>"地址"</span><strong>{move || state.summary().tun_ipv4}</strong></div>
                    <div class="kv-row"><span>"MTU"</span><strong>{move || state.summary().tun_mtu}</strong></div>
                    <div class="kv-row"><span>"普通 UDP"</span><strong>{move || if state.summary().tun_proxy_udp { "按规则分流" } else { "Agent 直连" }}</strong></div>
                    <div class="kv-row"><span>"QUIC 应用流量"</span><strong>{move || quic_label(&state.summary())}</strong></div>
                    <div class="kv-row"><span>"DNS"</span><strong>{move || if state.summary().tun_proxy_dns { "经 Proxy 解析" } else { "系统解析" }}</strong></div>
                </div>
        }.into_any(),
        _ => view! {
            <div class="kv-list">
                    <div class="kv-row"><span>"服务对象"</span><strong>"代理入口与 TUN 模式"</strong></div>
                    <div class="kv-row"><span>"规则"</span><strong>{move || format!("{} 条", state.summary().direct_rules.len())}</strong></div>
                </div>
        }.into_any(),
    }
}

pub(super) fn forwarding_label(tun_enabled: bool) -> &'static str {
    if tun_enabled {
        "TUN + HTTP / SOCKS5"
    } else {
        "HTTP / SOCKS5 代理"
    }
}

fn quic_label(summary: &crate::models::AgentConfigSummary) -> &'static str {
    if summary.tun_quic_policy == "block" {
        return "全部阻断";
    }
    match summary.transport_mode.as_str() {
        "auto" => "直连或自动回退代理",
        "udp" => "直连或经加密 UDP 代理",
        _ => "直连或经 TCP 代理",
    }
}

fn transport_label(value: &str) -> &'static str {
    match value {
        "auto" => "自动：加密 UDP → TCP",
        "udp" => "TCP + 加密 UDP",
        _ => "全 TCP",
    }
}

fn direct_mode_label(value: &str) -> &'static str {
    match value {
        "direct_all" => "全量直连",
        "proxy_all" => "全走代理",
        _ => "按规则",
    }
}
