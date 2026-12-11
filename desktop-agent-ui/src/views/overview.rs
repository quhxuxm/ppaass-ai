use crate::reactive::prelude::*;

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

pub fn overview_view() -> Element {
    rsx! {
        OverviewView {}
    }
}

#[component]
fn OverviewView() -> Element {
    let layout = use_hook(OverviewLayout::new);
    let drag = use_hook(|| OverviewDrag::new(layout));
    rsx! {
        div {
            onmounted: move |event: MountedEvent| (drag.grid).mount(event.data().as_web_event()),
            onpointerdown: move |event: PointerEvent| {
                let event = event.data().as_web_event();
                drag.start(event)
            },
            onpointermove: move |event: PointerEvent| {
                let event = event.data().as_web_event();
                drag.update(event)
            },
            onpointerup: move |event: PointerEvent| {
                let event = event.data().as_web_event();
                drag.finish(event, false)
            },
            onpointercancel: move |event: PointerEvent| {
                let event = event.data().as_web_event();
                drag.finish(event, true)
            },
            onlostpointercapture: move |event: PointerEvent| {
                let event: web_sys::PointerEvent = event.data().as_web_event();
                drag.finish(event, true)
            },
            class: classes(
                "content-grid overview-grid",
                &[("overview-dragging", drag.ghost.with(Option::is_some))],
            ),
            for key in layout.order.get() {
                Fragment { key: "{key}", {overview_card(key, layout, drag)} }
            }
            {drag.ghost.get().map(|ghost| rsx! {
                div {
                    "aria-hidden": "true",
                    class: "overview-drag-ghost",
                    style: styles([
                        ("left", (format!("{}px", ghost.x)).into()),
                        ("top", (format!("{}px", ghost.y)).into()),
                        ("width", (format!("{}px", ghost.width)).into()),
                        ("height", (format!("{}px", ghost.height)).into()),
                    ]),
                    div { class: "overview-drag-ghost-heading",
                        strong { {card_title(ghost.key)} }
                        {icon("move", "")}
                    }
                    div { class: "overview-drag-ghost-lines",
                        span {}
                        span {}
                        span {}
                    }
                }
            })}
        }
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

fn overview_card(key: &'static str, layout: OverviewLayout, drag: OverviewDrag) -> Element {
    let state = expect_state();
    rsx! {
        section {
            "data-overview-card": key,
            class: classes(
                "panel p-card overview-card",
                &[
                    (
                        "dragging",
                        drag.ghost.with(|ghost| ghost.is_some_and(|ghost| ghost.key == key)),
                    ),
                    ("drop-target", drag.hovered.get() == Some(key)),
                ],
            ),
            style: styles([("--overview-card-span", (layout.span(key)).into())]),
            div { class: "panel-heading inline overview-card-heading",
                div { class: "overview-card-title",
                    h2 { {card_title(key)} }
                    {(key == "status").then(|| rsx! {
                        p {
                            {
                                state
                                    .agent
                                    .get()
                                    .binary_path
                                    .as_deref()
                                    .map(|path| short_path(Some(path)))
                                    .unwrap_or_else(|| "桌面代理".to_string())
                            }
                        }
                    })}
                }
                div { class: "overview-card-actions",
                    {card_badge(key)}
                    button {
                        r#type: "button",
                        "aria-label": "拖动调整顺序",
                        title: "拖动调整顺序",
                        onkeydown: move |event: KeyboardEvent| {
                            let event = event.data().as_web_event();
                            layout.move_with_arrow(key, event)
                        },
                        class: "overview-drag-handle",
                        {icon("move", "")}
                    }
                }
            }
            {card_content(key)}
        }
    }
}

fn card_badge(key: &str) -> Element {
    use crate::components::ui::{badge, tag};

    let state = expect_state();
    match key {
        "status" => {
            if state.agent.get().running {
                badge("运行中".into(), "success")
            } else {
                badge("空闲".into(), "secondary")
            }
        }
        "proxy" => tag("随代理启动".into(), "success"),
        "speed" => tag("系统".into(), "info"),
        "traffic" => rsx! {
            span {

                {
                    {
                        let date = state.traffic.get().date;
                        if date.is_empty() { local_date_key() } else { date }
                    }
                }
            }
        },
        "dns" => {
            if state.summary().tun_proxy_dns {
                tag(format!("{} 条", state.dns_records.get().len()), "info")
            } else {
                tag("系统".into(), "secondary")
            }
        }
        "tun" => {
            if state.summary().tun_enabled {
                tag("已启用".into(), "success")
            } else {
                tag("未启用".into(), "secondary")
            }
        }
        _ => tag(
            direct_mode_label(&state.summary().direct_mode).into(),
            "info",
        ),
    }
}

fn card_content(key: &str) -> Element {
    let state = expect_state();
    match key {
        "status" => rsx! {
            div { class: "status-board",
                div { class: "metric-tile",
                    {icon("network", "")}
                    span { "当前转发" }
                    strong { {forwarding_label(state.summary().tun_enabled)} }
                }
                div { class: "metric-tile",
                    {icon("globe", "")}
                    span { "代理入口" }
                    strong { {state.summary().listen_addr} }
                }
                div { class: "metric-tile",
                    {icon("activity", "")}
                    span { "传输策略" }
                    strong { {transport_label(&state.summary().transport_mode)} }
                }
                div { class: "metric-tile",
                    {icon("package", "")}
                    span { "压缩" }
                    strong { {state.summary().compression_mode} }
                }
                div { class: "metric-tile",
                    {icon("scroll-text", "")}
                    span { "日志" }
                    strong { {state.summary().log_level} }
                }
            }
        },
        "proxy" => rsx! {
            div { class: "kv-list",
                div { class: "kv-row",
                    span { "监听" }
                    strong { {state.summary().listen_addr} }
                }
                div { class: "kv-row",
                    span { "协议" }
                    strong { "HTTP / SOCKS5" }
                }
            }
        },
        "speed" => rsx! {
            div { class: "speed-gauges",
                {speed_gauge(true)}
                {speed_gauge(false)}
            }
        },
        "traffic" => rsx! {
            {traffic_chart(state.traffic.get())}
        },
        "dns" => rsx! {
            {dns::dns_records()}
        },
        "tun" => rsx! {
            div { class: "kv-list",
                div { class: "kv-row",
                    span { "设备" }
                    strong { {state.summary().tun_name} }
                }
                div { class: "kv-row",
                    span { "地址" }
                    strong { {state.summary().tun_ipv4} }
                }
                div { class: "kv-row",
                    span { "MTU" }
                    strong { "{state.summary().tun_mtu}" }
                }
                div { class: "kv-row",
                    span { "普通 UDP" }
                    strong {

                        {if state.summary().tun_proxy_udp { "按规则分流" } else { "Agent 直连" }}
                    }
                }
                div { class: "kv-row",
                    span { "QUIC 应用流量" }
                    strong { {quic_label(&state.summary())} }
                }
                div { class: "kv-row",
                    span { "DNS" }
                    strong {

                        {if state.summary().tun_proxy_dns { "经 Proxy 解析" } else { "系统解析" }}
                    }
                }
            }
        },
        _ => rsx! {
            div { class: "kv-list",
                div { class: "kv-row",
                    span { "服务对象" }
                    strong { "代理入口与 TUN 模式" }
                }
                div { class: "kv-row",
                    span { "规则" }
                    strong { {format!("{} 条", state.summary().direct_rules.len())} }
                }
            }
        },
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
