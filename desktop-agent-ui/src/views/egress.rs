use crate::reactive::prelude::*;
use serde_json::json;

use crate::components::icon::icon;
use crate::components::ui::{number_input, select_input};
use crate::desktop;
use crate::state::expect_state;

fn options(items: &[(&str, &str)]) -> Vec<(String, String)> {
    items
        .iter()
        .map(|(value, label)| (value.to_string(), label.to_string()))
        .collect()
}

pub fn egress_view() -> Element {
    rsx! {
        EgressView {}
    }
}

#[component]
fn EgressView() -> Element {
    let state = expect_state();
    let summary = use_memo(move || state.summary());
    let locked = move || state.config_locked();
    let egress_denied = move || !state.can_edit_egress();
    let disabled = move || locked() || egress_denied();

    let set_string = move |field: &'static str| {
        Callback::new(move |value: String| {
            if !egress_denied() {
                desktop::set_field(state, field, json!(value));
            }
        })
    };
    let set_number = move |field: &'static str| {
        Callback::new(move |value: u64| {
            if !egress_denied() {
                desktop::set_field(state, field, json!(value));
            }
        })
    };

    rsx! {
        div { class: "content-grid egress-grid",
            section { class: "panel p-card span-12 egress-transport-panel",
                div { class: "panel-heading inline",
                    h2 { "传输策略" }
                    span { class: "p-tag p-tag-info", "TCP 始终走 TCP" }
                }
                {
                    {
                        (!state.can_edit_egress())
                            .then(|| {
                                rsx! {
                                    p { class: "field-help", "当前账户没有修改传输策略的权限，字段已锁定。" }
                                }
                            })
                    }
                }
                div { class: "field-pair channel-parameters-grid",
                    label { class: "field",
                        span {

                            {icon("waypoints", "")}
                            "UDP 代理通道"
                        }
                        {
                            select_input(
                                "UDP 代理通道",
                                move || summary().transport_mode,
                                options(
                                    &[
                                        ("auto", "自动模式"),
                                        ("udp", "原生 UDP 模式"),
                                        ("tcp", "全 TCP 模式"),
                                    ],
                                ),
                                set_string("transport_mode"),
                                disabled,
                            )
                        }
                        small {

                            "自动：原生 UDP 超时后仅该 session 转 TCP/Yamux；TCP 始终走 TCP。"
                        }
                    }
                    label { class: "field",
                        span {

                            {icon("clock", "")}
                            "控制连接超时"
                        }
                        {
                            number_input(
                                move || summary().connect_timeout_secs,
                                set_number("connect_timeout_secs"),
                                disabled,
                                None,
                                None,
                                " s",
                            )
                        }
                    }
                    label { class: "field",
                        span {

                            {icon("package", "")}
                            "消息压缩"
                        }
                        {
                            select_input(
                                "消息压缩",
                                move || summary().compression_mode,
                                options(
                                    &[("none", "none"), ("lz4", "lz4"), ("gzip", "gzip"), ("zstd", "zstd")],
                                ),
                                set_string("compression_mode"),
                                disabled,
                            )
                        }
                    }
                }
            }
            section {
                class: classes(
                    "panel p-card egress-tcp-panel",
                    &[
                        ("span-12", summary().transport_mode == "tcp"),
                        ("span-5", summary().transport_mode != "tcp"),
                    ],
                ),
                div { class: "panel-heading inline",
                    h2 { "TCP 数据" }
                    span { class: "p-tag p-tag-success", "两种模式均使用 TCP" }
                }
                section { class: "policy-section tcp-transport-note",
                    div { class: "section-heading",
                        div { class: "section-title",
                            span { "TCP 转发" }
                            span { class: "p-tag p-tag-secondary mode-effect-tag",
                                "HTTP / SOCKS5 / TUN TCP"
                            }
                        }
                    }
                    p { "TCP 目标始终使用独立 TCP 连接。" }
                }
            }
            if summary().transport_mode != "tcp" {
                section { class: "panel p-card span-7 egress-native-udp-panel",
                    div { class: "panel-heading inline",
                        h2 { "UDP 数据 · 原生加密 UDP" }
                        span { class: "p-tag p-tag-success",
                            {
                                if summary().transport_mode == "auto" {
                                    "自动模式首选"
                                } else {
                                    "UDP 模式"
                                }
                            }
                        }
                    }
                    section { class: "policy-section yamux-settings",
                        div { class: "section-heading",
                            div { class: "section-title",
                                span { "加密 UDP 会话池" }
                                span { class: "p-tag p-tag-secondary mode-effect-tag",
                                    "仅作用于 UDP relay"
                                }
                            }
                            strong { {format!("{} 条", summary().udp_session_pool_size)} }
                        }
                        div { class: "field-pair",
                            label { class: "field",
                                span {

                                    {icon("share", "")}
                                    "UDP 会话数"
                                }
                                {
                                    number_input(
                                        move || summary().udp_session_pool_size as u64,
                                        set_number("udp_session_pool_size"),
                                        disabled,
                                        Some(1),
                                        Some(8),
                                        "",
                                    )
                                }
                                small { "已认证 UDP 会话数，范围 1–8，默认 4。" }
                            }
                        }
                        p { "RSA 认证，UDP 数据使用 AES-256-GCM；不重传、不保序。" }
                    }
                }
            }
            if summary().transport_mode != "udp" {
                section { class: "panel p-card span-12 egress-yamux-panel",
                    div { class: "panel-heading inline",
                        h2 { "UDP 数据 · TCP/Yamux" }
                        span { class: "p-tag p-tag-info",
                            {
                                if summary().transport_mode == "auto" {
                                    "自动回退通道"
                                } else {
                                    "全 TCP 模式"
                                }
                            }
                        }
                    }
                    section { class: "policy-section yamux-settings",
                        div { class: "section-heading",
                            div { class: "section-title",
                                span { "UDP Yamux" }
                                span { class: "p-tag p-tag-secondary mode-effect-tag",
                                    "作用于 UDP relay 子流"
                                }
                            }
                            strong { {format!("{} max sessions", summary().udp_yamux_sessions)} }
                        }
                        div { class: "field-pair",
                            label { class: "field",
                                span {

                                    {icon("share", "")}
                                    "外层连接"
                                }
                                {
                                    number_input(
                                        move || summary().udp_yamux_sessions as u64,
                                        set_number("udp_yamux_sessions"),
                                        disabled,
                                        Some(1),
                                        None,
                                        "",
                                    )
                                }
                            }
                            label { class: "field",
                                span {

                                    {icon("network", "")}
                                    "并发子流"
                                }
                                {
                                    number_input(
                                        move || summary().udp_yamux_max_streams_per_session as u64,
                                        set_number("udp_yamux_max_streams_per_session"),
                                        disabled,
                                        Some(1),
                                        None,
                                        "",
                                    )
                                }
                            }
                            label { class: "field",
                                span {

                                    {icon("timer", "")}
                                    "打开子流超时"
                                }
                                {
                                    number_input(
                                        move || summary().udp_yamux_open_stream_timeout_secs,
                                        set_number("udp_yamux_open_stream_timeout_secs"),
                                        disabled,
                                        None,
                                        None,
                                        " s",
                                    )
                                }
                            }
                            label { class: "field",
                                span {

                                    {icon("heart-pulse", "")}
                                    "Keepalive"
                                }
                                {
                                    number_input(
                                        move || summary().udp_yamux_keepalive_interval_secs,
                                        set_number("udp_yamux_keepalive_interval_secs"),
                                        disabled,
                                        None,
                                        None,
                                        " s",
                                    )
                                }
                            }
                            label { class: "field",
                                span {

                                    {icon("send", "")}
                                    "写超时"
                                }
                                {
                                    number_input(
                                        move || summary().udp_yamux_connection_write_timeout_secs,
                                        set_number("udp_yamux_connection_write_timeout_secs"),
                                        disabled,
                                        None,
                                        None,
                                        " s",
                                    )
                                }
                            }
                            label { class: "field",
                                span {

                                    {icon("panels", "")}
                                    "流控窗口"
                                }
                                {
                                    number_input(
                                        move || summary().udp_yamux_stream_window_size_kb as u64,
                                        set_number("udp_yamux_stream_window_size_kb"),
                                        disabled,
                                        Some(256),
                                        None,
                                        " KB",
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
