use crate::reactive::prelude::*;
use serde_json::json;

use crate::bridge::invoke;
use crate::components::icon::icon;
use crate::components::ui::text_field;
use crate::desktop;
use crate::formatters::format_bytes;
use crate::models::{CapturedPacket, PacketCaptureReport};
use crate::state::expect_state;

mod details;
use details::ClearCaptureDialog;
mod packet;
mod results;

const AUTO_REFRESH_MAX_FILE_BYTES: u64 = 32 * 1024 * 1024;

pub fn capture_view() -> Element {
    rsx! {
        CaptureView {}
    }
}

#[component]
fn CaptureView() -> Element {
    let state = expect_state();
    let report = UiSignal::use_value(|| Option::<PacketCaptureReport>::None);
    let loading = UiSignal::use_value(|| false);
    let in_flight = UiSignal::use_value(|| false);
    let error = UiSignal::use_value(|| String::new());
    let selected = UiSignal::use_value(|| Option::<CapturedPacket>::None);
    let confirm_clear = UiSignal::use_value(|| false);

    let refresh = move |show_loading: bool| {
        if in_flight.get_untracked()
            || !show_loading
                && report.with_untracked(|value| {
                    value
                        .as_ref()
                        .is_some_and(|report| report.file_size > AUTO_REFRESH_MAX_FILE_BYTES)
                })
        {
            return;
        }
        let Some(config) = state.config.get_untracked() else {
            return;
        };
        in_flight.set(true);
        loading.set(show_loading);
        crate::bridge::spawn(async move {
            let result = invoke::<PacketCaptureReport>(
                "get_packet_capture",
                json!({ "configPath": config.path, "limit": 2000 }),
            )
            .await;
            match result {
                Ok(next) => {
                    report.set(Some(next));
                    error.set(String::new());
                }
                Err(message) => {
                    error.set(message);
                }
            }
            loading.set(false);
            in_flight.set(false);
        });
    };

    use_effect(move || {
        let _ = state.capture_refresh.get();
        refresh(true);
    });

    use_hook(|| {
        std::rc::Rc::new(gloo_timers::callback::Interval::new(5000, move || {
            refresh(false)
        }))
    });
    let locked = move || state.config_locked();
    let busy = move || state.busy.get();
    let running = move || state.agent.get().running;
    let enabled = move || state.packet_capture.get().enabled;

    rsx! {
        div { class: "content-grid capture-page",
            section { class: "panel p-card span-12 capture-console",
                div { class: "panel-heading inline capture-console-heading",
                    h2 { "明文抓包" }
                    div { class: "capture-heading-actions",
                        span {
                            class: format!(
                                "p-tag p-tag-{}",
                                if !running() { "secondary" } else if enabled() { "success" } else { "warn" },
                            ),
                            {
                                if !running() {
                                    "Agent 已停止"
                                } else if enabled() {
                                    "正在抓包"
                                } else {
                                    "抓包已关闭"
                                }
                            }
                        }
                        button {
                            disabled: busy() || !running(),
                            onclick: move |_| {
                                {
                                    let next = !enabled();
                                    crate::bridge::spawn(desktop::toggle_capture(state, next));
                                }
                            },
                            class: classes(
                                "p-button p-button-small",
                                &[("p-button-danger", enabled()), ("p-button-success", !enabled())],
                            ),
                            {icon(if enabled() { "stop" } else { "play" }, "p-button-icon")}
                            span { {if enabled() { "关闭抓包" } else { "开启抓包" }} }
                        }
                        button {
                            disabled: busy(),
                            onclick: move |_| { confirm_clear.set(true) },
                            class: "p-button p-button-danger p-button-outlined p-button-small",
                            {icon("trash", "p-button-icon")}
                            span { "清空" }
                        }
                        button {
                            onclick: move |_| { refresh(true) },
                            class: "p-button p-button-secondary p-button-outlined p-button-small",
                            {icon("refresh", "p-button-icon")}
                            span { "刷新" }
                        }
                    }
                }
                div { class: "capture-console-grid",
                    label { class: "field capture-output-setting",
                        span {

                            {icon("file-down", "")}
                            "PCAP 输出文件"
                        }
                        {
                            text_field(
                                move || state.summary().tun_packet_capture_file,
                                Callback::new(move |value| {
                                    desktop::set_field(state, "tun_packet_capture_file", json!(value))
                                }),
                                locked,
                                "",
                            )
                        }
                        small { class: "field-help",
                            "保存抓包数据的磁盘路径；开关与清空立即生效，无需重启 Agent。"
                        }
                    }
                    div { class: "capture-metrics",
                        div { class: "metric-tile",
                            {icon("file-down", "")}
                            span { "数据包总数" }
                            div { class: "capture-metric-value",
                                strong {

                                    {
                                        report
                                            .with(|value| {
                                                value
                                                    .as_ref()
                                                    .map_or_else(|| "—".into(), |item| item.total_packets.to_string())
                                            })
                                    }
                                }
                                small {

                                    {if report.with(Option::is_some) { "包" } else { "尚未读取" }}
                                }
                            }
                        }
                        div { class: "metric-tile",
                            {icon("send", "")}
                            span { "上传流量" }
                            div { class: "capture-metric-value",
                                strong {

                                    {
                                        report
                                            .with(|value| {
                                                value
                                                    .as_ref()
                                                    .map_or_else(
                                                        || "—".into(),
                                                        |item| capture_bytes(item.upload_bytes),
                                                    )
                                            })
                                    }
                                }
                                small {

                                    {
                                        format!(
                                            "{} 包",
                                            report.with(|value| value.as_ref().map_or(0, |item| item.upload_packets)),
                                        )
                                    }
                                }
                            }
                        }
                        div { class: "metric-tile",
                            {icon("cloud", "")}
                            span { "下载流量" }
                            div { class: "capture-metric-value",
                                strong {

                                    {
                                        report
                                            .with(|value| {
                                                value
                                                    .as_ref()
                                                    .map_or_else(
                                                        || "—".into(),
                                                        |item| capture_bytes(item.download_bytes),
                                                    )
                                            })
                                    }
                                }
                                small {

                                    {
                                        format!(
                                            "{} 包",
                                            report.with(|value| value.as_ref().map_or(0, |item| item.download_packets)),
                                        )
                                    }
                                }
                            }
                        }
                        div { class: "metric-tile",
                            {icon("database", "")}
                            span { "文件大小" }
                            div { class: "capture-metric-value",
                                strong {

                                    {
                                        report
                                            .with(|value| {
                                                value
                                                    .as_ref()
                                                    .map_or_else(|| "—".into(), |item| capture_bytes(item.file_size))
                                            })
                                    }
                                }
                                small {

                                    {
                                        report
                                            .with(|value| match value {
                                                Some(item) if !item.exists => "未生成",
                                                Some(item) if item.total_packets == 0 && item.file_size > 0 => {
                                                    "仅文件头"
                                                }
                                                Some(_) => "磁盘占用",
                                                None => "尚未读取",
                                            })
                                    }
                                }
                            }
                        }
                    }
                }
                if running() && !enabled() {
                    p { class: "capture-notice warning",
                        "抓包默认关闭。点击“开启抓包”即可立即开始，无需重启 Agent。"
                    }
                }
                if (!running() || enabled())
                    && report.with(|value| value.as_ref().is_some_and(|report| !report.exists))
                {
                    p { class: "capture-notice",
                        "尚未生成抓包文件。启动 Agent 并产生 TUN、HTTP 或 SOCKS5 流量后会自动显示。"
                    }
                }
                if report
                    .with(|value| {
                        value
                            .as_ref()
                            .is_some_and(|report| report.file_size > AUTO_REFRESH_MAX_FILE_BYTES)
                    })
                {
                    p { class: "capture-notice warning",
                        {
                            format!(
                                "PCAP 已超过 {}，为避免反复扫描大文件已暂停自动刷新。点击“刷新”查看最新数据，或清空抓包文件后恢复自动刷新。",
                                format_bytes(AUTO_REFRESH_MAX_FILE_BYTES),
                            )
                        }
                    }
                }
                {
                    {
                        let message = error.get();
                        (!message.is_empty()).then(|| rsx! {
                            p { role: "alert", class: "capture-notice error", {message} }
                        })
                    }
                }
            }
            {results::results(report, loading, selected)}
            {selected.get().map(|packet| details::packet_details(packet, selected))}
            if confirm_clear.get() {
                ClearCaptureDialog { confirm_clear, selected }
            }
        }
    }
}

fn capture_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} 字节")
    } else {
        format_bytes(bytes)
    }
}
