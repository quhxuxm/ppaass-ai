use leptos::prelude::*;
use serde_json::json;

use crate::bridge::invoke;
use crate::components::icon::icon;
use crate::components::ui::text_field;
use crate::desktop;
use crate::formatters::format_bytes;
use crate::models::{CapturedPacket, PacketCaptureReport};
use crate::state::expect_state;

mod details;
mod results;

const AUTO_REFRESH_MAX_FILE_BYTES: u64 = 32 * 1024 * 1024;

pub fn capture_view() -> impl IntoView {
    let state = expect_state();
    let (report, set_report) = signal(Option::<PacketCaptureReport>::None);
    let (loading, set_loading) = signal(false);
    let in_flight = RwSignal::new(false);
    let error = RwSignal::new(String::new());
    let (selected, set_selected) = signal(Option::<CapturedPacket>::None);
    let (confirm_clear, set_confirm_clear) = signal(false);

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
        set_loading.set(show_loading);
        leptos::task::spawn_local(async move {
            let result = invoke::<PacketCaptureReport>(
                "get_packet_capture",
                json!({ "configPath": config.path, "limit": 2000 }),
            )
            .await;
            match result {
                Ok(next) => {
                    set_report.try_set(Some(next));
                    error.try_set(String::new());
                }
                Err(message) => {
                    error.try_set(message);
                }
            }
            set_loading.try_set(false);
            in_flight.try_set(false);
        });
    };

    Effect::new(move |_| {
        let _ = state.capture_refresh.get();
        refresh(true);
    });

    if let Ok(timer) =
        set_interval_with_handle(move || refresh(false), std::time::Duration::from_secs(5))
    {
        on_cleanup(move || timer.clear());
    }
    let locked = move || state.config_locked();
    let busy = move || state.busy.get();
    let running = move || state.agent.get().running;
    let enabled = move || state.packet_capture.get().enabled;

    view! {
        <div class="content-grid capture-page">
            <section class="panel p-card span-12 capture-console">
                <div class="panel-heading inline capture-console-heading">
                    <h2>"明文抓包"</h2>
                    <div class="capture-heading-actions">
                        <span class=move || format!(
                            "p-tag p-tag-{}",
                            if !running() { "secondary" } else if enabled() { "success" } else { "warn" },
                        )>
                            {move || if !running() { "Agent 已停止" } else if enabled() { "正在抓包" } else { "抓包已关闭" }}
                        </span>
                        <button
                            class="p-button p-button-small"
                            class:p-button-danger=enabled
                            class:p-button-success=move || !enabled()
                            disabled=move || busy() || !running()
                            on:click=move |_| {
                                let next = !enabled();
                                leptos::task::spawn_local(desktop::toggle_capture(state, next));
                            }
                        >
                            {move || icon(if enabled() { "stop" } else { "play" }, "p-button-icon")}
                            <span>{move || if enabled() { "关闭抓包" } else { "开启抓包" }}</span>
                        </button>
                        <button
                            class="p-button p-button-danger p-button-outlined p-button-small"
                            disabled=busy
                            on:click=move |_| set_confirm_clear.set(true)
                        >
                            {icon("trash", "p-button-icon")}
                            <span>"清空"</span>
                        </button>
                        <button class="p-button p-button-secondary p-button-outlined p-button-small" on:click=move |_| refresh(true)>
                            {icon("refresh", "p-button-icon")}
                            <span>"刷新"</span>
                        </button>
                    </div>
                </div>

                <div class="capture-console-grid">
                    <label class="field capture-output-setting">
                        <span>{icon("file-down", "")}"PCAP 输出文件"</span>
                        {text_field(
                            move || state.summary().tun_packet_capture_file,
                            Callback::new(move |value| {
                                desktop::set_field(state, "tun_packet_capture_file", json!(value))
                            }),
                            locked,
                            "",
                        )}
                        <small class="field-help">"保存抓包数据的磁盘路径；开关与清空立即生效，无需重启 Agent。"</small>
                    </label>
                    <div class="capture-metrics">
                        <div class="metric-tile">
                            {icon("file-down", "")}
                            <span>"数据包总数"</span>
                            <div class="capture-metric-value">
                                <strong>{move || report.with(|value| value.as_ref().map_or_else(|| "—".into(), |item| item.total_packets.to_string()))}</strong>
                                <small>{move || if report.with(Option::is_some) { "包" } else { "尚未读取" }}</small>
                            </div>
                        </div>
                        <div class="metric-tile">
                            {icon("send", "")}
                            <span>"上传流量"</span>
                            <div class="capture-metric-value">
                                <strong>{move || report.with(|value| value.as_ref().map_or_else(|| "—".into(), |item| capture_bytes(item.upload_bytes)))}</strong>
                                <small>{move || format!("{} 包", report.with(|value| value.as_ref().map_or(0, |item| item.upload_packets)))}</small>
                            </div>
                        </div>
                        <div class="metric-tile">
                            {icon("cloud", "")}
                            <span>"下载流量"</span>
                            <div class="capture-metric-value">
                                <strong>{move || report.with(|value| value.as_ref().map_or_else(|| "—".into(), |item| capture_bytes(item.download_bytes)))}</strong>
                                <small>{move || format!("{} 包", report.with(|value| value.as_ref().map_or(0, |item| item.download_packets)))}</small>
                            </div>
                        </div>
                        <div class="metric-tile">
                            {icon("database", "")}
                            <span>"文件大小"</span>
                            <div class="capture-metric-value">
                                <strong>{move || report.with(|value| value.as_ref().map_or_else(|| "—".into(), |item| capture_bytes(item.file_size)))}</strong>
                                <small>{move || report.with(|value| match value { Some(item) if !item.exists => "未生成", Some(item) if item.total_packets == 0 && item.file_size > 0 => "仅文件头", Some(_) => "磁盘占用", None => "尚未读取" })}</small>
                            </div>
                        </div>
                    </div>
                </div>

                <Show when=move || running() && !enabled()>
                    <p class="capture-notice warning">"抓包默认关闭。点击“开启抓包”即可立即开始，无需重启 Agent。"</p>
                </Show>
                <Show when=move || (!running() || enabled()) && report.with(|value| value.as_ref().is_some_and(|report| !report.exists))>
                    <p class="capture-notice">"尚未生成抓包文件。启动 Agent 并产生 TUN、HTTP 或 SOCKS5 流量后会自动显示。"</p>
                </Show>
                <Show when=move || report.with(|value| value.as_ref().is_some_and(|report| report.file_size > AUTO_REFRESH_MAX_FILE_BYTES))>
                    <p class="capture-notice warning">{format!("PCAP 已超过 {}，为避免反复扫描大文件已暂停自动刷新。点击“刷新”查看最新数据，或清空抓包文件后恢复自动刷新。", format_bytes(AUTO_REFRESH_MAX_FILE_BYTES))}</p>
                </Show>
                {move || {
                    let message = error.get();
                    (!message.is_empty()).then(|| view! { <p class="capture-notice error" role="alert">{message}</p> })
                }}
            </section>

            {results::results(report, loading, set_selected)}
            {move || selected.get().map(|packet| details::packet_details(packet, set_selected))}

            {move || {
                confirm_clear
                    .get()
                    .then(|| {
                        view! {
                            <div class="app-dialog-backdrop">
                                <div class="app-dialog p-dialog capture-clear-dialog" role="dialog" aria-modal="true" aria-label="清空抓包文件">
                                    <div class="app-dialog-header">
                                        <h3>"清空抓包文件"</h3>
                                        <button class="p-button p-button-text p-button-icon-only dialog-close" aria-label="关闭"
                                            on:click=move |_| set_confirm_clear.set(false)>{icon("close", "p-button-icon")}</button>
                                    </div>
                                    <div class="app-dialog-body">
                                        <p>"将永久删除当前列表中的全部抓包记录。Agent 无需重启，若抓包已开启，清空后会立即继续记录新数据包。"</p>
                                    </div>
                                    <div class="app-dialog-footer">
                                        <button class="p-button p-button-text" on:click=move |_| set_confirm_clear.set(false)>
                                            "取消"
                                        </button>
                                        <button
                                            class="p-button p-button-danger"
                                            on:click=move |_| {
                                                set_confirm_clear.set(false);
                                                set_selected.set(None);
                                                leptos::task::spawn_local(desktop::clear_capture(state));
                                            }
                                        >
                                            "确认清空"
                                        </button>
                                    </div>
                                </div>
                            </div>
                        }
                    })
            }}
        </div>
    }
}

fn capture_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} 字节")
    } else {
        format_bytes(bytes)
    }
}
