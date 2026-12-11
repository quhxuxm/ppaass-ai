use leptos::prelude::*;
use serde_json::json;

use crate::bridge::invoke;
use crate::components::icon::icon;
use crate::components::ui::text_field;
use crate::desktop;
use crate::formatters::{format_bytes, packet_time};
use crate::models::{CapturedPacket, PacketCaptureReport};
use crate::state::expect_state;

pub fn capture_view() -> impl IntoView {
    let state = expect_state();
    let (report, set_report) = signal(Option::<PacketCaptureReport>::None);
    let (loading, set_loading) = signal(false);
    let (query, set_query) = signal(String::new());
    let (direction, set_direction) = signal("all".to_string());
    let (protocol, set_protocol) = signal("all".to_string());
    let (min_kb, set_min_kb) = signal(0u64);
    let (selected, set_selected) = signal(Option::<CapturedPacket>::None);
    let (confirm_clear, set_confirm_clear) = signal(false);

    let refresh = move || {
        let Some(config) = state.config.get_untracked() else {
            return;
        };
        if !crate::bridge::has_tauri() {
            return;
        }
        set_loading.set(true);
        leptos::task::spawn_local(async move {
            let result = invoke::<PacketCaptureReport>(
                "get_packet_capture",
                json!({ "configPath": config.path, "limit": 2000 }),
            )
            .await;
            if let Ok(next) = result {
                set_report.set(Some(next));
            }
            set_loading.set(false);
        });
    };

    Effect::new(move |_| {
        let _ = state.capture_refresh.get();
        refresh();
    });

    let locked = move || state.config_locked();
    let busy = move || state.busy.get();
    let running = move || state.agent.get().running;
    let enabled = move || state.packet_capture.get().enabled;

    view! {
        <div class="content-grid capture-page">
            <section class="panel span-12 capture-console">
                <div class="panel-heading inline capture-console-heading">
                    <h2>"明文抓包"</h2>
                    <div class="capture-heading-actions">
                        <span class=move || format!(
                            "p-tag p-tag-{}",
                            if enabled() { "success" } else { "secondary" },
                        )>
                            {move || if enabled() { "抓包中" } else { "已关闭" }}
                        </span>
                        <button
                            class="p-button"
                            disabled=move || busy() || !running()
                            on:click=move |_| {
                                let next = !enabled();
                                leptos::task::spawn_local(desktop::toggle_capture(state, next));
                            }
                        >
                            {move || icon(if enabled() { "stop" } else { "play" }, "")}
                            <span>{move || if enabled() { "关闭抓包" } else { "开启抓包" }}</span>
                        </button>
                        <button
                            class="p-button p-button-danger p-button-outlined"
                            disabled=busy
                            on:click=move |_| set_confirm_clear.set(true)
                        >
                            {icon("trash", "")}
                            <span>"清空"</span>
                        </button>
                        <button class="p-button p-button-secondary" on:click=move |_| refresh()>
                            {icon("refresh", "")}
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
                            locked(),
                            "capture.pcap",
                        )}
                        <small class="field-help">"保存抓包数据的磁盘路径；开关与清空立即生效，无需重启 Agent。"</small>
                    </label>
                    <div class="capture-metrics">
                        <div class="metric-tile">
                            {icon("file-down", "")}
                            <span>"数据包总数"</span>
                            <strong>{move || report.get().map(|item| item.total_packets.to_string()).unwrap_or_else(|| "—".to_string())}</strong>
                        </div>
                        <div class="metric-tile">
                            {icon("send", "")}
                            <span>"上传流量"</span>
                            <strong>{move || report.get().map(|item| format_bytes(item.upload_bytes)).unwrap_or_else(|| "—".to_string())}</strong>
                        </div>
                        <div class="metric-tile">
                            {icon("cloud", "")}
                            <span>"下载流量"</span>
                            <strong>{move || report.get().map(|item| format_bytes(item.download_bytes)).unwrap_or_else(|| "—".to_string())}</strong>
                        </div>
                        <div class="metric-tile">
                            {icon("database", "")}
                            <span>"文件大小"</span>
                            <strong>{move || report.get().map(|item| format_bytes(item.file_size)).unwrap_or_else(|| "—".to_string())}</strong>
                        </div>
                    </div>
                </div>

                <div class="capture-filters field-pair">
                    <label class="field">
                        <span>"搜索"</span>
                        <input
                            class="p-inputtext"
                            type="text"
                            placeholder="地址、端口或摘要"
                            prop:value=query
                            on:input=move |event| set_query.set(event_target_value(&event))
                        />
                    </label>
                    <label class="field">
                        <span>"方向"</span>
                        <select
                            class="app-select-native"
                            prop:value=direction
                            on:change=move |event| set_direction.set(event_target_value(&event))
                        >
                            <option value="all">"全部"</option>
                            <option value="upload">"上传"</option>
                            <option value="download">"下载"</option>
                        </select>
                    </label>
                    <label class="field">
                        <span>"协议"</span>
                        <select
                            class="app-select-native"
                            prop:value=protocol
                            on:change=move |event| set_protocol.set(event_target_value(&event))
                        >
                            <option value="all">"全部"</option>
                            <option value="tcp">"TCP"</option>
                            <option value="udp">"UDP"</option>
                            <option value="dns">"DNS"</option>
                            <option value="quic">"QUIC"</option>
                        </select>
                    </label>
                    <label class="field">
                        <span>"最小包大小（KB）"</span>
                        <input
                            class="p-inputtext"
                            type="number"
                            min="0"
                            prop:value=move || min_kb.get().to_string()
                            on:input=move |event| {
                                set_min_kb.set(event_target_value(&event).parse().unwrap_or(0))
                            }
                        />
                    </label>
                </div>

                <div class="capture-table">
                    {move || {
                        if loading.get() {
                            return view! { <div class="empty-state">"正在读取抓包数据…"</div> }
                                .into_any();
                        }
                        let Some(current) = report.get() else {
                            return view! { <div class="empty-state">"尚未读取抓包数据"</div> }
                                .into_any();
                        };
                        let needle = query.get().to_lowercase();
                        let dir = direction.get();
                        let proto = protocol.get();
                        let min_bytes = min_kb.get() * 1024;
                        let rows: Vec<CapturedPacket> = current
                            .packets
                            .into_iter()
                            .filter(|packet| {
                                (dir == "all" || packet.direction == dir)
                                    && (proto == "all"
                                        || packet.protocol.to_lowercase() == proto
                                        || packet
                                            .sub_protocol
                                            .as_deref()
                                            .map(|value| value.to_lowercase() == proto)
                                            .unwrap_or(false))
                                    && packet.payload_length as u64 >= min_bytes
                                    && (needle.is_empty()
                                        || packet.summary.to_lowercase().contains(&needle)
                                        || packet.source.to_lowercase().contains(&needle)
                                        || packet.destination.to_lowercase().contains(&needle))
                            })
                            .collect();
                        if rows.is_empty() {
                            return view! { <div class="empty-state">"没有匹配的抓包记录"</div> }
                                .into_any();
                        }
                        view! {
                            <table class="p-datatable-table capture-table-grid">
                                <thead>
                                    <tr>
                                        <th>"#"</th>
                                        <th>"时间"</th>
                                        <th>"方向"</th>
                                        <th>"源"</th>
                                        <th>"目标"</th>
                                        <th>"协议"</th>
                                        <th>"长度"</th>
                                        <th>"摘要"</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {rows
                                        .into_iter()
                                        .map(|packet| {
                                            let row = packet.clone();
                                            view! {
                                                <tr on:click=move |_| set_selected.set(Some(row.clone()))>
                                                    <td>{packet.number}</td>
                                                    <td>{packet_time(packet.timestamp_ms)}</td>
                                                    <td>{packet.direction.clone()}</td>
                                                    <td>{endpoint(&packet, true)}</td>
                                                    <td>{endpoint(&packet, false)}</td>
                                                    <td>{packet.protocol.clone()}</td>
                                                    <td>{packet.length}</td>
                                                    <td>{packet.summary.clone()}</td>
                                                </tr>
                                            }
                                        })
                                        .collect_view()}
                                </tbody>
                            </table>
                        }
                            .into_any()
                    }}
                </div>
            </section>

            {move || {
                selected
                    .get()
                    .map(|packet| {
                        view! {
                            <div class="app-dialog-backdrop" on:click=move |_| set_selected.set(None)>
                                <div class="app-dialog p-dialog" on:click=move |event| event.stop_propagation()>
                                    <div class="app-dialog-header">
                                        <h3>{format!("数据包 #{}", packet.number)}</h3>
                                        <button class="p-button p-button-text" on:click=move |_| set_selected.set(None)>
                                            {icon("close", "")}
                                        </button>
                                    </div>
                                    <div class="app-dialog-body">
                                        <div class="kv-list">
                                            <div class="kv-row"><span>"摘要"</span><strong>{packet.summary.clone()}</strong></div>
                                            <div class="kv-row"><span>"源"</span><strong>{endpoint(&packet, true)}</strong></div>
                                            <div class="kv-row"><span>"目标"</span><strong>{endpoint(&packet, false)}</strong></div>
                                            <div class="kv-row"><span>"协议"</span><strong>{packet.protocol.clone()}</strong></div>
                                        </div>
                                        <pre class="capture-payload">{packet.payload_text.clone()}</pre>
                                    </div>
                                </div>
                            </div>
                        }
                    })
            }}

            {move || {
                confirm_clear
                    .get()
                    .then(|| {
                        view! {
                            <div class="app-dialog-backdrop">
                                <div class="app-dialog p-dialog">
                                    <div class="app-dialog-header"><h3>"清空抓包文件"</h3></div>
                                    <div class="app-dialog-body">
                                        <p>"此操作会删除当前抓包文件内容，确定继续吗？"</p>
                                    </div>
                                    <div class="app-dialog-footer">
                                        <button class="p-button p-button-text" on:click=move |_| set_confirm_clear.set(false)>
                                            "取消"
                                        </button>
                                        <button
                                            class="p-button p-button-danger"
                                            on:click=move |_| {
                                                set_confirm_clear.set(false);
                                                leptos::task::spawn_local(desktop::clear_capture(state));
                                            }
                                        >
                                            "清空"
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

fn endpoint(packet: &CapturedPacket, source: bool) -> String {
    let (host, port) = if source {
        (&packet.source, packet.source_port)
    } else {
        (&packet.destination, packet.destination_port)
    };
    match port {
        Some(port) => format!("{host}:{port}"),
        None => host.clone(),
    }
}
