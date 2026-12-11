use leptos::prelude::*;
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

pub fn egress_view() -> impl IntoView {
    let state = expect_state();
    let summary = Memo::new(move |_| state.summary());
    let locked = move || state.config_locked();
    let egress_denied = move || !state.can_edit_egress();
    let disabled = move || locked() || egress_denied();
    let threads_disabled = move || locked() || !state.can_edit_runtime_threads();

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

    view! {
        <div class="content-grid egress-grid">
            <section class="panel span-12 egress-transport-panel">
                <div class="panel-heading inline">
                    <h2>"传输策略"</h2>
                    <span class="p-tag p-tag-info">"TCP 始终走 TCP"</span>
                </div>
                {move || {
                    (!state.can_edit_egress())
                        .then(|| {
                            view! {
                                <p class="field-help">"当前账户没有修改传输策略的权限，字段已锁定。"</p>
                            }
                        })
                }}
                <div class="field-pair channel-parameters-grid">
                    <label class="field">
                        <span>{icon("waypoints", "")}"UDP 代理通道"</span>
                        {select_input(
                            summary.get().transport_mode,
                            options(&[
                                ("auto", "自动模式"),
                                ("udp", "原生 UDP 模式"),
                                ("tcp", "全 TCP 模式"),
                            ]),
                            set_string("transport_mode"),
                            disabled(),
                        )}
                        <small>"自动：原生 UDP 超时后仅该 session 转 TCP/Yamux；TCP 始终走 TCP。"</small>
                    </label>
                    <label class="field">
                        <span>{icon("clock", "")}"控制连接超时"</span>
                        {number_input(
                            summary.get().connect_timeout_secs,
                            set_number("connect_timeout_secs"),
                            disabled(),
                            None,
                            None,
                            " s",
                        )}
                    </label>
                    <label class="field">
                        <span>{icon("package", "")}"消息压缩"</span>
                        {select_input(
                            summary.get().compression_mode,
                            options(&[
                                ("none", "不压缩"),
                                ("lz4", "LZ4"),
                                ("gzip", "GZip"),
                                ("zstd", "Zstd"),
                            ]),
                            set_string("compression_mode"),
                            disabled(),
                        )}
                    </label>
                </div>
            </section>

            <section class="panel span-12">
                <div class="panel-heading inline">
                    <h2>"加密 UDP 会话池"</h2>
                    <span class="p-tag p-tag-secondary">"仅作用于 UDP relay"</span>
                </div>
                <div class="field-pair">
                    <label class="field">
                        <span>{icon("share", "")}"UDP 会话数"</span>
                        {number_input(
                            summary.get().udp_session_pool_size as u64,
                            set_number("udp_session_pool_size"),
                            disabled(),
                            Some(1),
                            Some(8),
                            "",
                        )}
                        <small>"已认证 UDP 会话数，范围 1–8，默认 4。"</small>
                    </label>
                </div>
            </section>

            <section class="panel span-12 egress-yamux-panel">
                <div class="panel-heading inline">
                    <h2>"TCP / Yamux 流控"</h2>
                    <span class="p-tag p-tag-info">"TCP 与回退通道"</span>
                </div>
                <div class="field-pair channel-parameters-grid">
                    <label class="field">
                        <span>"会话数"</span>
                        {number_input(
                            summary.get().udp_yamux_sessions as u64,
                            set_number("udp_yamux_sessions"),
                            disabled(),
                            Some(1),
                            None,
                            "",
                        )}
                    </label>
                    <label class="field">
                        <span>"每会话最大流"</span>
                        {number_input(
                            summary.get().udp_yamux_max_streams_per_session as u64,
                            set_number("udp_yamux_max_streams_per_session"),
                            disabled(),
                            Some(1),
                            None,
                            "",
                        )}
                    </label>
                    <label class="field">
                        <span>"开流超时"</span>
                        {number_input(
                            summary.get().udp_yamux_open_stream_timeout_secs,
                            set_number("udp_yamux_open_stream_timeout_secs"),
                            disabled(),
                            None,
                            None,
                            " s",
                        )}
                    </label>
                    <label class="field">
                        <span>"保活间隔"</span>
                        {number_input(
                            summary.get().udp_yamux_keepalive_interval_secs,
                            set_number("udp_yamux_keepalive_interval_secs"),
                            disabled(),
                            None,
                            None,
                            " s",
                        )}
                    </label>
                    <label class="field">
                        <span>"写超时"</span>
                        {number_input(
                            summary.get().udp_yamux_connection_write_timeout_secs,
                            set_number("udp_yamux_connection_write_timeout_secs"),
                            disabled(),
                            None,
                            None,
                            " s",
                        )}
                    </label>
                    <label class="field">
                        <span>"流窗口"</span>
                        {number_input(
                            summary.get().udp_yamux_stream_window_size_kb as u64,
                            set_number("udp_yamux_stream_window_size_kb"),
                            disabled(),
                            Some(256),
                            None,
                            " KB",
                        )}
                    </label>
                </div>
            </section>

            <section class="panel span-12">
                <div class="panel-heading inline">
                    <h2>"运行线程"</h2>
                    <span class="p-tag p-tag-info">{move || format!("实际 {}", summary.get().effective_runtime_threads)}</span>
                </div>
                <div class="field-pair">
                    <label class="field">
                        <span>{icon("cpu", "")}"Runtime 线程数"</span>
                        {number_input(
                            summary.get().effective_runtime_threads as u64,
                            Callback::new(move |value: u64| {
                                if !threads_disabled() {
                                    desktop::set_field(state, "runtime_threads", json!(value));
                                }
                            }),
                            threads_disabled(),
                            Some(1),
                            None,
                            "",
                        )}
                        <small>"留空使用自动值；修改后重新启动 Agent 生效。"</small>
                    </label>
                </div>
            </section>
        </div>
    }
}
