use leptos::prelude::*;
use serde_json::json;

use crate::components::icon::icon;
use crate::components::ui::{select_input, text_field, toggle};
use crate::desktop;
use crate::state::expect_state;

pub fn forwarding_view() -> impl IntoView {
    let state = expect_state();
    let summary = Memo::new(move |_| state.summary());
    let locked = move || state.config_locked();
    let set_text = move |field: &'static str| {
        Callback::new(move |value: String| desktop::set_field(state, field, json!(value)))
    };
    let set_bool = move |field: &'static str| {
        Callback::new(move |value: bool| desktop::set_field(state, field, json!(value)))
    };

    view! {
        <div class="content-grid">
            <section class="card-group span-12">
                <div class="card-group-heading">
                    <div>
                        <h2>"HTTP / SOCKS5 代理"</h2>
                        <p>{move || summary.get().listen_addr}</p>
                    </div>
                    <span class="p-tag p-tag-success">"随代理启动"</span>
                </div>
                <div class="card-group-grid">
                    <div class="panel p-card">
                        <h2>"代理入口"</h2>
                        <div class="method-summary">
                            <div class="method-fact"><span>"入站协议"</span><strong>"HTTP / SOCKS5"</strong></div>
                            <div class="method-fact">
                                <span>"监听状态"</span>
                                <strong>"随代理启动"</strong>
                            </div>
                        </div>
                        <label class="field">
                            <span>{icon("radio-tower", "")}"监听地址"</span>
                            {text_field(
                                move || summary.get().listen_addr,
                                set_text("listen_addr"),
                                locked,
                                "127.0.0.1:8080",
                            )}
                        </label>
                    </div>
                    <div class="panel p-card">
                        <div class="panel-heading inline">
                            <h2>"代理状态"</h2>
                            <span class="p-tag p-tag-info">{move || super::overview::forwarding_label(summary.get().tun_enabled)}</span>
                        </div>
                        <div class="kv-list">
                            <div class="kv-row"><span>"监听"</span><strong>{move || summary.get().listen_addr}</strong></div>
                            <div class="kv-row"><span>"协议"</span><strong>"HTTP / SOCKS5"</strong></div>
                            <div class="kv-row">
                                <span>"状态"</span>
                                <strong>"随代理启动"</strong>
                            </div>
                        </div>
                    </div>
                </div>
            </section>

            <section class="card-group span-12">
                <div class="card-group-heading">
                    <div>
                        <h2>"TUN 模式"</h2>
                        <p>{move || format!("{} · {}", summary.get().tun_name, summary.get().tun_ipv4)}</p>
                    </div>
                    {toggle("TUN 模式", move || summary.get().tun_enabled, set_bool("tun_enabled"), locked)}
                </div>
                <div class="card-group-grid">
                    <div class="panel p-card">
                        <h2>"TUN 设备"</h2>
                        <div class="method-summary">
                            <div class="method-fact"><span>"转发方式"</span><strong>"虚拟网卡"</strong></div>
                            <div class="method-fact">
                                <span>"当前状态"</span>
                                <strong>{move || if summary.get().tun_enabled { "已启用" } else { "未启用" }}</strong>
                            </div>
                        </div>
                        <label class="field">
                            <span>{icon("monitor", "")}"名称"</span>
                            {text_field(move || summary.get().tun_name, set_text("tun_name"), locked, "utun")}
                        </label>
                        <label class="field">
                            <span>{icon("route", "")}"IPv4 地址"</span>
                            {text_field(move || summary.get().tun_ipv4, set_text("tun_ipv4"), locked, "198.18.0.1/15")}
                            <small class="field-help">"使用不与局域网或 VMware vmnet 重叠的 CIDR；默认 198.18.0.1/15。"</small>
                        </label>
                    </div>
                    <div class="panel p-card">
                        <h2>"TUN 专属策略"</h2>
                        <div class="toggle-list">
                            <div class="switch-row">
                                <span>"代理普通 UDP"</span>
                                {toggle("代理普通 UDP", move || summary.get().tun_proxy_udp, set_bool("tun_proxy_udp"), locked)}
                            </div>
                            <small class="field-help">"关闭后普通 UDP 直连；DNS 与 QUIC 单独分流。"</small>
                            <div class="switch-row">
                                <span>"DNS 经 Proxy"</span>
                                {toggle("DNS 经 Proxy", move || summary.get().tun_proxy_dns, set_bool("tun_proxy_dns"), locked)}
                            </div>
                            <small class="field-help">"仅控制传统 DNS（53 端口）。"</small>
                        </div>
                        <label class="field">
                            <span>{icon("zap", "")}"QUIC（UDP/443）策略"</span>
                            {select_input(
                                "QUIC（UDP/443）策略",
                                move || summary.get().tun_quic_policy,
                                vec![
                                    ("allow".to_string(), "允许 QUIC".to_string()),
                                    ("block".to_string(), "阻断 QUIC".to_string()),
                                ],
                                Callback::new(move |value| {
                                    desktop::set_field(state, "tun_quic_policy", json!(value))
                                }),
                                locked,
                            )}
                            <small class="field-help">"允许：UDP/443 按规则转发；阻断：回退 TCP/TLS。"</small>
                        </label>
                    </div>
                </div>
            </section>
        </div>
    }
}
