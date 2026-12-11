use leptos::prelude::*;

use crate::components::icon::icon;
use crate::formatters::packet_time;
use crate::models::CapturedPacket;

use super::results::{direction_label, endpoint, protocol_labels};

pub(super) fn packet_details(
    packet: CapturedPacket,
    selected: WriteSignal<Option<CapturedPacket>>,
) -> impl IntoView {
    let title = format!("数据包 #{}", packet.number);
    let dialog_label = title.clone();
    let subtitle = format!(
        "{} · IPv{} · {}",
        direction_label(&packet.direction),
        packet.ip_version,
        protocol_labels(&packet).join(" / ")
    );
    view! {
        <div class="app-dialog-backdrop" on:click=move |_| selected.set(None)>
            <div class="app-dialog p-dialog capture-packet-dialog" role="dialog" aria-modal="true"
                aria-label=dialog_label on:click=move |event| event.stop_propagation()>
                <div class="app-dialog-header">
                    <h3>{title}</h3>
                    <button class="p-button p-button-text p-button-icon-only dialog-close" aria-label="关闭"
                        on:click=move |_| selected.set(None)>{icon("close", "p-button-icon")}</button>
                </div>
                <div class="app-dialog-body p-dialog-content">
                    <p class="capture-dialog-subtitle">{subtitle}</p>
                    <div class="capture-detail-grid">
                        <div><span>"源地址"</span><code>{endpoint(&packet.source, packet.source_port)}</code></div>
                        <div><span>"目标地址"</span><code>{endpoint(&packet.destination, packet.destination_port)}</code></div>
                        <div><span>"时间"</span><strong>{packet_time(packet.timestamp_ms)}</strong></div>
                        <div><span>"包长度"</span><strong>{format!("{} B", packet.length)}</strong></div>
                    </div>
                    <section class="capture-protocol-analysis">
                        <h3>"协议分析"</h3>
                        {packet.protocol_layers.into_iter().map(|layer| view! {
                            <details open>
                                <summary><strong>{layer.name}</strong><span>{layer.summary}</span></summary>
                                <dl>{layer.fields.into_iter().map(|field| view! {
                                    <dt>{field.name}</dt><dd>{field.value}</dd>
                                }).collect_view()}</dl>
                            </details>
                        }).collect_view()}
                    </section>
                    <div class="capture-payload">
                        <div>
                            <span>{format!("Payload Hex（完整 {} 字节）", packet.payload_length)}</span>
                            <pre>{empty_payload(packet.payload_hex)}</pre>
                        </div>
                        <div><span>"ASCII"</span><pre>{empty_payload(packet.payload_text)}</pre></div>
                    </div>
                </div>
            </div>
        </div>
    }
}

fn empty_payload(value: String) -> String {
    if value.is_empty() {
        "无 Payload".into()
    } else {
        value
    }
}
