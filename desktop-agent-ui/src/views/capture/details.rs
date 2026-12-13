use crate::reactive::prelude::*;

use crate::components::{icon::icon, ui::use_modal_dialog};
use crate::formatters::packet_time;
use crate::models::CapturedPacket;

use super::packet::{direction_label, endpoint, protocol_labels};

pub(super) fn packet_details(
    packet: CapturedPacket,
    selected: UiSignal<Option<CapturedPacket>>,
) -> Element {
    rsx! {
        PacketDetails { packet, selected }
    }
}

#[component]
fn PacketDetails(packet: CapturedPacket, selected: UiSignal<Option<CapturedPacket>>) -> Element {
    let dialog = use_modal_dialog();
    let title = format!("数据包 #{}", packet.number);
    let dialog_label = title.clone();
    let subtitle = format!(
        "{} · IPv{} · {}",
        direction_label(&packet.direction),
        packet.ip_version,
        protocol_labels(&packet).join(" / ")
    );
    rsx! {
        dialog {
            "aria-label": dialog_label,
            onmounted: move |event: MountedEvent| dialog.mount(event.data().as_web_event()),
            oncancel: move |event: CancelEvent| {
                event.prevent_default();
                selected.set(None);
            },
            class: "p-dialog capture-packet-dialog",
            header { class: "p-dialog-header",
                strong { {title} }
                button {
                    "aria-label": "关闭",
                    onclick: move |_| { selected.set(None) },
                    class: "p-button p-button-text p-button-icon-only dialog-close",
                    {icon("close", "p-button-icon")}
                }
            }
            div { class: "p-dialog-content",
                p { class: "capture-dialog-subtitle", {subtitle} }
                div { class: "capture-detail-grid",
                    div {

                        span { "源地址" }
                        code { {endpoint(&packet.source, packet.source_port)} }
                    }
                    div {

                        span { "目标地址" }
                        code { {endpoint(&packet.destination, packet.destination_port)} }
                    }
                    div {

                        span { "时间" }
                        strong { {packet_time(packet.timestamp_ms)} }
                    }
                    div {

                        span { "包长度" }
                        strong { {format!("{} B", packet.length)} }
                    }
                }
                section { class: "capture-protocol-analysis",
                    h3 { "协议分析" }
                    {packet.protocol_layers.into_iter().map(|layer| rsx! {
                        details { open: true,
                            summary {
                                strong { {layer.name} }
                                span { {layer.summary} }
                            }
                            dl {
                                {layer.fields.into_iter().map(|field| rsx! {
                                    dt { {field.name} }
                                    dd { {field.value} }
                                }).into_iter()}
                            }
                        }
                    }).into_iter()}
                }
                div { class: "capture-payload",
                    div {

                        span { {format!("Payload Hex（完整 {} 字节）", packet.payload_length)} }
                        pre { {empty_payload(packet.payload_hex)} }
                    }
                    div {

                        span { "ASCII" }
                        pre { {empty_payload(packet.payload_text)} }
                    }
                }
            }
        }
    }
}

fn empty_payload(value: String) -> String {
    if value.is_empty() {
        "无 Payload".into()
    } else {
        value
    }
}

#[component]
pub(super) fn ClearCaptureDialog(
    confirm_clear: UiSignal<bool>,
    selected: UiSignal<Option<CapturedPacket>>,
) -> Element {
    let state = crate::state::expect_state();
    let dialog = use_modal_dialog();
    rsx! {
        dialog {
            "aria-label": "清空抓包文件",
            onmounted: move |event: MountedEvent| dialog.mount(event.data().as_web_event()),
            oncancel: move |event: CancelEvent| {
                event.prevent_default();
                confirm_clear.set(false);
            },
            class: "p-dialog capture-clear-dialog",
            header { class: "p-dialog-header",
                strong { "清空抓包文件" }
                button {
                    "aria-label": "关闭",
                    onclick: move |_| confirm_clear.set(false),
                    class: "p-button p-button-text p-button-icon-only dialog-close",
                    {icon("close", "p-button-icon")}
                }
            }
            div { class: "p-dialog-content",
                p {
                    "将永久删除当前列表中的全部抓包记录。Agent 无需重启，若抓包已开启，清空后会立即继续记录新数据包。"
                }
            }
            footer { class: "p-dialog-footer",
                button {
                    onclick: move |_| confirm_clear.set(false),
                    class: "p-button p-button-secondary",
                    "取消"
                }
                button {
                    onclick: move |_| {
                        confirm_clear.set(false);
                        selected.set(None);
                        crate::bridge::spawn(crate::desktop::clear_capture(state));
                    },
                    class: "p-button p-button-danger",
                    "确认清空"
                }
            }
        }
    }
}
