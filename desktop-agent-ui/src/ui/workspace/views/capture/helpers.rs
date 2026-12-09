use gpui::{div, prelude::*, px, AnyElement};

use crate::logic::formatters::{format_bytes, short_path};
use crate::packet_capture::{CapturedPacket, PacketCaptureReport};

pub(super) const PAGE_SIZE: usize = 200;

pub(super) fn filter_packets(
    report: Option<&PacketCaptureReport>,
    query: &str,
    min_kb: f64,
    direction: &str,
    protocol: &str,
) -> Vec<CapturedPacket> {
    report
        .map(|report| {
            report
                .packets
                .iter()
                .filter(|packet| {
                    if direction != "all" && packet.direction != direction {
                        return false;
                    }
                    if protocol != "all" && packet_protocol(packet) != protocol {
                        return false;
                    }
                    if min_kb > 0.0 && (packet.length as f64) < min_kb * 1024.0 {
                        return false;
                    }
                    if !query.is_empty() {
                        let haystack = format!(
                            "{} {} {} {} {}",
                            packet.summary,
                            packet.source,
                            packet.destination,
                            packet.protocol,
                            packet.payload_text,
                        )
                        .to_lowercase();
                        if !haystack.contains(query) {
                            return false;
                        }
                    }
                    true
                })
                .take(PAGE_SIZE)
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}

pub(super) fn protocol_options(report: Option<&PacketCaptureReport>) -> Vec<String> {
    let mut protocols: Vec<String> = Vec::new();
    if let Some(report) = report {
        for packet in &report.packets {
            let label = packet_protocol(packet);
            if !protocols
                .iter()
                .any(|item| item.eq_ignore_ascii_case(&label))
            {
                protocols.push(label);
            }
        }
    }
    protocols.sort();
    protocols.truncate(8);
    protocols
}

pub(super) fn capture_file_label(capture_file: Option<&str>) -> String {
    capture_file
        .map(|file| short_path(Some(file)))
        .unwrap_or_else(|| "PCAP".to_string())
}

pub(super) fn format_capture_bytes(value: Option<u64>) -> String {
    value
        .map(|value| format_bytes(value as f64))
        .unwrap_or_else(|| "—".to_string())
}

pub(super) fn packet_time(timestamp_ms: u64) -> String {
    let seconds = (timestamp_ms / 1000) as i64;
    let millis = timestamp_ms % 1000;
    chrono::DateTime::from_timestamp(seconds, 0)
        .map(|time| {
            time.with_timezone(&chrono::Local)
                .format("%H:%M:%S")
                .to_string()
        })
        .map(|value| format!("{value}.{millis:03}"))
        .unwrap_or_else(|| "—".to_string())
}

pub(super) fn direction_label(direction: &str) -> &'static str {
    match direction {
        "upload" => "上传",
        "download" => "下载",
        _ => "其他",
    }
}

pub(super) fn packet_protocol(packet: &CapturedPacket) -> String {
    let mut parts = vec![packet.protocol.clone()];
    if let Some(sub) = packet.sub_protocol.as_ref() {
        parts.push(sub.clone());
    }
    if let Some(proxy) = packet.proxy_protocol.as_ref() {
        parts.push(proxy.clone());
    }
    parts.join("/")
}

pub(super) fn selected_packet(
    packet: &CapturedPacket,
    surface: gpui::Hsla,
    border: gpui::Hsla,
    fg: gpui::Hsla,
    fg_muted: gpui::Hsla,
    accent: gpui::Hsla,
) -> AnyElement {
    let mut layers = Vec::new();
    for layer in &packet.protocol_layers {
        let fields = layer
            .fields
            .iter()
            .map(|field| format!("{}: {}", field.name, field.value))
            .collect::<Vec<_>>()
            .join(" · ");
        layers.push(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(
                    div()
                        .text_xs()
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .text_color(accent)
                        .child(layer.name.clone()),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(fg_muted)
                        .child(format!("{} · {}", layer.summary, fields)),
                )
                .into_any_element(),
        );
    }
    div()
        .flex()
        .flex_col()
        .gap_2()
        .ml(px(12.0))
        .p_3()
        .rounded(px(8.0))
        .border_1()
        .border_color(border)
        .bg(surface)
        .child(
            div()
                .text_sm()
                .font_weight(gpui::FontWeight::SEMIBOLD)
                .text_color(fg)
                .child(format!(
                    "#{} {} · {}",
                    packet.number,
                    direction_label(packet.direction),
                    packet_protocol(packet)
                )),
        )
        .child(div().text_xs().text_color(fg_muted).child(format!(
            "{}:{} → {}:{} · {} B · payload {} B · IP v{} · {}",
            packet.source,
            packet
                .source_port
                .map(|port| port.to_string())
                .unwrap_or_else(|| "-".into()),
            packet.destination,
            packet
                .destination_port
                .map(|port| port.to_string())
                .unwrap_or_else(|| "-".into()),
            packet.length,
            packet.payload_length,
            packet.ip_version,
            packet.summary,
        )))
        .when(!layers.is_empty(), |this| {
            this.child(div().flex().flex_col().gap_1().children(layers))
        })
        .when(!packet.payload_text.is_empty(), |this| {
            this.child(
                div()
                    .text_xs()
                    .font_family("Menlo")
                    .text_color(fg_muted)
                    .child(packet.payload_text.clone()),
            )
        })
        .into_any_element()
}
