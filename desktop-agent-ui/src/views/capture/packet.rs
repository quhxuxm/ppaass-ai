use std::cmp::Ordering;

use crate::models::CapturedPacket;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Column {
    Number,
    Time,
    Direction,
    Protocol,
    Source,
    Destination,
    Length,
    Summary,
}

pub(super) fn endpoint(host: &str, port: Option<u16>) -> String {
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.into()
    };
    port.map_or_else(|| host.clone(), |port| format!("{host}:{port}"))
}

pub(super) fn direction_label(value: &str) -> &'static str {
    if value == "upload" {
        "Client → Agent / 目标"
    } else {
        "Agent / 目标 → Client"
    }
}

pub(super) fn protocol_labels(packet: &CapturedPacket) -> Vec<String> {
    let mut labels = vec![packet.protocol.clone()];
    if let Some(proxy) = &packet.proxy_protocol {
        labels.push(format!("{proxy} 代理"));
    }
    if let Some(protocol) = &packet.sub_protocol
        && packet.proxy_protocol.as_ref() != Some(protocol)
    {
        labels.push(protocol.clone());
    }
    labels
}

pub(super) fn filter_protocols(packet: &CapturedPacket) -> Vec<String> {
    let mut values = vec![packet.protocol.clone()];
    values.extend(packet.sub_protocol.clone());
    values.extend(
        packet
            .proxy_protocol
            .as_ref()
            .map(|value| format!("proxy:{value}")),
    );
    values
}

pub(super) fn matches_search(packet: &CapturedPacket, query: &str) -> bool {
    query.is_empty()
        || format!(
            "{} {} {} {} {} {} {}",
            endpoint(&packet.source, packet.source_port),
            endpoint(&packet.destination, packet.destination_port),
            filter_protocols(packet).join(" "),
            protocol_labels(packet).join(" "),
            packet.summary,
            packet.payload_text,
            packet.payload_hex
        )
        .to_lowercase()
        .contains(query)
}

pub(super) fn compare_packets(
    left: &CapturedPacket,
    right: &CapturedPacket,
    column: Column,
) -> Ordering {
    match column {
        Column::Number => left.number.cmp(&right.number),
        Column::Time => left.timestamp_ms.cmp(&right.timestamp_ms),
        Column::Direction => {
            direction_label(&left.direction).cmp(direction_label(&right.direction))
        }
        Column::Protocol => protocol_labels(left).cmp(&protocol_labels(right)),
        Column::Source => (&left.source, left.source_port).cmp(&(&right.source, right.source_port)),
        Column::Destination => (&left.destination, left.destination_port)
            .cmp(&(&right.destination, right.destination_port)),
        Column::Length => left.length.cmp(&right.length),
        Column::Summary => left
            .summary
            .to_lowercase()
            .cmp(&right.summary.to_lowercase()),
    }
}
