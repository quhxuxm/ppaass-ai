use std::cmp::Ordering;
use std::collections::BTreeSet;

use leptos::prelude::*;

use crate::components::{icon::icon, select::select, ui::tag};
use crate::formatters::packet_time;
use crate::models::{CapturedPacket, PacketCaptureReport};

use super::AUTO_REFRESH_MAX_FILE_BYTES;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Column {
    Number,
    Time,
    Direction,
    Protocol,
    Source,
    Destination,
    Length,
    Summary,
}

const COLUMNS: [(Column, &str); 8] = [
    (Column::Number, "#"),
    (Column::Time, "时间"),
    (Column::Direction, "方向"),
    (Column::Protocol, "协议"),
    (Column::Source, "源地址"),
    (Column::Destination, "目标地址"),
    (Column::Length, "长度"),
    (Column::Summary, "摘要"),
];

pub(super) fn results(
    report: ReadSignal<Option<PacketCaptureReport>>,
    loading: ReadSignal<bool>,
    select_packet: WriteSignal<Option<CapturedPacket>>,
) -> impl IntoView {
    let query = RwSignal::new(String::new());
    let direction = RwSignal::new("all".to_string());
    let protocol = RwSignal::new("all".to_string());
    let minimum_size = RwSignal::new(String::new());
    let sort = RwSignal::new((Column::Number, false));
    let has_packets = move || {
        report.with(|report| {
            report
                .as_ref()
                .is_some_and(|report| !report.packets.is_empty())
        })
    };
    let protocols: Signal<crate::components::select::SelectOptions> = Signal::derive(move || {
        let mut values = BTreeSet::from(["proxy:HTTP".to_string(), "proxy:SOCKS5".to_string()]);
        report.with(|report| {
            if let Some(report) = report {
                for packet in &report.packets {
                    values.extend(filter_protocols(packet));
                }
            }
        });
        std::iter::once(("all".into(), "全部协议".into()))
            .chain(values.into_iter().map(|value| {
                let label = value
                    .strip_prefix("proxy:")
                    .map_or_else(|| value.clone(), |proxy| format!("{proxy} 代理"));
                (value, label)
            }))
            .collect()
    });
    let rows = Signal::derive(move || {
        let query = query.get().trim().to_lowercase();
        let direction = direction.get();
        let protocol = protocol.get();
        let minimum = minimum_size
            .get()
            .parse::<f64>()
            .unwrap_or_default()
            .max(0.0)
            * 1024.0;
        let (column, ascending) = sort.get();
        let mut rows = report.with(|report| {
            let Some(report) = report else {
                return Vec::new();
            };
            report
                .packets
                .iter()
                .filter(|packet| {
                    (direction == "all" || packet.direction == direction)
                        && (protocol == "all" || filter_protocols(packet).contains(&protocol))
                        && packet.length as f64 > minimum
                        && matches_search(packet, &query)
                })
                .cloned()
                .collect::<Vec<_>>()
        });
        rows.sort_by(|left, right| {
            let result = compare_packets(left, right, column);
            let result = if ascending { result } else { result.reverse() };
            result.then_with(|| right.number.cmp(&left.number))
        });
        rows
    });
    Effect::new(move |_| {
        let selected = protocol.get();
        if !protocols.with(|items| items.iter().any(|(key, _)| key == &selected)) {
            protocol.set("all".into());
        }
    });

    view! {
        <section class="panel p-card span-12 capture-results">
            <div class="panel-heading inline">
                <div>
                    <h2>"数据包列表"</h2>
                    <p>{move || {
                        if !has_packets() {
                            return "捕获到的数据包会显示在这里".into();
                        }
                        let mut message = format!("显示 {} 包 · 双击一行查看内容", rows.with(Vec::len));
                        report.with(|value| {
                            if let Some(report) = value {
                                if report.truncated {
                                    message.push_str(&format!(" · PCAP 较大，仅载入最近 {} 包", report.returned_packets));
                                }
                                if report.file_size > AUTO_REFRESH_MAX_FILE_BYTES {
                                    message.push_str(" · 大文件已暂停自动刷新");
                                }
                            }
                        });
                        message
                    }}</p>
                </div>
            </div>
            <Show when=has_packets>
                <div class="capture-filters">
                    <label class="capture-search">
                        {icon("search", "")}
                        <input class="p-inputtext" aria-label="搜索数据包" placeholder="搜索 IP、端口、协议或内容"
                            prop:value=query on:input=move |event| query.set(event_target_value(&event)) />
                    </label>
                    {select("方向", direction.into(), Signal::derive(|| vec![
                        ("all".into(), "全部方向".into()),
                        ("upload".into(), "Client → Agent / 目标".into()),
                        ("download".into(), "Agent / 目标 → Client".into()),
                    ]), Signal::derive(|| false), Callback::new(move |value| direction.set(value)))}
                    {select("协议", protocol.into(), protocols, Signal::derive(|| false),
                        Callback::new(move |value| protocol.set(value)))}
                    <label class="capture-size-filter p-inputnumber">
                        <input class="p-inputtext p-inputnumber-input" type="number" min="0" step="0.1"
                            aria-label="最小包大小，单位 KB" placeholder="最小包大小"
                            prop:value=minimum_size on:input=move |event| minimum_size.set(event_target_value(&event)) />
                        <span class="app-number-suffix" aria-hidden="true">
                            {move || (!minimum_size.with(String::is_empty)).then_some("KB")}
                        </span>
                        <span class="capture-size-steppers">
                            <button type="button" aria-label="增加最小包大小" class="capture-size-step up"
                                on:click=move |_| step_size(minimum_size, 0.1)>{icon("chevron-down", "")}</button>
                            <button type="button" aria-label="减少最小包大小" class="capture-size-step"
                                on:click=move |_| step_size(minimum_size, -0.1)>{icon("chevron-down", "")}</button>
                        </span>
                    </label>
                    <button class="p-button p-button-secondary p-button-outlined capture-reset-filter"
                        on:click=move |_| {
                            query.set(String::new());
                            direction.set("all".into());
                            protocol.set("all".into());
                            minimum_size.set(String::new());
                        }>"重置筛选"</button>
                </div>
            </Show>
            <Show when=move || !rows.with(Vec::is_empty) fallback=move || view! {
                <div class="capture-empty">
                    {icon("file-down", "")}
                    <strong>{move || if loading.get() { "正在读取抓包结果" }
                        else if has_packets() { "没有符合筛选条件的数据包" }
                        else { "还没有捕获到数据包" }}</strong>
                    <span>{move || if has_packets() { "调整筛选条件后再查看。" }
                        else { "启动 Agent 并开启抓包后，TUN、HTTP 或 SOCKS5 流量会显示在这里。" }}</span>
                </div>
            }>
                <div class="capture-table-wrap">
                    <table class="capture-table">
                        <thead>
                            <tr>{COLUMNS.into_iter().map(|(column, label)| sort_header(sort, column, label)).collect_view()}</tr>
                        </thead>
                        <tbody>{move || rows.get().into_iter().map(|packet| row(packet, select_packet)).collect_view()}</tbody>
                    </table>
                </div>
            </Show>
        </section>
    }
}

fn sort_header(
    sort: RwSignal<(Column, bool)>,
    column: Column,
    label: &'static str,
) -> impl IntoView {
    let active = move || sort.get().0 == column;
    view! {
        <th aria-sort=move || if !active() { "none" } else if sort.get().1 { "ascending" } else { "descending" }>
            <button type="button" class="capture-sort-button" class:active=active
                aria-label=move || format!("{label}，点击{}排列", if active() && sort.get().1 { "降序" } else { "升序" })
                on:click=move |_| sort.update(|(current, ascending)| {
                    *ascending = *current != column || !*ascending;
                    *current = column;
                })
            >
                <span>{label}</span><span aria-hidden="true">{move || if !active() { "↕" } else if sort.get().1 { "↑" } else { "↓" }}</span>
            </button>
        </th>
    }
}

fn row(packet: CapturedPacket, select: WriteSignal<Option<CapturedPacket>>) -> impl IntoView {
    let source = endpoint(&packet.source, packet.source_port);
    let destination = endpoint(&packet.destination, packet.destination_port);
    let protocols = protocol_labels(&packet);
    let row = StoredValue::new(packet.clone());
    let summary_title = packet.summary.clone();
    let direction = direction_label(&packet.direction);
    view! {
        <tr tabindex="0" title="双击查看数据包内容"
            on:keydown=move |event| if event.key() == "Enter" { select.set(Some(row.get_value())); }
            on:dblclick=move |_| select.set(Some(row.get_value()))
        >
            <td>{packet.number}</td>
            <td class="capture-time">{packet_time(packet.timestamp_ms)}</td>
            <td><span class=format!("capture-direction {}", packet.direction)>{direction}</span></td>
            <td><div class="capture-protocol-stack">
                {protocols.into_iter().enumerate().map(|(index, label)| {
                    let severity = if index == 0 { "info" } else if label.ends_with("代理") { "success" } else { "warn" };
                    view! { {(index > 0).then(|| view! { <span>"/"</span> })}{tag(label, severity)} }
                }).collect_view()}
            </div></td>
            <td><code>{source}</code></td>
            <td><code>{destination}</code></td>
            <td>{format!("{} B", packet.length)}</td>
            <td class="capture-summary" title=summary_title>{packet.summary}</td>
        </tr>
    }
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

fn filter_protocols(packet: &CapturedPacket) -> Vec<String> {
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

fn matches_search(packet: &CapturedPacket, query: &str) -> bool {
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

fn compare_packets(left: &CapturedPacket, right: &CapturedPacket, column: Column) -> Ordering {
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

fn step_size(input: RwSignal<String>, step: f64) {
    let current = input.get_untracked().parse::<f64>().unwrap_or_default();
    let next = ((current + step).max(0.0) * 100.0).round() / 100.0;
    input.set(next.to_string());
}
