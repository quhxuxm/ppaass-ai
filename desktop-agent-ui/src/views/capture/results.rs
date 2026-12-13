use std::collections::BTreeSet;

use crate::reactive::prelude::*;

use crate::components::{icon::icon, select::DesktopSelect, ui::tag};
use crate::formatters::packet_time;
use crate::models::{CapturedPacket, PacketCaptureReport};

use super::AUTO_REFRESH_MAX_FILE_BYTES;
use super::packet::{
    Column, compare_packets, direction_label, endpoint, filter_protocols, matches_search,
    protocol_labels,
};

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
    report: UiSignal<Option<PacketCaptureReport>>,
    loading: UiSignal<bool>,
    select_packet: UiSignal<Option<CapturedPacket>>,
) -> Element {
    rsx! {
        CaptureResults { report, loading, select_packet }
    }
}

#[component]
fn CaptureResults(
    report: UiSignal<Option<PacketCaptureReport>>,
    loading: UiSignal<bool>,
    select_packet: UiSignal<Option<CapturedPacket>>,
) -> Element {
    let query = UiSignal::use_value(|| String::new());
    let direction = UiSignal::use_value(|| "all".to_string());
    let protocol = UiSignal::use_value(|| "all".to_string());
    let minimum_size = UiSignal::use_value(|| String::new());
    let sort = UiSignal::use_value(|| (Column::Number, false));
    let has_packets = move || {
        report.with(|report| {
            report
                .as_ref()
                .is_some_and(|report| !report.packets.is_empty())
        })
    };
    let protocols = use_memo(move || -> Vec<(String, String)> {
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
    let rows = use_memo(move || {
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
    use_effect(move || {
        let selected = protocol.get();
        if !protocols.with(|items| items.iter().any(|(key, _)| key == &selected)) {
            protocol.set("all".into());
        }
    });

    rsx! {
        section { class: "panel p-card span-12 capture-results",
            div { class: "panel-heading inline",
                div {

                    h2 { "数据包列表" }
                    p {

                        {
                            (|| {
                                if !has_packets() {
                                    return "捕获到的数据包会显示在这里".into();
                                }
                                let mut message = format!(
                                    "显示 {} 包 · 双击一行查看内容",
                                    rows.with(Vec::len),
                                );
                                report
                                    .with(|value| {
                                        if let Some(report) = value {
                                            if report.truncated {
                                                message
                                                    .push_str(
                                                        &format!(
                                                            " · PCAP 较大，仅载入最近 {} 包",
                                                            report.returned_packets,
                                                        ),
                                                    );
                                            }
                                            if report.file_size > AUTO_REFRESH_MAX_FILE_BYTES {
                                                message.push_str(" · 大文件已暂停自动刷新");
                                            }
                                        }
                                    });
                                message
                            })()
                        }
                    }
                }
            }
            if (has_packets)() {
                div { class: "capture-filters",
                    label { class: "capture-search",
                        {icon("search", "")}
                        input {
                            "aria-label": "搜索数据包",
                            placeholder: "搜索 IP、端口、协议或内容",
                            value: query.get(),
                            oninput: move |event: FormEvent| {
                                let event = event.data().as_web_event();
                                query.set(event_target_value(&event))
                            },
                            class: "p-inputtext",

                        }
                    }
                    DesktopSelect {
                        label: "方向",
                        value: direction.get(),
                        options: vec![
                            ("all".into(), "全部方向".into()),
                            ("upload".into(), "Client → Agent / 目标".into()),
                            ("download".into(), "Agent / 目标 → Client".into()),
                        ],
                        disabled: false,
                        on_select: move |value| direction.set(value),
                    }
                    DesktopSelect {
                        label: "协议",
                        value: protocol.get(),
                        options: protocols(),
                        disabled: false,
                        on_select: move |value| protocol.set(value),
                    }
                    label { class: "capture-size-filter p-inputnumber",
                        input {
                            r#type: "number",
                            min: "0",
                            step: "0.1",
                            "aria-label": "最小包大小，单位 KB",
                            placeholder: "最小包大小",
                            value: minimum_size.get(),
                            oninput: move |event: FormEvent| {
                                let event = event.data().as_web_event();
                                minimum_size.set(event_target_value(&event))
                            },
                            class: "p-inputtext p-inputnumber-input",

                        }
                        span { "aria-hidden": "true", class: "app-number-suffix",
                            {(!minimum_size.with(String::is_empty)).then_some("KB")}
                        }
                        span { class: "capture-size-steppers",
                            button {
                                r#type: "button",
                                "aria-label": "增加最小包大小",
                                onclick: move |_| { step_size(minimum_size, 0.1) },
                                class: "capture-size-step up",
                                {icon("chevron-down", "")}
                            }
                            button {
                                r#type: "button",
                                "aria-label": "减少最小包大小",
                                onclick: move |_| { step_size(minimum_size, -0.1) },
                                class: "capture-size-step",
                                {icon("chevron-down", "")}
                            }
                        }
                    }
                    button {
                        onclick: move |_| {
                            {
                                query.set(String::new());
                                direction.set("all".into());
                                protocol.set("all".into());
                                minimum_size.set(String::new());
                            }
                        },
                        class: "p-button p-button-secondary p-button-outlined capture-reset-filter",
                        "重置筛选"
                    }
                }
            }
            if !rows.with(Vec::is_empty) {
                div { class: "capture-table-wrap",
                    table { class: "capture-table",
                        thead {

                            tr {

                                {
                                    COLUMNS
                                        .into_iter()
                                        .map(|(column, label)| sort_header(sort, column, label))
                                        .into_iter()
                                }
                            }
                        }
                        tbody {
                            for packet in rows() {
                                Fragment { key: "{packet.number}", {row(packet, select_packet)} }
                            }
                        }
                    }
                }
            } else {
                {
                    rsx! {
                        div { class: "capture-empty",
                            {icon("file-down", "")}
                            strong {
                                {
                                    if loading.get() {
                                        "正在读取抓包结果"
                                    } else if has_packets() {
                                        "没有符合筛选条件的数据包"
                                    } else {
                                        "还没有捕获到数据包"
                                    }
                                }
                            }
                            span {
                                {
                                    if has_packets() {
                                        "调整筛选条件后再查看。"
                                    } else {
                                        "启动 Agent 并开启抓包后，TUN、HTTP 或 SOCKS5 流量会显示在这里。"
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn sort_header(sort: UiSignal<(Column, bool)>, column: Column, label: &'static str) -> Element {
    let active = move || sort.get().0 == column;
    rsx! {
        th { "aria-sort": if !active() { "none" } else if sort.get().1 { "ascending" } else { "descending" },
            button {
                r#type: "button",
                "aria-label": format!(
                    "{label}，点击{}排列",
                    if active() && sort.get().1 { "降序" } else { "升序" },
                ),
                onclick: move |_| {
                    sort.update(|(current, ascending)| {
                        *ascending = *current != column || !*ascending;
                        *current = column;
                    })
                },
                class: classes("capture-sort-button", &[("active", active())]),
                span { {label} }
                span { "aria-hidden": "true",
                    {if !active() { "↕" } else if sort.get().1 { "↑" } else { "↓" }}
                }
            }
        }
    }
}

fn row(packet: CapturedPacket, select: UiSignal<Option<CapturedPacket>>) -> Element {
    let source = endpoint(&packet.source, packet.source_port);
    let destination = endpoint(&packet.destination, packet.destination_port);
    let protocols = protocol_labels(&packet);
    let row = packet.clone();
    let keyboard_packet = packet.clone();
    let summary_title = packet.summary.clone();
    let direction = direction_label(&packet.direction);
    rsx! {
        tr {
            tabindex: "0",
            title: "双击查看数据包内容",
            onkeydown: move |event: KeyboardEvent| {
                let event = event.data().as_web_event();
                if event.key() == "Enter" {
                    select.set(Some(keyboard_packet.clone()));
                }
            },
            ondoubleclick: move |_| { select.set(Some(row.clone())) },
            td { "{packet.number}" }
            td { class: "capture-time", {packet_time(packet.timestamp_ms)} }
            td {

                span { class: format!("capture-direction {}", packet.direction), {direction} }
            }
            td {

                div { class: "capture-protocol-stack",
                    {
                        protocols
                            .into_iter()
                            .enumerate()
                            .map(|(index, label)| {
                                let severity = if index == 0 {
                                    "info"
                                } else if label.ends_with("代理") {
                                    "success"
                                } else {
                                    "warn"
                                };
                                rsx! {
                                    {(index > 0).then(|| rsx! {
                                        span { "/" }
                                    })}
                                    {tag(label, severity)}
                                }
                            })
                            .into_iter()
                    }
                }
            }
            td {

                code { {source} }
            }
            td {

                code { {destination} }
            }
            td { {format!("{} B", packet.length)} }
            td { title: summary_title, class: "capture-summary", {packet.summary} }
        }
    }
}

fn step_size(input: UiSignal<String>, step: f64) {
    let current = input.get_untracked().parse::<f64>().unwrap_or_default();
    let next = ((current + step).max(0.0) * 100.0).round() / 100.0;
    input.set(next.to_string());
}
