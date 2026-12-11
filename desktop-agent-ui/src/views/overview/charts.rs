use crate::reactive::prelude::*;

use crate::formatters::{format_bytes, format_rate, hour_label};
use crate::state::TrafficState;

pub(super) fn traffic_chart(traffic: TrafficState) -> Element {
    let max = traffic
        .hourly_download
        .iter()
        .chain(traffic.hourly_upload.iter())
        .copied()
        .max()
        .unwrap_or(0)
        .max(1);
    let downloads = traffic_points(&traffic.hourly_download, max);
    let uploads = traffic_points(&traffic.hourly_upload, max);
    let download_line = polyline(&downloads);
    let upload_line = polyline(&uploads);
    let download_area = format!("18,154 {download_line} 702,154");
    let upload_area = format!("18,154 {upload_line} 702,154");
    rsx! {
        div { class: "hourly-chart",
            div { class: "hourly-totals",
                span { class: "p-tag p-tag-info",
                    {format!("下载 {}", format_bytes(traffic.day_download_bytes))}
                }
                span { class: "p-tag p-tag-success",
                    {format!("上传 {}", format_bytes(traffic.day_upload_bytes))}
                }
            }
            div { class: "traffic-trend",
                svg {
                    view_box: "0 0 720 180",
                    role: "img",
                    "aria-label": "今日每小时上传与下载流量趋势",
                    line {
                        x1: "18",
                        y1: "22",
                        x2: "702",
                        y2: "22",
                        class: "traffic-grid-line",

                    }
                    line {
                        x1: "18",
                        y1: "66",
                        x2: "702",
                        y2: "66",
                        class: "traffic-grid-line",

                    }
                    line {
                        x1: "18",
                        y1: "110",
                        x2: "702",
                        y2: "110",
                        class: "traffic-grid-line",

                    }
                    line {
                        x1: "18",
                        y1: "154",
                        x2: "702",
                        y2: "154",
                        class: "traffic-grid-line",

                    }
                    polygon { points: download_area, class: "traffic-area download" }
                    polygon { points: upload_area, class: "traffic-area upload" }
                    polyline { points: download_line, class: "traffic-line download" }
                    polyline { points: upload_line, class: "traffic-line upload" }
                    {hit_targets(downloads, traffic.hourly_download, "下载")}
                    {hit_targets(uploads, traffic.hourly_upload, "上传")}
                    {
                        [0u32, 6, 12, 18, 23]
                            .into_iter()
                            .map(|hour| {
                                rsx! {
                                    text {
                                        x: format!("{:.1}", 18.0 + (hour as f64 / 23.0) * 684.0),
                                        y: "176",
                                        class: "traffic-axis-label",
                                        {hour_label(hour)}
                                    }
                                }
                            })
                            .into_iter()
                    }
                }
            }
            div { class: "hourly-legend",
                span {

                    i { class: "legend-dot download" }
                    "每小时下载"
                }
                span {

                    i { class: "legend-dot upload" }
                    "每小时上传"
                }
            }
        }
    }
}

type Points = [(f64, f64); 24];

fn traffic_points(values: &[u64; 24], max: u64) -> Points {
    std::array::from_fn(|hour| {
        (
            18.0 + hour as f64 / 23.0 * 684.0,
            154.0 - values[hour] as f64 / max as f64 * 132.0,
        )
    })
}

fn polyline(points: &Points) -> String {
    points
        .iter()
        .map(|(x, y)| format!("{x:.1},{y:.1}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn hit_targets(points: Points, bytes: [u64; 24], label: &'static str) -> Element {
    let targets = points
        .into_iter()
        .zip(bytes)
        .enumerate()
        .map(|(hour, ((x, y), bytes))| {
            rsx! {
                circle {
                    cx: x,
                    cy: y,
                    r: "8",
                    class: "traffic-hit-target",
                    title { {format!("{hour}:00 {label} {}", format_bytes(bytes))} }
                }
            }
        });
    rsx! {
        {targets}
    }
}

pub(super) fn speed_gauge(download: bool) -> Element {
    const ARC: &str = "M 30 84.641 A 40 40 0 1 1 70 84.641";
    let state = crate::state::expect_state();
    let direction = if download { "download" } else { "upload" };
    let label = if download { "下载" } else { "上传" };
    let rate = move || {
        state.traffic.with(|traffic| {
            if download {
                traffic.download_bps
            } else {
                traffic.upload_bps
            }
        })
    };
    let percentage = move || {
        state.traffic.with(|traffic| {
            let max = traffic.download_bps.max(traffic.upload_bps).max(256 * 1024);
            let bps = if download {
                traffic.download_bps
            } else {
                traffic.upload_bps
            };
            (bps as f64 / max as f64 * 80.0).round() as u64
        })
    };
    rsx! {
        div { class: "speed-gauge",
            svg {
                view_box: "0 0 100 100",
                width: "132",
                height: "132",
                role: "img",
                "aria-label": format!("{label} {}", format_rate(rate())),
                class: format!("speed-meter {direction}"),
                path { d: ARC, class: "speed-meter-track" }
                path {
                    d: ARC,
                    path_length: "100",
                    "stroke-dasharray": format!("{} 100", percentage()),
                    class: "speed-meter-fill",

                }
                text { x: "50", y: "50", class: "speed-meter-value", "{percentage()}" }
            }
            span { {label} }
            strong { {format_rate(rate())} }
        }
    }
}
