use gpui::{div, prelude::*, px, AnyElement};

use super::helpers::format_capture_bytes;
use crate::packet_capture::PacketCaptureReport;

pub(super) fn capture_metrics(
    report: Option<&PacketCaptureReport>,
    surface: gpui::Hsla,
    border: gpui::Hsla,
    fg: gpui::Hsla,
    fg_muted: gpui::Hsla,
) -> AnyElement {
    let metric = |label: &str, value: String, hint: String| {
        div()
            .flex()
            .flex_col()
            .gap_2()
            .flex_1()
            .p_4()
            .rounded(px(12.0))
            .border_1()
            .border_color(border)
            .bg(surface)
            .child(
                div()
                    .text_xs()
                    .text_color(fg_muted)
                    .child(label.to_string()),
            )
            .child(
                div()
                    .text_xl()
                    .font_weight(gpui::FontWeight::SEMIBOLD)
                    .text_color(fg)
                    .child(value),
            )
            .child(div().text_xs().text_color(fg_muted).child(hint))
    };

    let returned = report.map(|report| report.returned_packets).unwrap_or(0);
    div()
        .flex()
        .gap_2()
        .child(metric(
            "数据包总数",
            report
                .map(|report| report.total_packets.to_string())
                .unwrap_or_else(|| "—".into()),
            report
                .map(|_| format!("已返回 {returned} 包"))
                .unwrap_or_else(|| "尚未读取".into()),
        ))
        .child(metric(
            "上传流量",
            format_capture_bytes(report.map(|report| report.upload_bytes)),
            report
                .map(|report| format!("{} 包", report.upload_packets))
                .unwrap_or_else(|| "—".into()),
        ))
        .child(metric(
            "下载流量",
            format_capture_bytes(report.map(|report| report.download_bytes)),
            report
                .map(|report| format!("{} 包", report.download_packets))
                .unwrap_or_else(|| "—".into()),
        ))
        .child(metric(
            "文件大小",
            format_capture_bytes(report.map(|report| report.file_size)),
            report
                .map(|report| {
                    crate::logic::formatters::format_timestamp(
                        report.modified_at_ms.unwrap_or(0) as i128
                    )
                })
                .unwrap_or_else(|| "—".into()),
        ))
        .into_any_element()
}
