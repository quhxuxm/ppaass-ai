use gpui::{div, prelude::*, px, AnyElement, Context};
use gpuikit::theme::{ActiveTheme, Themeable};

use super::helpers::{direction_label, packet_protocol, packet_time, selected_packet};
use crate::packet_capture::CapturedPacket;
use crate::ui::workspace::WorkspaceView;

pub(super) fn capture_table(
    packets: &[CapturedPacket],
    selected: Option<usize>,
    colors: (gpui::Hsla, gpui::Hsla, gpui::Hsla, gpui::Hsla, gpui::Hsla),
    cx: &mut Context<WorkspaceView>,
) -> AnyElement {
    let (surface, border, fg, fg_muted, accent) = colors;
    let info = cx.theme().info();
    let warning = cx.theme().warning();
    let mut rows = Vec::new();
    for (index, packet) in packets.iter().enumerate() {
        let number = packet.number;
        let is_selected = selected == Some(number);
        let direction_color = if packet.direction == "upload" {
            warning
        } else if packet.direction == "download" {
            info
        } else {
            fg_muted
        };
        let row = div()
            .id(("capture-row", number))
            .flex()
            .items_center()
            .gap_2()
            .px_2()
            .py(px(4.0))
            .rounded(px(5.0))
            .text_xs()
            .text_color(fg)
            .when(is_selected, |this| this.bg(accent.opacity(0.12)))
            .when(index % 2 == 1 && !is_selected, |this| {
                this.bg(surface.opacity(0.55))
            })
            .cursor_pointer()
            .child(
                div()
                    .w(px(48.0))
                    .text_color(fg_muted)
                    .child(format!("#{}", packet.number)),
            )
            .child(
                div()
                    .w(px(86.0))
                    .text_color(fg_muted)
                    .child(packet_time(packet.timestamp_ms)),
            )
            .child(
                div()
                    .w(px(40.0))
                    .text_color(direction_color)
                    .child(direction_label(packet.direction)),
            )
            .child(
                div()
                    .w(px(64.0))
                    .text_color(info)
                    .child(packet_protocol(packet)),
            )
            .child(div().flex_1().overflow_hidden().child(format!(
                    "{}:{} → {}:{}",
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
                )))
            .child(
                div()
                    .w(px(56.0))
                    .text_color(fg_muted)
                    .child(format!("{} B", packet.length)),
            )
            .child(
                div()
                    .w(px(220.0))
                    .overflow_hidden()
                    .text_color(fg_muted)
                    .child(packet.summary.clone()),
            )
            .on_click(cx.listener(move |view, _: &gpui::ClickEvent, _, cx| {
                view.capture_selected = if is_selected { None } else { Some(number) };
                cx.notify();
            }));

        rows.push(row.into_any_element());
        if is_selected {
            rows.push(selected_packet(
                packet, surface, border, fg, fg_muted, accent,
            ));
        }
    }

    if packets.is_empty() {
        div()
            .flex()
            .items_center()
            .justify_center()
            .h(px(200.0))
            .text_sm()
            .text_color(fg_muted)
            .child("暂无捕获数据包")
            .into_any_element()
    } else {
        div()
            .id("capture-table-scroll")
            .flex()
            .flex_col()
            .gap_1()
            .flex_1()
            .min_h(px(0.0))
            .overflow_y_scroll()
            .child(div().flex().flex_col().gap_1().children(rows))
            .into_any_element()
    }
}
