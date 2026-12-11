use gpui::{div, prelude::*, px, AnyElement};

use super::{active_forwarding_label, transport_mode_label};
use crate::models::AgentConfigSummary;

pub(super) fn status_card(
    summary: &AgentConfigSummary,
    border: gpui::Hsla,
    fg: gpui::Hsla,
    fg_muted: gpui::Hsla,
    accent: gpui::Hsla,
) -> AnyElement {
    let tiles = [
        (
            "当前转发",
            active_forwarding_label(summary),
            gpuikit::DefaultIcons::link_1(),
        ),
        (
            "代理入口",
            summary.listen_addr.clone(),
            gpuikit::DefaultIcons::globe(),
        ),
        (
            "传输策略",
            transport_mode_label(&summary.transport_mode).to_string(),
            gpuikit::DefaultIcons::activity_log(),
        ),
        (
            "压缩",
            summary.compression_mode.clone(),
            gpuikit::DefaultIcons::archive(),
        ),
        (
            "日志",
            summary.log_level.clone(),
            gpuikit::DefaultIcons::reader(),
        ),
    ];
    let mut grid = Vec::new();
    for (label, value, icon) in tiles {
        grid.push(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .min_h(px(78.0))
                .p_3()
                .rounded(px(8.0))
                .border_1()
                .border_color(border.opacity(0.5))
                .bg(accent.opacity(0.04))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(icon.flex_none().size(px(14.0)).text_color(accent))
                        .child(div().text_xs().text_color(fg_muted).child(label)),
                )
                .child(
                    div()
                        .text_size(px(16.0))
                        .font_weight(gpui::FontWeight::MEDIUM)
                        .text_color(fg)
                        .child(value),
                )
                .into_any_element(),
        );
    }
    div()
        .grid()
        .grid_cols(2)
        .gap_2()
        .children(grid)
        .into_any_element()
}
