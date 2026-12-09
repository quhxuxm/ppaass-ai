use gpui::{div, prelude::*, px, AnyElement};

use crate::logic::formatters::{connectivity_result_label, short_proxy_url};
use crate::models::ConnectivityCheck;

pub(super) fn diagnostic_placeholder(
    target: &str,
    protocol: &str,
    status: &str,
    fg: gpui::Hsla,
    fg_muted: gpui::Hsla,
    surface: gpui::Hsla,
) -> AnyElement {
    div()
        .flex()
        .items_center()
        .justify_between()
        .p_3()
        .rounded(px(8.0))
        .bg(surface)
        .child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(
                    div()
                        .text_sm()
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .text_color(fg)
                        .child(target.to_string()),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(fg_muted)
                        .child(protocol.to_string()),
                ),
        )
        .child(
            div()
                .text_xs()
                .text_color(fg_muted)
                .child(status.to_string()),
        )
        .into_any_element()
}

pub(super) fn diagnostic_row(
    item: &ConnectivityCheck,
    fg: gpui::Hsla,
    fg_muted: gpui::Hsla,
    success: gpui::Hsla,
    danger: gpui::Hsla,
    surface: gpui::Hsla,
) -> AnyElement {
    let status_color = if item.success { success } else { danger };
    div()
        .flex()
        .flex_col()
        .gap_1()
        .p_3()
        .rounded(px(8.0))
        .bg(surface)
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .child(
                            div()
                                .text_sm()
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .text_color(fg)
                                .child(format!("{} · {}", item.target, item.protocol)),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(fg_muted)
                                .child(short_proxy_url(&item.proxy_url)),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .items_end()
                        .gap_1()
                        .child(
                            div()
                                .text_sm()
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .text_color(status_color)
                                .child(connectivity_result_label(item.http_code, item.success)),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(fg_muted)
                                .child(format!("{} ms", item.duration_ms.max(1))),
                        ),
                ),
        )
        .when_some(item.error.clone(), |this, error| {
            this.child(div().text_xs().text_color(danger).child(error))
        })
        .into_any_element()
}
