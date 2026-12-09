use gpui::prelude::*;

mod admin;
mod capture;
mod diagnostics;
mod egress;
mod forwarding;
mod logs;
mod overlays;
mod routing;
mod toml;
mod topbar;

pub(super) fn empty_state(message: &str, color: gpui::Hsla) -> gpui::Div {
    gpui::div()
        .flex()
        .items_center()
        .justify_center()
        .flex_1()
        .h_full()
        .text_sm()
        .text_color(color)
        .child(message.to_string())
}
