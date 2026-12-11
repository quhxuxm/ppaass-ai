use std::path::PathBuf;

use gpui::{div, prelude::*, px, Div, Hsla, Stateful, Svg};

use crate::services::AppServices;

pub(super) fn brand_icon_path(services: &AppServices) -> Option<PathBuf> {
    for relative in [
        "icons/app-icon.svg",
        "icons/icon.png",
        "desktop-agent-ui/icons/app-icon.svg",
        "desktop-agent-ui/icons/icon.png",
    ] {
        if let Ok(path) = services.paths().resolve_resource(relative) {
            return Some(path);
        }
    }
    None
}

pub(super) fn account_action(
    id: &'static str,
    icon: Svg,
    label: String,
    enabled: bool,
    collapsed: bool,
    fg_muted: Hsla,
    fg: Hsla,
    hover: Hsla,
    surface: Hsla,
    border: Hsla,
) -> Stateful<Div> {
    div()
        .id(id)
        .flex()
        .items_center()
        .gap_2()
        .h(px(32.0))
        .px(px(9.0))
        .rounded(px(8.0))
        .cursor_pointer()
        .text_size(px(11.0))
        .text_color(fg_muted)
        .bg(surface.opacity(0.72))
        .border_1()
        .border_color(border.opacity(0.35))
        .when(!enabled, |this| this.opacity(0.55).cursor_not_allowed())
        .when(enabled, |this| {
            this.hover(move |style| style.bg(hover).text_color(fg))
        })
        .when(collapsed, |this| this.justify_center())
        .child(icon.flex_none().size(px(14.0)).text_color(fg_muted))
        .when(!collapsed, |this| this.child(label))
}
