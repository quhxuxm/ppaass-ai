use gpui::{div, prelude::*, px, App, Div, Hsla, SharedString, Stateful};
use gpuikit::theme::{ActiveTheme, Themeable};

pub fn primary_button(
    id: impl Into<SharedString>,
    label: impl Into<SharedString>,
    enabled: bool,
) -> Stateful<Div> {
    let label: SharedString = label.into();
    let id: SharedString = id.into();
    div()
        .id(id)
        .flex()
        .items_center()
        .justify_center()
        .h(px(38.0))
        .px_4()
        .rounded(px(9.0))
        .cursor_pointer()
        .text_sm()
        .font_weight(gpui::FontWeight::SEMIBOLD)
        .when(enabled, |this| this.cursor_pointer())
        .when(!enabled, |this| this.cursor_not_allowed().opacity(0.55))
        .child(label)
}

pub fn accent_button(
    id: impl Into<SharedString>,
    label: impl Into<SharedString>,
    enabled: bool,
    cx: &App,
) -> Stateful<Div> {
    let theme = cx.theme();
    let accent = theme.accent();
    let bg = theme.bg();
    let hover = theme.accent_bg_hover();
    primary_button(id, label, enabled)
        .bg(accent)
        .text_color(bg)
        .when(enabled, |this| this.hover(move |style| style.bg(hover)))
}

pub fn ghost_button(
    id: impl Into<SharedString>,
    label: impl Into<SharedString>,
    enabled: bool,
    cx: &App,
) -> Stateful<Div> {
    let theme = cx.theme();
    let surface = theme.surface();
    let border = theme.border();
    let fg = theme.fg();
    let hover = theme.accent_bg();
    primary_button(id, label, enabled)
        .bg(surface)
        .text_color(fg)
        .border_1()
        .border_color(border)
        .when(enabled, |this| this.hover(move |style| style.bg(hover)))
}

pub fn danger_button(
    id: impl Into<SharedString>,
    label: impl Into<SharedString>,
    enabled: bool,
    cx: &App,
) -> Stateful<Div> {
    let theme = cx.theme();
    let danger = theme.danger();
    let bg = theme.bg();
    primary_button(id, label, enabled).bg(danger).text_color(bg)
}

pub fn badge(label: impl Into<SharedString>, color: Hsla) -> Div {
    div()
        .flex()
        .items_center()
        .gap_1()
        .px_2()
        .py(px(2.0))
        .rounded_full()
        .text_xs()
        .bg(color.opacity(0.16))
        .text_color(color)
        .child(label.into())
}
