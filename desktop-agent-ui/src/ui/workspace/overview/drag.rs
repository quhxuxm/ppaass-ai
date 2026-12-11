use gpui::{div, prelude::*, px, App, Context, Entity, IntoElement, Pixels, Point, Render, Window};
use gpuikit::theme::{ActiveTheme, Themeable};

#[derive(Clone)]
pub(super) struct OverviewCardDrag {
    pub key: String,
    pub label: String,
}

pub(super) struct OverviewCardDragGhost {
    label: String,
}

impl Render for OverviewCardDragGhost {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        div()
            .flex()
            .items_center()
            .gap_2()
            .px_3()
            .py_2()
            .rounded(px(10.0))
            .border_1()
            .border_color(theme.accent().opacity(0.5))
            .bg(theme.surface())
            .text_sm()
            .text_color(theme.fg())
            .child(self.label.clone())
    }
}

pub(super) fn card_drag_ghost(
    drag: &OverviewCardDrag,
    _offset: Point<Pixels>,
    _window: &mut Window,
    cx: &mut App,
) -> Entity<OverviewCardDragGhost> {
    let label = drag.label.clone();
    cx.new(move |_| OverviewCardDragGhost { label })
}
