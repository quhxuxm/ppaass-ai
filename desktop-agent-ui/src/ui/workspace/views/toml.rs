use gpui::{div, prelude::*, px, AnyElement, Context};
use gpuikit::elements::textarea::textarea;
use gpuikit::theme::{ActiveTheme, Themeable};

use super::super::WorkspaceView;
use crate::logic::formatters::short_path;

impl WorkspaceView {
    pub(crate) fn render_toml(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme();
        let surface = theme.surface();
        let border = theme.border();
        let fg = theme.fg();
        let fg_muted = theme.fg_muted();
        let locked = self.agent.running || !self.capabilities().can_view_raw_config;
        let path = self
            .config
            .as_ref()
            .map(|config| short_path(Some(&config.path)))
            .unwrap_or_else(|| "—".to_string());

        div()
            .flex()
            .flex_col()
            .gap_3()
            .flex_1()
            .h_full()
            .p_5()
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
                                    .text_lg()
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(fg)
                                    .child("TOML"),
                            )
                            .child(div().text_xs().text_color(fg_muted).child(path)),
                    )
                    .when(locked, |this| {
                        this.child(
                            div()
                                .text_xs()
                                .text_color(theme.warning())
                                .child("Agent 运行中，配置只读"),
                        )
                    }),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h(px(0.0))
                    .p_2()
                    .rounded(px(10.0))
                    .border_1()
                    .border_color(border)
                    .bg(surface)
                    .child(
                        textarea(&self.toml_input, cx)
                            .rows(34)
                            .max_height(px(560.0))
                            .read_only(locked),
                    ),
            )
            .into_any_element()
    }
}
