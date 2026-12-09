use gpui::{div, prelude::*, px, AnyElement, Context};
use gpuikit::theme::{ActiveTheme, Themeable};

use super::super::WorkspaceView;
use crate::logic::highlighters::tokenize_log_line;
use crate::ui::widgets::ghost_button;

impl WorkspaceView {
    pub(crate) fn render_logs(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme();
        let surface = theme.surface();
        let border = theme.border();
        let fg = theme.fg();
        let fg_muted = theme.fg_muted();
        let accent = theme.accent();
        let info = theme.info();
        let success = theme.success();
        let warning = theme.warning();
        let danger = theme.danger();

        let color_for = move |kind: &str| -> gpui::Hsla {
            match kind {
                "timestamp" => fg_muted,
                "level-trace" => fg_muted,
                "level-debug" => info,
                "level-info" => success,
                "level-warn" => warning,
                "level-error" => danger,
                "target" => accent,
                "field" => info,
                "string" => success,
                "address" => warning,
                "number" => accent,
                _ => fg,
            }
        };

        let logs = self.agent.logs.clone();
        let mut lines = Vec::new();
        for (index, raw) in logs.iter().enumerate() {
            let entry = tokenize_log_line(raw);
            let mut tokens = Vec::new();
            for token in entry.tokens {
                let kind = match (entry.level.as_deref(), token.kind.as_str()) {
                    (Some(level), "level") => match level {
                        "trace" => "level-trace".to_string(),
                        "debug" => "level-debug".to_string(),
                        "warn" => "level-warn".to_string(),
                        "error" => "level-error".to_string(),
                        _ => "level-info".to_string(),
                    },
                    (_, other) => other.to_string(),
                };
                tokens.push(
                    div()
                        .text_color(color_for(&kind))
                        .child(token.value)
                        .into_any_element(),
                );
            }
            let level_color = entry
                .level
                .as_deref()
                .map(|level| match level {
                    "error" => danger,
                    "warn" => warning,
                    "debug" => info,
                    "trace" => fg_muted,
                    _ => success,
                })
                .unwrap_or(fg);
            lines.push(
                div()
                    .id(("log-line", index))
                    .flex()
                    .flex_wrap()
                    .items_start()
                    .gap_1()
                    .px_3()
                    .py(px(3.0))
                    .rounded(px(5.0))
                    .text_xs()
                    .text_color(fg)
                    .when(index % 2 == 1, |this| this.bg(surface.opacity(0.55)))
                    .child(div().w(px(4.0)).h(px(14.0)).rounded_full().bg(level_color))
                    .child(div().flex().flex_wrap().gap_1().children(tokens)),
            );
        }

        let refresh = ghost_button("logs-refresh", self.text("刷新", cx), true, cx).on_click(
            cx.listener(|view, _: &gpui::ClickEvent, _, cx| {
                view.refresh_agent_state(cx);
            }),
        );

        let body = if lines.is_empty() {
            div()
                .flex()
                .items_center()
                .justify_center()
                .h(px(180.0))
                .text_sm()
                .text_color(fg_muted)
                .child("暂无日志")
                .into_any_element()
        } else {
            div()
                .id("logs-scroll")
                .flex()
                .flex_col()
                .gap_1()
                .flex_1()
                .overflow_y_scroll()
                .child(div().flex().flex_col().gap_1().children(lines))
                .into_any_element()
        };

        div()
            .flex()
            .flex_col()
            .gap_4()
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
                                    .child("日志"),
                            )
                            .child(div().text_xs().text_color(fg_muted).child(format!(
                                "{} · {} 行",
                                if self.agent.running {
                                    "运行中"
                                } else {
                                    "已停止"
                                },
                                logs.len()
                            ))),
                    )
                    .child(refresh),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h(px(0.0))
                    .p_3()
                    .rounded(px(12.0))
                    .border_1()
                    .border_color(border)
                    .bg(surface)
                    .child(body),
            )
            .into_any_element()
    }
}
