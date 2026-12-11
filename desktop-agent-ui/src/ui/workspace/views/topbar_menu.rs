use gpui::{div, prelude::*, px, AnyElement, ClickEvent, Context, Div, Hsla, SharedString};
use gpuikit::theme::{ActiveTheme, Themeable};
use gpuikit::DefaultIcons;

use super::super::WorkspaceView;
use crate::logic::formatters::short_path;
use crate::ui::i18n::tr;
use crate::ui::widgets::{accent_button, ghost_button};

impl WorkspaceView {
    pub(crate) fn topbar_more_menu(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme();
        let surface = theme.surface();
        let border = theme.border();
        let fg = theme.fg();
        let fg_muted = theme.fg_muted();
        let accent = theme.accent();
        let success = theme.success();
        let warning = theme.warning();
        let muted_surface = theme.accent_bg();
        let locale = self.prefs.read(cx).locale();
        let prefs = self.prefs.read(cx);
        let theme_label = prefs.theme_label();
        let language_label = locale.label().to_string();
        let running = self.agent.running;
        let busy = self.busy;

        let status = tr(locale, if running { "运行中" } else { "已停止" }).to_string();
        let status_color = if running { success } else { fg_muted };
        let pid = self
            .agent
            .pid
            .map(|pid| pid.to_string())
            .filter(|_| running)
            .unwrap_or_else(|| "—".to_string());
        let config_path = self
            .config
            .as_ref()
            .map(|config| short_path(Some(&config.path)))
            .or_else(|| {
                self.agent
                    .config_path
                    .as_deref()
                    .map(|path| short_path(Some(path)))
            })
            .unwrap_or_else(|| "—".to_string());
        let has_config = self.config.is_some();
        let can_save = has_config && self.dirty && !running && !busy;
        let can_restore =
            has_config && self.capabilities().can_view_raw_config && !running && !busy;
        let dirty_text = tr(
            locale,
            if self.dirty {
                "有未保存的更改"
            } else {
                "配置已同步"
            },
        )
        .to_string();

        let save = if self.dirty {
            accent_button("more-save-config", tr(locale, "保存更改"), can_save, cx)
        } else {
            ghost_button("more-save-config", tr(locale, "保存更改"), can_save, cx)
        }
        .w_full()
        .on_click(cx.listener(|view, _: &ClickEvent, _, cx| {
            view.save_config(cx);
            view.topbar_more_open = false;
            cx.notify();
        }));

        let reload = ghost_button("more-reload", tr(locale, "重新载入"), !busy, cx)
            .flex_1()
            .justify_center()
            .on_click(cx.listener(|view, _: &ClickEvent, _, cx| {
                view.reload_all(cx);
                view.topbar_more_open = false;
                cx.notify();
            }));
        let restore = ghost_button(
            "more-restore-default",
            tr(locale, "恢复默认"),
            can_restore,
            cx,
        )
        .flex_1()
        .justify_center()
        .on_click(cx.listener(|view, _: &ClickEvent, _, cx| {
            view.restore_default_config(cx);
            view.topbar_more_open = false;
            cx.notify();
        }));

        let theme_picker = setting_row(
            "more-theme",
            tr(locale, "配色").to_string(),
            theme_label,
            accent,
            fg_muted,
            border,
            surface,
        )
        .on_click(cx.listener(|view, _: &ClickEvent, _, cx| {
            view.prefs.update(cx, |prefs, cx| prefs.cycle_theme(cx));
            cx.notify();
        }));
        let language_picker = setting_row(
            "more-language",
            tr(locale, "语言").to_string(),
            language_label,
            accent,
            fg_muted,
            border,
            surface,
        )
        .on_click(cx.listener(|view, _: &ClickEvent, _, cx| {
            view.prefs.update(cx, |prefs, cx| prefs.toggle_locale(cx));
            cx.notify();
        }));

        let panel = div()
            .absolute()
            .top(px(96.0))
            .right(px(24.0))
            .w(px(360.0))
            .flex()
            .flex_col()
            .rounded(px(14.0))
            .border_1()
            .border_color(border)
            .bg(surface)
            .overflow_hidden()
            .child(
                section()
                    .child(more_heading(
                        tr(locale, "运行信息"),
                        format!("{} · {}", tr(locale, "桌面代理"), status),
                        status_color,
                        fg,
                        fg_muted,
                    ))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_2()
                            .child(fact_row(
                                tr(locale, "服务状态"),
                                status.clone(),
                                status_color,
                                fg_muted,
                            ))
                            .child(fact_row(tr(locale, "进程 ID"), pid, fg, fg_muted))
                            .child(fact_row(tr(locale, "配置文件"), config_path, fg, fg_muted)),
                    ),
            )
            .child(
                section()
                    .border_t_1()
                    .border_color(border.opacity(0.7))
                    .child(more_heading(
                        tr(locale, "配置管理"),
                        dirty_text,
                        if self.dirty { warning } else { success },
                        fg,
                        fg_muted,
                    ))
                    .child(save)
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(reload)
                            .child(restore),
                    ),
            )
            .child(
                section()
                    .border_t_1()
                    .border_color(border.opacity(0.7))
                    .child(more_heading(
                        tr(locale, "界面设置"),
                        tr(locale, "语言与外观").to_string(),
                        fg_muted,
                        fg,
                        fg_muted,
                    ))
                    .child(theme_picker)
                    .child(language_picker),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .px_4()
                    .py_3()
                    .border_t_1()
                    .border_color(border.opacity(0.7))
                    .bg(muted_surface.opacity(0.45))
                    .text_size(px(11.0))
                    .text_color(fg_muted)
                    .child(tr(locale, "更多"))
                    .child("ESC"),
            );

        div()
            .absolute()
            .inset_0()
            .child(
                div()
                    .id("topbar-more-backdrop")
                    .absolute()
                    .inset_0()
                    .on_click(cx.listener(|view, _: &ClickEvent, _, cx| {
                        view.topbar_more_open = false;
                        cx.notify();
                    })),
            )
            .child(panel)
            .into_any_element()
    }
}

fn section() -> Div {
    div().flex().flex_col().gap_3().p_4()
}

fn more_heading(
    title: impl Into<SharedString>,
    subtitle: impl Into<SharedString>,
    dot: Hsla,
    fg: Hsla,
    fg_muted: Hsla,
) -> Div {
    div()
        .flex()
        .items_center()
        .justify_between()
        .gap_3()
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(2.0))
                .child(
                    div()
                        .text_sm()
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .text_color(fg)
                        .child(title.into()),
                )
                .child(div().text_xs().text_color(fg_muted).child(subtitle.into())),
        )
        .child(div().size(px(8.0)).rounded_full().bg(dot))
}

fn fact_row(
    label: impl Into<SharedString>,
    value: impl Into<SharedString>,
    value_color: Hsla,
    label_color: Hsla,
) -> Div {
    div()
        .flex()
        .items_center()
        .justify_between()
        .gap_3()
        .child(
            div()
                .flex_none()
                .text_xs()
                .text_color(label_color)
                .child(label.into()),
        )
        .child(
            div()
                .min_w_0()
                .truncate()
                .text_xs()
                .text_color(value_color)
                .child(value.into()),
        )
}

fn setting_row(
    id: &'static str,
    label: String,
    value: String,
    accent: Hsla,
    fg_muted: Hsla,
    border: Hsla,
    surface: Hsla,
) -> gpui::Stateful<Div> {
    div()
        .id(id)
        .flex()
        .items_center()
        .justify_between()
        .h(px(38.0))
        .px_3()
        .rounded(px(9.0))
        .border_1()
        .border_color(border)
        .bg(surface)
        .cursor_pointer()
        .child(div().text_xs().text_color(fg_muted).child(label))
        .child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .child(div().text_xs().text_color(accent).child(value))
                .child(
                    DefaultIcons::caret_down()
                        .flex_none()
                        .size(px(12.0))
                        .text_color(fg_muted),
                ),
        )
}
