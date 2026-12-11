use gpui::{div, prelude::*, px, ClickEvent, Context};
use gpuikit::theme::{ActiveTheme, Themeable};
use gpuikit::DefaultIcons;

use super::super::WorkspaceView;
use crate::ui::account::status_message;
use crate::ui::i18n::tr;

impl WorkspaceView {
    pub(crate) fn topbar(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let fg = theme.fg();
        let fg_muted = theme.fg_muted();
        let border = theme.border();
        let surface = theme.surface();
        let accent_bg = theme.accent_bg();
        let success = theme.success();
        let warning = theme.warning();
        let locale = self.prefs.read(cx).locale();
        let running = self.agent.running;
        let busy = self.busy;
        let subtitle = self
            .summary()
            .map(|summary| summary.listen_addr.clone())
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| self.status_text.clone());

        let mut actions = Vec::new();
        let capabilities = self.capabilities();
        if capabilities.can_select_proxy_entry
            && matches!(
                self.auth.account_status,
                Some(crate::models::AgentAuthAccountStatus::Active)
            )
        {
            actions.push(
                div()
                    .id("proxy-entries")
                    .flex()
                    .items_center()
                    .gap_2()
                    .h(px(38.0))
                    .px_3()
                    .rounded(px(9.0))
                    .border_1()
                    .border_color(border)
                    .bg(surface)
                    .cursor_pointer()
                    .text_sm()
                    .text_color(fg)
                    .hover(move |style| style.bg(accent_bg))
                    .child(
                        DefaultIcons::server()
                            .flex_none()
                            .size(px(15.0))
                            .text_color(fg),
                    )
                    .child(tr(locale, "节点"))
                    .on_click(cx.listener(|view, _: &ClickEvent, _, cx| {
                        view.open_proxy_dialog(cx);
                    }))
                    .into_any_element(),
            );
        }

        let runtime = div()
            .flex()
            .items_center()
            .gap_3()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .items_end()
                    .gap(px(2.0))
                    .child(
                        div()
                            .text_size(px(11.0))
                            .text_color(fg_muted)
                            .child(tr(locale, "代理服务")),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .text_size(px(13.0))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(if running { success } else { fg_muted })
                            .child(div().size(px(7.0)).rounded_full().bg(if running {
                                success
                            } else {
                                fg_muted.opacity(0.6)
                            }))
                            .child(tr(locale, if running { "运行中" } else { "已停止" })),
                    ),
            )
            .child(
                div()
                    .id("topbar-power")
                    .flex()
                    .items_center()
                    .justify_center()
                    .size(px(44.0))
                    .rounded(px(14.0))
                    .bg(if running {
                        theme.danger().opacity(0.14)
                    } else if busy {
                        fg_muted.opacity(0.12)
                    } else {
                        warning.opacity(0.3)
                    })
                    .text_color(if running {
                        theme.danger()
                    } else if busy {
                        fg_muted
                    } else {
                        fg
                    })
                    .cursor_pointer()
                    .when(busy, |this| this.opacity(0.6))
                    .child(
                        (if running {
                            DefaultIcons::stop()
                        } else {
                            DefaultIcons::play()
                        })
                        .flex_none()
                        .size(px(18.0))
                        .text_color(if running {
                            theme.danger()
                        } else if busy {
                            fg_muted
                        } else {
                            fg
                        }),
                    )
                    .on_click(cx.listener(|view, _: &ClickEvent, _, cx| {
                        if view.agent.running {
                            view.stop_agent(cx);
                        } else {
                            view.start_agent(cx);
                        }
                    })),
            );

        let more_button = div()
            .id("topbar-more")
            .relative()
            .flex()
            .items_center()
            .justify_center()
            .size(px(40.0))
            .rounded(px(9.0))
            .border_1()
            .border_color(if self.topbar_more_open {
                theme.accent()
            } else {
                border
            })
            .bg(if self.topbar_more_open {
                accent_bg
            } else {
                surface
            })
            .cursor_pointer()
            .child(
                DefaultIcons::dots_horizontal()
                    .flex_none()
                    .size(px(18.0))
                    .text_color(if self.topbar_more_open { fg } else { fg_muted }),
            )
            .when(self.dirty, |this| {
                this.child(
                    div()
                        .absolute()
                        .top(px(8.0))
                        .right(px(8.0))
                        .size(px(6.0))
                        .rounded_full()
                        .bg(warning),
                )
            })
            .on_click(cx.listener(|view, _: &ClickEvent, _, cx| {
                view.topbar_more_open = !view.topbar_more_open;
                cx.notify();
            }));

        actions.push(runtime.into_any_element());
        actions.push(more_button.into_any_element());

        let status_message = status_message(
            self.auth.account_status,
            self.auth.permission_sync_error.as_deref(),
        );

        div()
            .relative()
            .flex()
            .items_center()
            .justify_between()
            .h(px(92.0))
            .px_6()
            .py_4()
            .flex_none()
            .bg(surface)
            .border_b_1()
            .border_color(border)
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .text_size(px(26.0))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(fg)
                            .child(tr(locale, "桌面代理")),
                    )
                    .child(
                        div()
                            .text_size(px(13.0))
                            .text_color(fg_muted)
                            .child(subtitle),
                    ),
            )
            .child(div().flex().items_center().gap_3().children(actions))
            .when_some(status_message, |this, message| {
                this.child(
                    div()
                        .absolute()
                        .top(px(92.0))
                        .left(px(0.0))
                        .right(px(0.0))
                        .px_6()
                        .py_2()
                        .bg(warning.opacity(0.12))
                        .border_b_1()
                        .border_color(warning.opacity(0.3))
                        .text_xs()
                        .text_color(warning)
                        .child(message),
                )
            })
    }
}
