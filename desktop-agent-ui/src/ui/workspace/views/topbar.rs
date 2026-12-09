use gpui::{div, prelude::*, px, ClickEvent, Context};
use gpuikit::theme::{ActiveTheme, Themeable};

use super::super::WorkspaceView;
use crate::ui::account::{account_status_label, status_message};
use crate::ui::i18n::tr;
use crate::ui::widgets::{accent_button, badge, ghost_button};

impl WorkspaceView {
    pub(crate) fn topbar(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let fg = theme.fg();
        let fg_muted = theme.fg_muted();
        let border = theme.border();
        let success = theme.success();
        let warning = theme.warning();
        let prefs = self.prefs.read(cx);
        let locale = prefs.locale();
        let title = tr(locale, self.active_tab.label());
        let username = self
            .account()
            .map(|account| account.username.clone())
            .unwrap_or_else(|| tr(locale, "未登录").to_string());
        let status = account_status_label(self.auth.account_status);
        let status_message = status_message(
            self.auth.account_status,
            self.auth.permission_sync_error.as_deref(),
        );
        let language = locale.label().to_string();
        let theme_label = prefs.theme_label();
        let running = self.agent.running;
        let busy = self.busy;

        let mut actions = Vec::new();
        let capabilities = self.capabilities();
        if capabilities.can_select_proxy_entry
            && matches!(
                self.auth.account_status,
                Some(crate::models::AgentAuthAccountStatus::Active)
            )
        {
            actions.push(
                ghost_button("proxy-entries", tr(locale, "节点"), !busy, cx)
                    .on_click(cx.listener(|view, _: &ClickEvent, _, cx| {
                        view.open_proxy_dialog(cx);
                    }))
                    .into_any_element(),
            );
        }
        if self.dirty && !running {
            actions.push(badge(tr(locale, "有未保存的更改"), warning).into_any_element());
        }
        actions.push(
            badge(tr(locale, status), if running { success } else { warning }).into_any_element(),
        );
        if running {
            actions.push(
                ghost_button("stop-agent", tr(locale, "停止"), !busy, cx)
                    .on_click(cx.listener(|view, _: &ClickEvent, _, cx| view.stop_agent(cx)))
                    .into_any_element(),
            );
        } else {
            actions.push(
                accent_button("start-agent", tr(locale, "启动"), !busy, cx)
                    .on_click(cx.listener(|view, _: &ClickEvent, _, cx| view.start_agent(cx)))
                    .into_any_element(),
            );
        }
        if self.config.is_some() && !running {
            if self.dirty {
                actions.push(
                    accent_button("save-config", tr(locale, "保存"), !busy, cx)
                        .on_click(cx.listener(|view, _: &ClickEvent, _, cx| {
                            view.save_config(cx);
                        }))
                        .into_any_element(),
                );
            }
            if capabilities.can_view_raw_config {
                actions.push(
                    ghost_button("restore-default-config", tr(locale, "恢复默认"), !busy, cx)
                        .on_click(cx.listener(|view, _: &ClickEvent, _, cx| {
                            view.restore_default_config(cx);
                        }))
                        .into_any_element(),
                );
            }
        }
        actions.push(
            ghost_button("refresh-all", tr(locale, "重新载入"), !busy, cx)
                .on_click(cx.listener(|view, _: &ClickEvent, _, cx| view.reload_all(cx)))
                .into_any_element(),
        );
        actions.push(
            ghost_button("manage-account", tr(locale, "账户管理"), !busy, cx)
                .on_click(cx.listener(|view, event: &ClickEvent, window, cx| {
                    view.on_manage_account_click(event, window, cx)
                }))
                .into_any_element(),
        );

        div()
            .relative()
            .flex()
            .items_center()
            .justify_between()
            .h(px(58.0))
            .px_5()
            .flex_none()
            .border_b_1()
            .border_color(border)
            .child(
                div()
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .text_base()
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(fg)
                            .child(title),
                    )
                    .child(div().text_xs().text_color(fg_muted).child(username)),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .children(actions)
                    .child(
                        ghost_button("language-toggle", language, true, cx).on_click(cx.listener(
                            |view, _: &ClickEvent, _, cx| {
                                view.prefs.update(cx, |prefs, cx| prefs.toggle_locale(cx));
                                cx.notify();
                            },
                        )),
                    )
                    .child(
                        ghost_button("theme-toggle", theme_label, true, cx).on_click(cx.listener(
                            |view, _: &ClickEvent, _, cx| {
                                view.prefs.update(cx, |prefs, cx| prefs.cycle_theme(cx));
                                cx.notify();
                            },
                        )),
                    )
                    .child(
                        ghost_button("logout", tr(locale, "退出登录"), !busy, cx)
                            .on_click(cx.listener(|view, _: &ClickEvent, _, cx| view.logout(cx))),
                    ),
            )
            .when_some(status_message, |this, message| {
                this.child(
                    div()
                        .absolute()
                        .top(px(58.0))
                        .left(px(0.0))
                        .right(px(0.0))
                        .px_5()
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
