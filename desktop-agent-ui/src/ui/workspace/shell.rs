use gpui::{div, prelude::*, px, AnyElement, ClickEvent, Context, SharedString, Window};
use gpuikit::theme::{ActiveTheme, Themeable};

use super::{ToastKind, WorkspaceView};
use crate::ui::account::account_display_name;
use crate::ui::i18n::tr;
use crate::ui::widgets::ghost_button;

impl WorkspaceView {
    fn sidebar(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let surface = theme.surface();
        let border = theme.border();
        let fg = theme.fg();
        let fg_muted = theme.fg_muted();
        let accent = theme.accent();
        let accent_bg = theme.accent_bg();
        let accent_strong = theme.accent_bg_hover();
        let locale = self.prefs.read(cx).locale();
        let busy = self.busy;

        let mut nav = Vec::new();
        for tab in self.visible_tabs() {
            let active = self.active_tab == tab;
            let (text_color, background) = if active {
                (fg, accent_strong)
            } else {
                (fg_muted, surface)
            };
            nav.push(
                div()
                    .id(SharedString::from(format!("nav-{}", tab.key())))
                    .flex()
                    .items_center()
                    .gap_3()
                    .h(px(38.0))
                    .px_3()
                    .rounded(px(9.0))
                    .cursor_pointer()
                    .text_sm()
                    .text_color(text_color)
                    .bg(background)
                    .hover(move |style| style.bg(accent_bg).text_color(fg))
                    .child(tab.icon().flex_none().size(px(15.0)).text_color(text_color))
                    .child(tr(locale, tab.label()))
                    .child(
                        if tab == super::Tab::AdminRequests && self.admin_pending > 0 {
                            div()
                                .ml_auto()
                                .min_w(px(18.0))
                                .h(px(18.0))
                                .px(px(4.0))
                                .rounded_full()
                                .bg(theme.danger())
                                .text_color(surface)
                                .text_xs()
                                .flex()
                                .items_center()
                                .justify_center()
                                .child(self.admin_pending.to_string())
                                .into_any_element()
                        } else {
                            div().into_any_element()
                        },
                    )
                    .on_click(cx.listener(move |view, _: &ClickEvent, _, cx| {
                        view.set_tab(tab, cx);
                    })),
            );
        }

        let account_name = self
            .account()
            .map(account_display_name)
            .unwrap_or_else(|| tr(locale, "未登录").to_string());
        let role = self
            .account()
            .map(|account| crate::ui::account::role_label(&account.role))
            .unwrap_or_default();

        div()
            .flex()
            .flex_col()
            .flex_none()
            .w(px(232.0))
            .h_full()
            .p_3()
            .gap_4()
            .bg(surface)
            .border_r_1()
            .border_color(border)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_2()
                    .py_1()
                    .child(
                        div()
                            .size(px(26.0))
                            .rounded(px(8.0))
                            .bg(accent)
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_color(surface)
                            .text_size(px(13.0))
                            .child("P"),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(fg)
                                    .child("PPAASS"),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(fg_muted)
                                    .child(tr(locale, "桌面代理")),
                            ),
                    ),
            )
            .child(div().flex().flex_col().gap_1().children(nav))
            .child(
                div()
                    .mt_auto()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .p_2()
                    .rounded(px(10.0))
                    .bg(accent.opacity(0.06))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .when(self.capabilities().can_rotate_key, |this| {
                                this.child(
                                    ghost_button("rotate-key", tr(locale, "生成新密钥"), !busy, cx)
                                        .on_click(cx.listener(|view, _: &ClickEvent, _, cx| {
                                            view.open_rotate_dialog(cx);
                                        })),
                                )
                            })
                            .child(
                                ghost_button("logout", tr(locale, "退出登录"), !busy, cx).on_click(
                                    cx.listener(|view, _: &ClickEvent, _, cx| {
                                        view.logout(cx);
                                    }),
                                ),
                            ),
                    )
                    .child(
                        div()
                            .text_sm()
                            .font_weight(gpui::FontWeight::MEDIUM)
                            .text_color(fg)
                            .child(account_name),
                    )
                    .child(div().text_xs().text_color(fg_muted).child(role))
                    .child(
                        div()
                            .text_xs()
                            .text_color(if self.agent.running {
                                theme.success()
                            } else {
                                fg_muted
                            })
                            .child(tr(
                                locale,
                                if self.agent.running {
                                    "运行中"
                                } else {
                                    "已停止"
                                },
                            )),
                    ),
            )
    }

    pub(super) fn content(&mut self, cx: &mut Context<Self>) -> AnyElement {
        match self.active_tab {
            super::Tab::Overview => self.render_overview(cx),
            super::Tab::Logs => self.render_logs(cx),
            super::Tab::Toml => self.render_toml(cx),
            super::Tab::Diagnostics => self.render_diagnostics(cx),
            super::Tab::Capture => self.render_capture(cx),
            super::Tab::AdminRequests => self.render_admin_requests(cx),
            super::Tab::Forwarding => self.render_forwarding(cx),
            super::Tab::Routing => self.render_routing(cx),
            super::Tab::Egress => self.render_egress(cx),
        }
    }

    fn toast_layer(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let toast = self.toast.as_ref()?;
        let theme = cx.theme();
        let color = match toast.kind {
            ToastKind::Success => theme.success(),
            ToastKind::Error => theme.danger(),
            ToastKind::Info => theme.info(),
        };
        Some(
            div()
                .absolute()
                .bottom(px(24.0))
                .right(px(24.0))
                .max_w(px(420.0))
                .p_3()
                .rounded(px(10.0))
                .border_1()
                .border_color(color.opacity(0.5))
                .bg(theme.surface())
                .text_sm()
                .text_color(color)
                .child(toast.message.clone())
                .into_any_element(),
        )
    }
}

impl Render for WorkspaceView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let bg = theme.bg();
        let fg = theme.fg();
        let toast = self.toast_layer(cx);
        let overlay = self.overlay_layer(cx);
        div()
            .relative()
            .size_full()
            .flex()
            .bg(bg)
            .text_color(fg)
            .child(self.sidebar(cx))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .h_full()
                    .child(self.topbar(cx))
                    .child(self.content(cx)),
            )
            .children(toast)
            .children(overlay)
    }
}
