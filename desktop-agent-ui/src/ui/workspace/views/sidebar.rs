use gpui::{div, img, prelude::*, px, AnyElement, ClickEvent, Context, SharedString};
use gpuikit::theme::{ActiveTheme, Themeable};
use gpuikit::DefaultIcons;

use super::super::WorkspaceView;
use super::sidebar_parts::{account_action, brand_icon_path};
use crate::ui::account::{account_display_name, role_label};
use crate::ui::i18n::tr;

impl WorkspaceView {
    pub(crate) fn sidebar(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let surface = theme.surface();
        let border = theme.border();
        let fg = theme.fg();
        let fg_muted = theme.fg_muted();
        let accent = theme.accent();
        let accent_bg = theme.accent_bg();
        let hover = theme.accent_bg_hover();
        let locale = self.prefs.read(cx).locale();
        let collapsed = self.prefs.read(cx).sidebar_collapsed();
        let busy = self.busy;
        let brand_icon = brand_icon_path(&self.services);

        let toggle = div()
            .id("sidebar-toggle")
            .flex()
            .flex_none()
            .items_center()
            .justify_center()
            .size(px(if collapsed { 28.0 } else { 32.0 }))
            .rounded(px(8.0))
            .border_1()
            .border_color(border.opacity(0.35))
            .bg(surface)
            .cursor_pointer()
            .text_color(fg_muted)
            .hover(move |style| style.bg(accent_bg).text_color(accent))
            .child(
                (if collapsed {
                    DefaultIcons::chevron_right()
                } else {
                    DefaultIcons::chevron_left()
                })
                .flex_none()
                .size(px(15.0))
                .text_color(if collapsed { fg_muted } else { fg_muted }),
            )
            .on_click(cx.listener(|view, _: &ClickEvent, _, cx| {
                let next = !view.prefs.read(cx).sidebar_collapsed();
                view.prefs
                    .update(cx, |prefs, cx| prefs.set_sidebar_collapsed(next, cx));
                cx.notify();
            }));

        let brand_mark: AnyElement = if let Some(path) = brand_icon {
            img(path).flex_none().size(px(42.0)).into_any_element()
        } else {
            div()
                .flex_none()
                .size(px(42.0))
                .rounded(px(12.0))
                .bg(accent)
                .flex()
                .items_center()
                .justify_center()
                .text_color(surface)
                .text_size(px(20.0))
                .font_weight(gpui::FontWeight::BOLD)
                .child("P")
                .into_any_element()
        };

        let brand = if collapsed {
            div()
                .flex()
                .flex_col()
                .items_center()
                .gap_2()
                .pb_2()
                .child(brand_mark)
                .child(toggle)
        } else {
            div()
                .flex()
                .items_center()
                .gap_3()
                .px_2()
                .pb_2()
                .child(brand_mark)
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_1()
                        .min_w_0()
                        .child(
                            div()
                                .text_base()
                                .font_weight(gpui::FontWeight::BOLD)
                                .text_color(fg)
                                .child("PPAASS"),
                        )
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(fg_muted)
                                .child(tr(locale, "桌面代理")),
                        ),
                )
                .child(toggle)
        };

        let mut nav = Vec::new();
        for tab in self.visible_tabs() {
            let active = self.active_tab == tab;
            let text_color = if active { accent } else { fg_muted };
            let pending = tab == super::super::Tab::AdminRequests && self.admin_pending > 0;
            let mut item = div()
                .id(SharedString::from(format!("nav-{}", tab.key())))
                .relative()
                .flex()
                .items_center()
                .justify_between()
                .h(px(40.0))
                .px_3()
                .rounded(px(10.0))
                .cursor_pointer()
                .text_sm()
                .text_color(text_color)
                .bg(if active {
                    accent.opacity(0.16)
                } else {
                    surface.opacity(0.0)
                })
                .hover(move |style| {
                    style
                        .bg(if active {
                            hover
                        } else {
                            accent_bg.opacity(0.7)
                        })
                        .text_color(if active { accent } else { fg })
                })
                .border_1()
                .border_color(if active {
                    accent.opacity(0.28)
                } else {
                    surface.opacity(0.0)
                })
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_3()
                        .child(tab.icon().flex_none().size(px(16.0)).text_color(text_color))
                        .when(!collapsed, |this| this.child(tr(locale, tab.label()))),
                )
                .when(pending && !collapsed, |this| {
                    this.child(
                        div()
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
                            .child(self.admin_pending.to_string()),
                    )
                })
                .when(collapsed, |this| this.justify_center())
                .on_click(cx.listener(move |view, _: &ClickEvent, _, cx| {
                    view.set_tab(tab, cx);
                }));
            if pending && collapsed {
                item = item.child(
                    div()
                        .absolute()
                        .top(px(6.0))
                        .right(px(8.0))
                        .size(px(6.0))
                        .rounded_full()
                        .bg(theme.danger()),
                );
            }
            nav.push(item);
        }

        let account = self.account();
        let account_name = account
            .map(account_display_name)
            .unwrap_or_else(|| tr(locale, "未登录").to_string());
        let is_admin = account.map(|item| item.role == "admin").unwrap_or(false);
        let account_role = account
            .map(|item| role_label(&item.role).to_string())
            .unwrap_or_default();
        let manage_label = tr(
            locale,
            if is_admin {
                "管理用户"
            } else {
                "账户管理"
            },
        );
        let can_rotate = self.capabilities().can_rotate_key;
        let manage_enabled = !busy;
        let rotate_enabled = !busy;
        let logout_enabled = !busy;

        let account_identity = div()
            .flex()
            .items_center()
            .gap(px(9.0))
            .min_w_0()
            .when(collapsed, |this| this.justify_center())
            .child(
                div()
                    .flex_none()
                    .size(px(32.0))
                    .rounded(px(10.0))
                    .bg(accent.opacity(0.12))
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(
                        DefaultIcons::person()
                            .flex_none()
                            .size(px(16.0))
                            .text_color(accent),
                    ),
            )
            .when(!collapsed, |this| {
                this.child(
                    div()
                        .flex()
                        .flex_col()
                        .min_w_0()
                        .gap(px(2.0))
                        .flex_1()
                        .child(
                            div()
                                .text_size(px(10.0))
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .text_color(fg_muted)
                                .child(account_role),
                        )
                        .child(
                            div()
                                .min_w_0()
                                .truncate()
                                .text_size(px(12.0))
                                .font_weight(gpui::FontWeight::BOLD)
                                .text_color(fg)
                                .child(account_name),
                        ),
                )
            });

        let mut account_actions = Vec::new();
        account_actions.push(
            account_action(
                "manage-account",
                DefaultIcons::person(),
                manage_label.clone(),
                manage_enabled,
                collapsed,
                fg_muted,
                fg,
                accent_bg,
                surface,
                border,
            )
            .on_click(cx.listener(|view, event: &ClickEvent, window, cx| {
                view.on_manage_account_click(event, window, cx);
            })),
        );
        if can_rotate {
            account_actions.push(
                account_action(
                    "rotate-key",
                    DefaultIcons::lock_closed(),
                    tr(locale, "生成新密钥"),
                    rotate_enabled,
                    collapsed,
                    fg_muted,
                    fg,
                    accent_bg,
                    surface,
                    border,
                )
                .on_click(cx.listener(|view, _: &ClickEvent, _, cx| {
                    view.open_rotate_dialog(cx);
                })),
            );
        }
        account_actions.push(
            account_action(
                "logout",
                DefaultIcons::exit(),
                tr(locale, "退出"),
                logout_enabled,
                collapsed,
                fg_muted,
                fg,
                accent_bg,
                surface,
                border,
            )
            .on_click(cx.listener(|view, _: &ClickEvent, _, cx| {
                view.logout(cx);
            })),
        );

        let width = if collapsed { 72.0 } else { 244.0 };
        let padding = if collapsed { 10.0 } else { 18.0 };

        div()
            .flex()
            .flex_col()
            .flex_none()
            .w(px(width))
            .h_full()
            .px(px(padding))
            .py(px(if collapsed { 18.0 } else { 24.0 }))
            .gap(px(if collapsed { 18.0 } else { 24.0 }))
            .bg(surface.opacity(0.88))
            .border_r_1()
            .border_color(border.opacity(0.7))
            .child(brand)
            .child(div().flex().flex_col().gap(px(6.0)).children(nav))
            .child(
                div()
                    .mt_auto()
                    .w_full()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .p(px(if collapsed { 5.0 } else { 10.0 }))
                    .rounded(px(14.0))
                    .border_1()
                    .border_color(border.opacity(0.5))
                    .bg(accent_bg.opacity(0.32))
                    .child(account_identity)
                    .children(account_actions),
            )
    }
}
