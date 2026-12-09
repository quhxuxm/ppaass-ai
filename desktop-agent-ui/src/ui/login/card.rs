use super::*;

impl LoginView {
    pub(super) fn login_card(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let surface = theme.surface();
        let border = theme.border();
        let fg = theme.fg();
        let fg_muted = theme.fg_muted();
        let accent = theme.accent();
        let locale = self.prefs(cx).locale();
        let text = |source: &str| crate::ui::i18n::tr(locale, source).to_string();

        let can_submit = !self.busy
            && login_form_valid(
                self.username.read(cx).content(),
                self.password.read(cx).value(),
            );

        let username_field = text_field(&self.username, cx)
            .placeholder(text("输入 Proxy Registry 用户名"))
            .full_width(true);
        let mut submit = accent_button(
            "login-submit",
            if self.busy {
                text("正在登录…")
            } else {
                text("登录并配置 Agent")
            },
            can_submit,
            cx,
        );
        if can_submit {
            submit = submit.on_click(cx.listener(|view, _: &ClickEvent, _, cx| view.submit(cx)));
        }
        let manage = ghost_button(
            "login-manage",
            if self.account_busy {
                text("正在打开…")
            } else {
                text("注册和账户管理")
            },
            !self.busy && !self.account_busy,
            cx,
        )
        .on_click(cx.listener(|view, _: &ClickEvent, _, cx| view.manage_account(cx)));

        div()
            .flex()
            .flex_col()
            .w(px(430.0))
            .p_8()
            .gap_5()
            .rounded(px(20.0))
            .bg(surface)
            .border_1()
            .border_color(border)
            .shadow_lg()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(
                        div()
                            .size(px(38.0))
                            .rounded(px(11.0))
                            .bg(accent)
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_color(surface)
                            .font_weight(gpui::FontWeight::BOLD)
                            .child("P"),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .text_base()
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(fg)
                                    .child("PPAASS"),
                            )
                            .child(div().text_xs().text_color(fg_muted).child(text("桌面代理"))),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(div().text_xs().text_color(accent).child(text("Agent 登录")))
                    .child(
                        div()
                            .text_xl()
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(fg)
                            .child(text("连接你的代理账户")),
                    )
                    .child(
                        div()
                            .text_sm()
                            .text_color(fg_muted)
                            .child(text(
                                "登录后才能进入桌面 Agent，并使用为当前账户批准的代理凭据。",
                            )),
                    ),
            )
            .when_some(self.error.clone(), |this, error| {
                this.child(alert(error).variant(gpuikit::elements::alert::AlertVariant::Destructive))
            })
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(div().text_xs().text_color(fg_muted).child(text("用户名")))
                    .child(div().w_full().child(username_field)),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(div().text_xs().text_color(fg_muted).child(text("密码")))
                    .child(div().w_full().child(self.password.clone())),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(self.remember.clone())
                    .child(
                        div()
                            .text_sm()
                            .text_color(fg_muted)
                            .child(text("记住用户名和密码")),
                    ),
            )
            .child(submit)
            .child(manage)
            .child(
                div()
                    .flex()
                    .items_start()
                    .gap_3()
                    .p_3()
                    .rounded(px(10.0))
                    .bg(accent.opacity(0.06))
                    .border_1()
                    .border_color(accent.opacity(0.18))
                    .child(
                        DefaultIcons::lock_closed()
                            .size(px(16.0))
                            .flex_none()
                            .text_color(accent),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(fg)
                                    .child(text("凭据由本机安全处理")),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(fg_muted)
                                    .child(text(
                                        "私钥会从 Proxy Registry 自动下载并应用到 Agent，不会显示在界面中。",
                                    )),
                            ),
                    ),
            )
    }
}
