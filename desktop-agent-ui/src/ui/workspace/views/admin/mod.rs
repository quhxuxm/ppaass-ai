mod cards;

use gpui::{div, prelude::*, px, AnyElement, Context};
use gpuikit::theme::{ActiveTheme, Themeable};

use super::super::WorkspaceView;
use crate::ui::widgets::ghost_button;

impl WorkspaceView {
    pub(crate) fn render_admin_requests(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme();
        let surface = theme.surface();
        let border = theme.border();
        let fg = theme.fg();
        let fg_muted = theme.fg_muted();
        let accent = theme.accent();
        let success = theme.success();
        let danger = theme.danger();
        let warning = theme.warning();
        let busy = self.admin_busy.is_some();
        let loading = self.admin_loading;

        let refresh = ghost_button("admin-refresh", "刷新", !busy, cx).on_click(cx.listener(
            |view, _: &gpui::ClickEvent, _, cx| {
                view.refresh_admin_requests(cx);
            },
        ));

        let mut cards = Vec::new();
        let requests = self.admin_inbox.requests.clone();
        let addresses = self.admin_inbox.proxy_addresses.clone();
        for request in &requests {
            cards.push(self.request_card(
                request, &addresses, surface, border, fg, fg_muted, accent, success, danger,
                warning, busy, cx,
            ));
        }

        let body: AnyElement = if let Some(error) = self.admin_error.clone() {
            div()
                .flex()
                .items_center()
                .gap_2()
                .p_3()
                .rounded(px(8.0))
                .bg(danger.opacity(0.12))
                .text_sm()
                .text_color(danger)
                .child(error)
                .into_any_element()
        } else if loading && requests.is_empty() {
            div()
                .flex()
                .items_center()
                .justify_center()
                .h(px(160.0))
                .text_sm()
                .text_color(fg_muted)
                .child("正在读取待审批申请")
                .into_any_element()
        } else if requests.is_empty() {
            div()
                .flex()
                .flex_col()
                .items_center()
                .justify_center()
                .gap_2()
                .h(px(200.0))
                .text_sm()
                .text_color(fg_muted)
                .child(div().text_color(success).child("没有待审批的密钥申请"))
                .child("收到新申请后，这里会自动更新并显示通知。")
                .into_any_element()
        } else {
            div()
                .flex()
                .flex_col()
                .gap_3()
                .children(cards)
                .into_any_element()
        };

        div()
            .id("admin-scroll")
            .flex()
            .flex_col()
            .gap_4()
            .flex_1()
            .h_full()
            .overflow_y_scroll()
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
                            .child(div().text_xs().text_color(accent).child("管理员待办"))
                            .child(
                                div()
                                    .text_lg()
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(fg)
                                    .child("密钥申请"),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(fg_muted)
                                    .child("直接审批用户的首次生成和过期更新申请。"),
                            ),
                    )
                    .child(refresh),
            )
            .child(body)
            .into_any_element()
    }
}
