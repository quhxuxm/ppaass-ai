use gpui::{div, prelude::*, px, AnyElement, Context};
use gpuikit::elements::text_field::text_field;

use super::super::super::WorkspaceView;
use crate::models::{AgentAdminKeyRequest, AgentAdminProxyAddress};
use crate::ui::widgets::{accent_button, badge, danger_button, ghost_button};

impl WorkspaceView {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn request_card(
        &mut self,
        request: &AgentAdminKeyRequest,
        addresses: &[AgentAdminProxyAddress],
        surface: gpui::Hsla,
        border: gpui::Hsla,
        fg: gpui::Hsla,
        fg_muted: gpui::Hsla,
        accent: gpui::Hsla,
        success: gpui::Hsla,
        danger: gpui::Hsla,
        warning: gpui::Hsla,
        busy: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let request_id = request.request_id.clone();
        let kind_label = if request.kind == "rotate" {
            "更新密钥"
        } else {
            "首次生成"
        };
        let kind_color = if request.kind == "rotate" {
            warning
        } else {
            success
        };
        let display_name = request
            .display_name
            .clone()
            .unwrap_or_else(|| request.username.clone());
        let identity = request
            .email
            .clone()
            .or_else(|| {
                request
                    .display_name
                    .as_ref()
                    .map(|_| request.username.clone())
            })
            .unwrap_or_default();

        let approve = accent_button(
            gpui::SharedString::from(format!("admin-approve-{request_id}")),
            "批准",
            !busy,
            cx,
        )
        .on_click(cx.listener({
            let request_id = request_id.clone();
            move |view, _: &gpui::ClickEvent, _, cx| {
                let enabled_ids = view
                    .admin_inbox
                    .proxy_addresses
                    .iter()
                    .filter(|address| address.enabled)
                    .map(|address| address.proxy_address_id.clone())
                    .collect::<Vec<_>>();
                let current = view
                    .admin_inbox
                    .requests
                    .iter()
                    .find(|item| item.request_id == request_id)
                    .map(|item| item.proxy_address_ids.clone())
                    .unwrap_or_default();
                view.open_approval(request_id.clone(), enabled_ids, current, cx);
            }
        }));
        let reject = danger_button(
            gpui::SharedString::from(format!("admin-reject-{request_id}")),
            "拒绝",
            !busy,
            cx,
        )
        .on_click(cx.listener(move |view, _: &gpui::ClickEvent, _, cx| {
            view.open_rejection(request_id.clone(), cx);
        }));

        let mut card = div()
            .flex()
            .flex_col()
            .gap_3()
            .p_4()
            .rounded(px(12.0))
            .border_1()
            .border_color(border)
            .bg(surface)
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .h(px(36.0))
                                    .w(px(36.0))
                                    .rounded_full()
                                    .bg(accent.opacity(0.18))
                                    .text_sm()
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(accent)
                                    .child(
                                        display_name
                                            .chars()
                                            .next()
                                            .map(|ch| ch.to_uppercase().to_string())
                                            .unwrap_or_else(|| "?".into()),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .child(
                                        div()
                                            .text_sm()
                                            .font_weight(gpui::FontWeight::SEMIBOLD)
                                            .text_color(fg)
                                            .child(display_name.clone()),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(fg_muted)
                                            .child(identity.clone()),
                                    ),
                            )
                            .child(badge(kind_label, kind_color)),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(fg_muted)
                            .child(format_request_time(request.requested_at)),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(div().text_xs().text_color(fg_muted).child("申请留言"))
                    .child(
                        div().text_sm().text_color(fg).child(
                            request
                                .request_message
                                .clone()
                                .unwrap_or_else(|| "用户没有填写留言。".to_string()),
                        ),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_end()
                    .gap_2()
                    .child(reject)
                    .child(approve),
            );

        if self.approval_request.as_deref() == Some(request.request_id.as_str()) {
            card = card
                .child(self.approval_panel(addresses, border, fg, fg_muted, accent, success, cx));
        }
        if self.rejection_request.as_deref() == Some(request.request_id.as_str()) {
            card = card.child(self.rejection_panel(border, fg, fg_muted, danger, cx));
        }
        card.into_any_element()
    }

    #[allow(clippy::too_many_arguments)]
    fn approval_panel(
        &self,
        addresses: &[AgentAdminProxyAddress],
        border: gpui::Hsla,
        fg: gpui::Hsla,
        fg_muted: gpui::Hsla,
        accent: gpui::Hsla,
        success: gpui::Hsla,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let mut proxies = Vec::new();
        for address in addresses.iter().filter(|address| address.enabled) {
            let selected = self
                .approval_proxy_ids
                .iter()
                .any(|id| id == &address.proxy_address_id);
            let id = address.proxy_address_id.clone();
            proxies.push(
                div()
                    .id(gpui::SharedString::from(format!("proxy-{id}")))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .px_3()
                    .py(px(6.0))
                    .rounded(px(7.0))
                    .border_1()
                    .border_color(if selected { accent } else { border })
                    .bg(if selected {
                        accent.opacity(0.14)
                    } else {
                        fg_muted.opacity(0.04)
                    })
                    .cursor_pointer()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(div().text_xs().text_color(fg).child(address.label.clone()))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(fg_muted)
                                    .child(address.address.clone()),
                            ),
                    )
                    .child(if selected {
                        badge("已选择", success).into_any_element()
                    } else {
                        div().into_any_element()
                    })
                    .on_click(cx.listener(move |view, _: &gpui::ClickEvent, _, cx| {
                        if view.approval_proxy_ids.iter().any(|item| item == &id) {
                            view.approval_proxy_ids.retain(|item| item != &id);
                        } else {
                            view.approval_proxy_ids.push(id.clone());
                        }
                        cx.notify();
                    }))
                    .into_any_element(),
            );
        }

        let days = text_field(&self.approval_days_input, cx);
        let reason = text_field(&self.approval_reason_input, cx);
        let confirm = accent_button(
            "admin-approve-confirm",
            "确认批准",
            self.admin_busy.is_none(),
            cx,
        )
        .on_click(cx.listener(|view, _: &gpui::ClickEvent, _, cx| {
            view.approve_admin_request(cx);
        }));
        let cancel = ghost_button("admin-approve-cancel", "取消", true, cx).on_click(cx.listener(
            |view, _: &gpui::ClickEvent, _, cx| {
                view.approval_request = None;
                cx.notify();
            },
        ));

        div()
            .flex()
            .flex_col()
            .gap_3()
            .p_3()
            .rounded(px(8.0))
            .border_1()
            .border_color(border)
            .bg(fg_muted.opacity(0.04))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .text_xs()
                            .text_color(fg_muted)
                            .child("分配 Proxy 地址（至少选择一个）"),
                    )
                    .children(proxies),
            )
            .child(
                div()
                    .flex()
                    .gap_3()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .w(px(120.0))
                            .child(div().text_xs().text_color(fg_muted).child("有效期（天）"))
                            .child(days),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .flex_1()
                            .child(div().text_xs().text_color(fg_muted).child("批准理由"))
                            .child(reason),
                    ),
            )
            .child(
                div()
                    .flex()
                    .justify_end()
                    .gap_2()
                    .child(cancel)
                    .child(confirm),
            )
            .into_any_element()
    }

    fn rejection_panel(
        &self,
        border: gpui::Hsla,
        fg: gpui::Hsla,
        _fg_muted: gpui::Hsla,
        danger: gpui::Hsla,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let reason = text_field(&self.rejection_reason_input, cx);
        let confirm = danger_button(
            "admin-reject-confirm",
            "确认拒绝",
            self.admin_busy.is_none(),
            cx,
        )
        .on_click(cx.listener(|view, _: &gpui::ClickEvent, _, cx| {
            view.reject_admin_request(cx);
        }));
        let cancel = ghost_button("admin-reject-cancel", "取消", true, cx).on_click(cx.listener(
            |view, _: &gpui::ClickEvent, _, cx| {
                view.rejection_request = None;
                cx.notify();
            },
        ));
        div()
            .flex()
            .flex_col()
            .gap_3()
            .p_3()
            .rounded(px(8.0))
            .border_1()
            .border_color(border)
            .bg(danger.opacity(0.06))
            .child(div().text_xs().text_color(fg).child("拒绝理由（必填）"))
            .child(reason)
            .child(
                div()
                    .flex()
                    .justify_end()
                    .gap_2()
                    .child(cancel)
                    .child(confirm),
            )
            .into_any_element()
    }
}

fn format_request_time(timestamp: i64) -> String {
    if timestamp <= 0 {
        return "时间未知".to_string();
    }
    chrono::DateTime::from_timestamp(timestamp, 0)
        .map(|time| {
            time.with_timezone(&chrono::Local)
                .format("%Y-%m-%d %H:%M:%S")
                .to_string()
        })
        .unwrap_or_else(|| "时间未知".to_string())
}
