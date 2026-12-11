use gpui::{div, prelude::*, px, AnyElement, Context};
use gpuikit::elements::text_field::text_field;
use gpuikit::theme::{ActiveTheme, Themeable};

use super::super::WorkspaceView;
use crate::models::AgentProxyEntry;
use crate::ui::widgets::{accent_button, badge, ghost_button};

impl WorkspaceView {
    pub(crate) fn overlay_layer(&mut self, cx: &mut Context<Self>) -> Option<AnyElement> {
        if self.topbar_more_open {
            return Some(self.topbar_more_menu(cx));
        }
        if self.proxy_open {
            return Some(self.proxy_dialog(cx));
        }
        if self.rotate_open {
            return Some(self.rotate_dialog(cx));
        }
        None
    }

    fn proxy_dialog(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme();
        let surface = theme.surface();
        let border = theme.border();
        let fg = theme.fg();
        let fg_muted = theme.fg_muted();
        let accent = theme.accent();
        let success = theme.success();
        let danger = theme.danger();
        let loading = self.proxy_loading;
        let switching = self.proxy_switching;
        let mut entries = self.proxy_selection.entries.clone();
        let selected = self.proxy_selection.selected_proxy_entry_ids.clone();
        entries.sort_by(|left, right| {
            let left_selected = selected.contains(&left.proxy_entry_id);
            let right_selected = selected.contains(&right.proxy_entry_id);
            right_selected
                .cmp(&left_selected)
                .then_with(|| left.label.cmp(&right.label))
        });

        let mut rows = Vec::new();
        for entry in &entries {
            rows.push(
                self.proxy_entry_row(entry, surface, border, fg, fg_muted, accent, success, cx),
            );
        }

        let body: AnyElement = if loading && entries.is_empty() {
            div()
                .flex()
                .items_center()
                .justify_center()
                .h(px(180.0))
                .text_sm()
                .text_color(fg_muted)
                .child("正在同步可用节点")
                .into_any_element()
        } else if entries.is_empty() {
            div()
                .flex()
                .items_center()
                .justify_center()
                .h(px(180.0))
                .text_sm()
                .text_color(fg_muted)
                .child("暂无可用 Proxy Entry")
                .into_any_element()
        } else {
            div()
                .id("proxy-entry-scroll")
                .flex()
                .flex_col()
                .gap_2()
                .max_h(px(400.0))
                .overflow_y_scroll()
                .children(rows)
                .into_any_element()
        };

        let changed = self.proxy_pending.len() != selected.len()
            || self.proxy_pending.iter().any(|id| !selected.contains(id));
        let can_confirm = changed && !self.proxy_pending.is_empty() && !switching;
        let confirm = accent_button("proxy-confirm", "应用节点", can_confirm, cx).on_click(
            cx.listener(|view, _: &gpui::ClickEvent, _, cx| {
                view.confirm_proxy_selection(cx);
            }),
        );
        let cancel = ghost_button("proxy-cancel", "取消", !switching, cx).on_click(cx.listener(
            |view, _: &gpui::ClickEvent, _, cx| {
                view.close_proxy_dialog(cx);
            },
        ));

        dialog_frame(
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
                                .child("选择 Proxy Entry"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(fg_muted)
                                .child("已选节点置顶；可同时选择多个，至少保留一个"),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(if switching {
                            badge("切换中", accent).into_any_element()
                        } else {
                            div().into_any_element()
                        })
                        .child(cancel)
                        .child(confirm),
                ),
            surface,
            border,
            720.0,
        )
        .child(body)
        .child(
            div()
                .min_h(px(20.0))
                .text_xs()
                .text_color(danger)
                .child(self.proxy_error.clone().unwrap_or_default()),
        )
        .into_any_element()
    }

    #[allow(clippy::too_many_arguments)]
    fn proxy_entry_row(
        &mut self,
        entry: &AgentProxyEntry,
        surface: gpui::Hsla,
        border: gpui::Hsla,
        fg: gpui::Hsla,
        fg_muted: gpui::Hsla,
        accent: gpui::Hsla,
        success: gpui::Hsla,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let id = entry.proxy_entry_id.clone();
        let pending = self.proxy_pending.iter().any(|item| item == &id);
        let current = self.proxy_selection.selected_proxy_entry_ids.contains(&id);
        let state_label = match (current, pending) {
            (true, true) => Some(("当前", success)),
            (false, true) => Some(("待启用", accent)),
            (true, false) => Some(("待停用", fg_muted)),
            (false, false) => None,
        };
        let speed = self.proxy_speed.get(&id).cloned();
        let testing = self.proxy_testing.as_deref() == Some(id.as_str());
        let speed_label = if testing {
            "测速中…".to_string()
        } else {
            speed.unwrap_or_else(|| "测速".to_string())
        };
        let speed_id = id.clone();
        let speed_button = ghost_button(
            gpui::SharedString::from(format!("proxy-speed-{id}")),
            speed_label,
            self.proxy_testing.is_none() && !self.proxy_switching,
            cx,
        )
        .on_click(cx.listener(move |view, _: &gpui::ClickEvent, _, cx| {
            view.speed_test_proxy_entry(speed_id.clone(), cx);
        }));
        let toggle_id = id.clone();
        let online = entry.online;
        let description = if entry.description.trim().is_empty() {
            entry.address.clone()
        } else {
            entry.description.clone()
        };

        div()
            .id(gpui::SharedString::from(format!("proxy-entry-{id}")))
            .flex()
            .items_center()
            .gap_3()
            .p_3()
            .rounded(px(10.0))
            .border_1()
            .border_color(if pending { accent } else { border })
            .bg(if pending {
                accent.opacity(0.10)
            } else {
                surface
            })
            .child(
                div()
                    .id(gpui::SharedString::from(format!("proxy-toggle-{id}")))
                    .flex()
                    .items_center()
                    .gap_3()
                    .flex_1()
                    .cursor_pointer()
                    .child(div().size(px(10.0)).rounded_full().bg(match online {
                        Some(true) => success,
                        Some(false) => fg_muted,
                        None => accent.opacity(0.4),
                    }))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(gpui::FontWeight::MEDIUM)
                                    .text_color(fg)
                                    .child(entry.label.clone()),
                            )
                            .child(div().text_xs().text_color(fg_muted).child(description)),
                    )
                    .on_click(cx.listener(move |view, _: &gpui::ClickEvent, _, cx| {
                        view.toggle_proxy_entry(toggle_id.clone(), cx);
                    })),
            )
            .child(speed_button)
            .child(match state_label {
                Some((label, color)) => badge(label, color).into_any_element(),
                None => div().into_any_element(),
            })
            .into_any_element()
    }

    fn rotate_dialog(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme();
        let surface = theme.surface();
        let border = theme.border();
        let fg = theme.fg();
        let fg_muted = theme.fg_muted();
        let busy = self.rotate_busy;
        let is_admin = self
            .account()
            .map(|account| account.role == "admin")
            .unwrap_or(false);

        let password = self.rotate_password_entity.clone().into_any_element();
        let reason = text_field(&self.rotate_reason_input, cx).into_any_element();
        let confirm = accent_button("rotate-confirm", "生成新密钥", !busy, cx).on_click(
            cx.listener(|view, _: &gpui::ClickEvent, _, cx| {
                view.confirm_key_rotation(cx);
            }),
        );
        let cancel = ghost_button("rotate-cancel", "取消", !busy, cx).on_click(cx.listener(
            |view, _: &gpui::ClickEvent, _, cx| {
                view.close_rotate_dialog(cx);
            },
        ));

        dialog_frame(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(
                    div()
                        .text_lg()
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .text_color(fg)
                        .child("生成新密钥"),
                )
                .child(
                    div().text_xs().text_color(fg_muted).child(
                        "验证当前密码后会向 Proxy Registry 申请新密钥，并自动应用到 Agent。",
                    ),
                ),
            surface,
            border,
            500.0,
        )
        .child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(div().text_xs().text_color(fg_muted).child("当前密码"))
                .child(password),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(div().text_xs().text_color(fg_muted).child(if is_admin {
                    "操作原因（管理员必填）"
                } else {
                    "操作原因（可选）"
                }))
                .child(reason),
        )
        .child(
            div()
                .flex()
                .justify_end()
                .gap_2()
                .mt_2()
                .child(cancel)
                .child(confirm),
        )
        .into_any_element()
    }
}

fn dialog_frame(
    header: impl IntoElement,
    surface: gpui::Hsla,
    border: gpui::Hsla,
    width: f32,
) -> gpui::Div {
    div()
        .absolute()
        .top_0()
        .bottom_0()
        .left_0()
        .right_0()
        .flex()
        .items_center()
        .justify_center()
        .bg(gpui::rgba(0x000000a6))
        .child(
            div()
                .flex()
                .flex_col()
                .gap_3()
                .w(px(width))
                .max_h(px(640.0))
                .p_5()
                .rounded(px(14.0))
                .border_1()
                .border_color(border)
                .bg(surface)
                .child(header),
        )
}
