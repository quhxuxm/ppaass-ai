mod helpers;
mod metrics;
mod table;

use gpui::{div, prelude::*, px, AnyElement, Context};
use gpuikit::elements::text_field::text_field;
use gpuikit::theme::{ActiveTheme, Themeable};
use gpuikit::traits::disableable::Disableable;

use self::helpers::{capture_file_label, filter_packets, protocol_options};
use self::metrics::capture_metrics;
use self::table::capture_table;
use super::super::WorkspaceView;
use crate::ui::widgets::{accent_button, badge, danger_button, ghost_button};

impl WorkspaceView {
    pub(crate) fn render_capture(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme();
        let surface = theme.surface();
        let border = theme.border();
        let fg = theme.fg();
        let fg_muted = theme.fg_muted();
        let accent = theme.accent();
        let success = theme.success();
        let warning = theme.warning();
        let locked = self.agent.running;
        let running = self.agent.running;
        let enabled = self.capture.enabled;
        let busy = self.busy;

        let file_input = self
            .config_input("tun_packet_capture_file", cx)
            .map(|input| text_field(&input, cx).disabled(locked).into_any_element())
            .unwrap_or_else(|| div().into_any_element());

        let toggle_label = if enabled {
            "关闭抓包"
        } else {
            "开启抓包"
        };
        let toggle = if enabled {
            danger_button("capture-toggle", toggle_label, !busy && running, cx)
        } else {
            accent_button("capture-toggle", toggle_label, !busy && running, cx)
        }
        .on_click(cx.listener(|view, _: &gpui::ClickEvent, _, cx| {
            let next = !view.capture.enabled;
            view.toggle_capture(next, cx);
        }));
        let clear = danger_button("capture-clear", "清空", !busy, cx).on_click(cx.listener(
            |view, _: &gpui::ClickEvent, _, cx| {
                view.clear_capture(cx);
            },
        ));
        let refresh = ghost_button("capture-refresh", "刷新", !self.capture_loading, cx).on_click(
            cx.listener(|view, _: &gpui::ClickEvent, _, cx| {
                view.refresh_capture(cx);
            }),
        );

        let status = if self.capture.available {
            if enabled {
                ("抓包中", success)
            } else {
                ("已关闭", fg_muted)
            }
        } else {
            ("不可用", warning)
        };

        let report = self.capture_report.clone();
        let query = self.capture_query.read(cx).content().trim().to_lowercase();
        let min_kb = self
            .capture_min_input
            .read(cx)
            .content()
            .trim()
            .parse::<f64>()
            .unwrap_or(0.0)
            .max(0.0);
        let direction = self.capture_direction;
        let protocol = self.capture_protocol.clone();
        let protocols = protocol_options(report.as_ref());
        let packets = filter_packets(report.as_ref(), &query, min_kb, direction, &protocol);
        let file_label = capture_file_label(self.capture.file.as_deref());

        let mut direction_pills = Vec::new();
        for (value, label) in [("all", "全部"), ("upload", "上传"), ("download", "下载")] {
            let active = direction == value;
            direction_pills.push(
                div()
                    .id(value)
                    .px_3()
                    .py(px(4.0))
                    .rounded(px(7.0))
                    .text_xs()
                    .border_1()
                    .border_color(if active { accent } else { border })
                    .bg(if active {
                        accent.opacity(0.16)
                    } else {
                        surface
                    })
                    .text_color(if active { fg } else { fg_muted })
                    .cursor_pointer()
                    .child(label)
                    .on_click(cx.listener(move |view, _: &gpui::ClickEvent, _, cx| {
                        view.capture_direction = value;
                        view.capture_selected = None;
                        cx.notify();
                    }))
                    .into_any_element(),
            );
        }
        let mut protocol_pills = Vec::new();
        let all_active = protocol == "all";
        protocol_pills.push(
            div()
                .id("protocol-all")
                .px_3()
                .py(px(4.0))
                .rounded(px(7.0))
                .text_xs()
                .border_1()
                .border_color(if all_active { accent } else { border })
                .bg(if all_active {
                    accent.opacity(0.16)
                } else {
                    surface
                })
                .text_color(if all_active { fg } else { fg_muted })
                .cursor_pointer()
                .child("全部协议")
                .on_click(cx.listener(|view, _: &gpui::ClickEvent, _, cx| {
                    view.capture_protocol = "all".into();
                    view.capture_selected = None;
                    cx.notify();
                }))
                .into_any_element(),
        );
        for name in protocols {
            let active = protocol == name;
            let value = name.clone();
            protocol_pills.push(
                div()
                    .id(name.clone())
                    .px_3()
                    .py(px(4.0))
                    .rounded(px(7.0))
                    .text_xs()
                    .border_1()
                    .border_color(if active { accent } else { border })
                    .bg(if active {
                        accent.opacity(0.16)
                    } else {
                        surface
                    })
                    .text_color(if active { fg } else { fg_muted })
                    .cursor_pointer()
                    .child(name)
                    .on_click(cx.listener(move |view, _: &gpui::ClickEvent, _, cx| {
                        view.capture_protocol = value.clone();
                        view.capture_selected = None;
                        cx.notify();
                    }))
                    .into_any_element(),
            );
        }

        let reset = ghost_button("capture-reset", "重置筛选", true, cx).on_click(cx.listener(
            |view, _: &gpui::ClickEvent, _, cx| {
                view.capture_query
                    .update(cx, |input, cx| input.set_content_silent("", cx));
                view.capture_min_input
                    .update(cx, |input, cx| input.set_content_silent("", cx));
                view.capture_direction = "all";
                view.capture_protocol = "all".into();
                view.capture_selected = None;
                cx.notify();
            },
        ));

        div()
            .id("capture-scroll")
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
                                    .child("明文抓包"),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(fg_muted)
                                    .child(format!("{} · {}", status.0, file_label)),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(badge(status.0, status.1))
                            .child(toggle)
                            .child(clear)
                            .child(refresh),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .p_4()
                    .rounded(px(12.0))
                    .border_1()
                    .border_color(border)
                    .bg(surface)
                    .child(div().text_xs().text_color(fg_muted).child("PCAP 输出文件"))
                    .child(file_input)
                    .child(
                        div()
                            .text_xs()
                            .text_color(fg_muted)
                            .child("保存抓包数据的磁盘路径；开关与清空立即生效，无需重启 Agent。"),
                    ),
            )
            .child(capture_metrics(
                report.as_ref(),
                surface,
                border,
                fg,
                fg_muted,
            ))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .flex_1()
                    .min_h(px(0.0))
                    .p_4()
                    .rounded(px(12.0))
                    .border_1()
                    .border_color(border)
                    .bg(surface)
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .flex_1()
                                    .child(text_field(&self.capture_query, cx).into_any_element()),
                            )
                            .child(
                                div().w(px(100.0)).child(
                                    text_field(&self.capture_min_input, cx).into_any_element(),
                                ),
                            )
                            .child(reset),
                    )
                    .child(div().flex().flex_wrap().gap_2().children(direction_pills))
                    .child(div().flex().flex_wrap().gap_2().children(protocol_pills))
                    .child(capture_table(
                        &packets,
                        self.capture_selected,
                        (surface, border, fg, fg_muted, accent),
                        cx,
                    )),
            )
            .into_any_element()
    }
}
