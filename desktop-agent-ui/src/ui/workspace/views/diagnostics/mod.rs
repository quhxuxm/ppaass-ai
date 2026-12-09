mod rows;

use self::rows::{diagnostic_placeholder, diagnostic_row};

use gpui::{div, prelude::*, px, AnyElement, Context};
use gpuikit::theme::{ActiveTheme, Themeable};

use super::super::WorkspaceView;
use crate::logic::formatters::format_timestamp;
use crate::ui::widgets::accent_button;

impl WorkspaceView {
    pub(crate) fn render_diagnostics(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme();
        let surface = theme.surface();
        let border = theme.border();
        let fg = theme.fg();
        let fg_muted = theme.fg_muted();
        let success = theme.success();
        let danger = theme.danger();
        let info = theme.info();
        let warning = theme.warning();

        let summary = self.summary().cloned();
        let diagnostics = self.diagnostics.clone();
        let running = self.diagnostics_running;
        let (passed, total) = diagnostics
            .as_ref()
            .map(|report| {
                let checks = report.results.iter().chain(report.tun_results.iter());
                let total = checks.clone().count();
                let passed = checks.filter(|item| item.success).count();
                (passed, total)
            })
            .unwrap_or((0, 0));
        let tun_label = match diagnostics.as_ref() {
            None => "待测试".to_string(),
            Some(report) if !report.tun_enabled => "未启用".to_string(),
            Some(report) if !report.tun_ready => "未就绪".to_string(),
            Some(report) if report.tun_results.is_empty() => "无测试".to_string(),
            Some(report) => {
                let passed = report
                    .tun_results
                    .iter()
                    .filter(|item| item.success)
                    .count();
                format!("{passed}/{}", report.tun_results.len())
            }
        };
        let reachable_label = match diagnostics.as_ref() {
            None => "待测试".to_string(),
            Some(report) if report.tun_enabled => if report.agent_reachable {
                "代理已通"
            } else {
                "已暂停"
            }
            .to_string(),
            Some(report) => if report.agent_reachable {
                "可访问"
            } else {
                "离线"
            }
            .to_string(),
        };
        let reachable_color = diagnostics
            .as_ref()
            .map(|report| {
                if report.agent_reachable {
                    success
                } else {
                    danger
                }
            })
            .unwrap_or(fg_muted);

        let listen_label = summary
            .as_ref()
            .map(|summary| {
                if summary.tun_enabled {
                    format!("{} · TUN", summary.tun_name)
                } else {
                    summary.listen_addr.clone()
                }
            })
            .unwrap_or_else(|| "—".to_string());
        let tun_enabled = summary
            .as_ref()
            .map(|summary| summary.tun_enabled)
            .unwrap_or(false);

        let run_button = accent_button(
            "diagnostics-run",
            if running { "测试中" } else { "运行测试" },
            !running,
            cx,
        )
        .on_click(cx.listener(|view, _: &gpui::ClickEvent, _, cx| {
            view.run_diagnostics(cx);
        }));

        let metric = |icon: gpui::Svg, label: &str, value: AnyElement| {
            div()
                .flex()
                .flex_col()
                .gap_2()
                .flex_1()
                .p_4()
                .rounded(px(12.0))
                .border_1()
                .border_color(border)
                .bg(surface)
                .child(div().text_color(info).child(icon))
                .child(
                    div()
                        .text_xs()
                        .text_color(fg_muted)
                        .child(label.to_string()),
                )
                .child(value)
        };

        let mut rows: Vec<AnyElement> = Vec::new();
        if running {
            rows.push(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .p_3()
                    .rounded(px(8.0))
                    .bg(surface)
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
                                    .child("后台测试中"),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(fg_muted)
                                    .child("Google / YouTube · HTTP / SOCKS5 / TUN / QUIC"),
                            ),
                    )
                    .child(div().text_xs().text_color(fg_muted).child("等待结果"))
                    .into_any_element(),
            );
        } else if diagnostics.is_none() {
            for (target, protocol) in [("Google", "HTTP / SOCKS5"), ("YouTube", "HTTP / SOCKS5")] {
                rows.push(diagnostic_placeholder(
                    target,
                    protocol,
                    "未测试",
                    fg,
                    fg_muted,
                    surface,
                ));
            }
            rows.push(diagnostic_placeholder(
                "TUN",
                if tun_enabled {
                    "已启用"
                } else {
                    "未启用"
                },
                if tun_enabled { "未测试" } else { "跳过" },
                fg,
                fg_muted,
                surface,
            ));
            rows.push(diagnostic_placeholder(
                "QUIC",
                "UDP/443 Version Negotiation",
                if tun_enabled { "未测试" } else { "跳过" },
                fg,
                fg_muted,
                surface,
            ));
        } else if let Some(report) = diagnostics.as_ref() {
            if !report.tun_enabled {
                rows.push(diagnostic_placeholder(
                    "TUN",
                    "未启用",
                    "跳过",
                    fg,
                    fg_muted,
                    surface,
                ));
            }
            for item in report.results.iter().chain(report.tun_results.iter()) {
                rows.push(diagnostic_row(item, fg, fg_muted, success, danger, surface));
            }
        }

        let generated = diagnostics
            .as_ref()
            .map(|report| format_timestamp(report.generated_at_ms as i128))
            .unwrap_or_else(|| "—".to_string());

        div()
            .flex()
            .flex_col()
            .gap_4()
            .flex_1()
            .h_full()
            .p_5()
            .child(
                div()
                    .flex()
                    .gap_4()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_3()
                            .flex_1()
                            .p_5()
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
                                            .flex_col()
                                            .gap_1()
                                            .child(
                                                div()
                                                    .text_lg()
                                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                                    .text_color(fg)
                                                    .child("链路诊断"),
                                            )
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .text_color(fg_muted)
                                                    .child(listen_label),
                                            ),
                                    )
                                    .child(run_button),
                            )
                            .child(
                                div()
                                    .flex()
                                    .gap_2()
                                    .child(metric(
                                        gpuikit::DefaultIcons::check_circled(),
                                        "本地入口",
                                        div()
                                            .text_sm()
                                            .font_weight(gpui::FontWeight::SEMIBOLD)
                                            .text_color(reachable_color)
                                            .child(reachable_label)
                                            .into_any_element(),
                                    ))
                                    .child(metric(
                                        gpuikit::DefaultIcons::globe(),
                                        "站点",
                                        div()
                                            .text_sm()
                                            .font_weight(gpui::FontWeight::SEMIBOLD)
                                            .text_color(fg)
                                            .child("Google / YouTube")
                                            .into_any_element(),
                                    ))
                                    .child(metric(
                                        gpuikit::DefaultIcons::target(),
                                        "TUN",
                                        div()
                                            .text_sm()
                                            .font_weight(gpui::FontWeight::SEMIBOLD)
                                            .text_color(fg)
                                            .child(tun_label)
                                            .into_any_element(),
                                    ))
                                    .child(metric(
                                        gpuikit::DefaultIcons::check_circled(),
                                        "结果",
                                        div()
                                            .text_sm()
                                            .font_weight(gpui::FontWeight::SEMIBOLD)
                                            .text_color(if total > 0 && passed == total {
                                                success
                                            } else {
                                                warning
                                            })
                                            .child(if diagnostics.is_some() {
                                                format!("{passed}/{total}")
                                            } else {
                                                "—".to_string()
                                            })
                                            .into_any_element(),
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_3()
                            .flex_1()
                            .p_5()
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
                                            .text_lg()
                                            .font_weight(gpui::FontWeight::SEMIBOLD)
                                            .text_color(fg)
                                            .child("链路结果"),
                                    )
                                    .child(div().text_xs().text_color(fg_muted).child(generated)),
                            )
                            .child(
                                div()
                                    .id("diagnostics-scroll")
                                    .flex()
                                    .flex_col()
                                    .gap_2()
                                    .max_h(px(460.0))
                                    .overflow_y_scroll()
                                    .children(rows),
                            ),
                    ),
            )
            .into_any_element()
    }
}
