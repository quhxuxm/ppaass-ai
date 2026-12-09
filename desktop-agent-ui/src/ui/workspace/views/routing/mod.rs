mod parts;

use self::parts::{direct_mode_label, field_box, panel, pill};

use gpui::{div, prelude::*, px, AnyElement, Context, SharedString};
use gpuikit::elements::text_field::text_field;
use gpuikit::theme::{ActiveTheme, Themeable};
use gpuikit::traits::disableable::Disableable;

use super::super::WorkspaceView;
use crate::logic::direct_rule_presets::{rule_group_key, DIRECT_RULE_PRESETS};
use crate::ui::widgets::{accent_button, badge, ghost_button};

const LOG_LEVELS: [&str; 5] = ["trace", "debug", "info", "warn", "error"];

struct RuleGroup {
    key: &'static str,
    label: &'static str,
    modes: &'static str,
}

const GROUPS: [RuleGroup; 4] = [
    RuleGroup {
        key: "wildcard",
        label: "通配符",
        modes: "HTTP/SOCKS5 · TUN + DNS 缓存",
    },
    RuleGroup {
        key: "network",
        label: "IP / CIDR",
        modes: "TUN · 已解析 IP 目标",
    },
    RuleGroup {
        key: "domain",
        label: "域名",
        modes: "HTTP/SOCKS5 · TUN + DNS 缓存",
    },
    RuleGroup {
        key: "other",
        label: "其他",
        modes: "按规则内容匹配",
    },
];

impl WorkspaceView {
    pub(crate) fn render_routing(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme();
        let surface = theme.surface();
        let border = theme.border();
        let fg = theme.fg();
        let fg_muted = theme.fg_muted();
        let accent = theme.accent();
        let info = theme.info();
        let success = theme.success();
        let locked = self.agent.running;
        let can_threads = self.capabilities().can_edit_runtime_threads;
        let Some(summary) = self.summary().cloned() else {
            return super::empty_state("配置尚未加载", fg_muted).into_any_element();
        };

        let mut blocks: Vec<AnyElement> = Vec::new();

        if can_threads {
            let threads = self
                .config_input("runtime_threads", cx)
                .map(|input| text_field(&input, cx).disabled(locked).into_any_element())
                .unwrap_or_else(|| div().into_any_element());
            let mut levels = Vec::new();
            for level in LOG_LEVELS {
                levels.push(pill(
                    level,
                    level,
                    summary.log_level == level,
                    locked,
                    "log_level",
                    level,
                    accent,
                    surface,
                    border,
                    fg,
                    fg_muted,
                    cx,
                ));
            }
            blocks.push(panel(
                surface,
                border,
                fg,
                fg_muted,
                "运行参数",
                &format!(
                    "{} · {} 线程",
                    summary.log_level, summary.effective_runtime_threads
                ),
                div()
                    .flex()
                    .gap_4()
                    .child(field_box(
                        "日志级别",
                        div()
                            .flex()
                            .flex_wrap()
                            .gap_2()
                            .children(levels)
                            .into_any_element(),
                        fg_muted,
                    ))
                    .child(field_box("线程", threads, fg_muted))
                    .into_any_element(),
            ));
        }

        let mut modes = Vec::new();
        for (value, label) in [
            ("proxy_all", "代理"),
            ("direct_all", "直连"),
            ("rules", "规则"),
        ] {
            modes.push(pill(
                value,
                label,
                summary.direct_mode == value,
                locked,
                "direct_mode",
                value,
                accent,
                surface,
                border,
                fg,
                fg_muted,
                cx,
            ));
        }

        let mut presets = Vec::new();
        for preset in DIRECT_RULE_PRESETS {
            let rules = if preset.rules.iter().all(|rule| {
                summary
                    .direct_rules
                    .iter()
                    .any(|existing| existing.eq_ignore_ascii_case(rule))
            }) {
                None
            } else {
                Some(
                    preset
                        .rules
                        .iter()
                        .map(|rule| rule.to_string())
                        .collect::<Vec<_>>(),
                )
            };
            presets.push(
                ghost_button(
                    SharedString::from(format!("preset-{}", preset.label)),
                    preset.label,
                    !locked,
                    cx,
                )
                .on_click(cx.listener(move |view, _: &gpui::ClickEvent, _, cx| {
                    if let Some(rules) = rules.clone() {
                        view.add_direct_rules(rules, cx);
                    }
                }))
                .into_any_element(),
            );
        }

        let draft_input = text_field(&self.rule_draft_input, cx).disabled(locked);
        let add_button = accent_button("routing-add", "添加", !locked, cx).on_click(cx.listener(
            |view, _: &gpui::ClickEvent, _, cx| {
                view.add_draft_rules(cx);
            },
        ));

        let mut tabs = Vec::new();
        for group in &GROUPS {
            let count = summary
                .direct_rules
                .iter()
                .filter(|rule| rule_group_key(rule) == group.key)
                .count();
            let active = self.rule_group == group.key;
            tabs.push(
                div()
                    .id(SharedString::from(format!("rule-tab-{}", group.key)))
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_3()
                    .py(px(6.0))
                    .rounded(px(8.0))
                    .text_xs()
                    .text_color(if active { fg } else { fg_muted })
                    .bg(if active {
                        accent.opacity(0.16)
                    } else {
                        surface
                    })
                    .when(!active, |this| this.cursor_pointer())
                    .child(group.label)
                    .child(badge(
                        count.to_string(),
                        if active { accent } else { border },
                    ))
                    .on_click(cx.listener(move |view, _: &gpui::ClickEvent, _, cx| {
                        view.rule_group = group.key;
                        cx.notify();
                    }))
                    .into_any_element(),
            );
        }

        let active_group = GROUPS
            .iter()
            .find(|group| group.key == self.rule_group)
            .unwrap_or(&GROUPS[0]);
        let mut rows = Vec::new();
        for (index, rule) in summary.direct_rules.iter().enumerate() {
            if rule_group_key(rule) != active_group.key {
                continue;
            }
            let remove = ghost_button(
                SharedString::from(format!("rule-remove-{index}")),
                "移除",
                !locked,
                cx,
            )
            .on_click(cx.listener(move |view, _: &gpui::ClickEvent, _, cx| {
                view.remove_direct_rule(index, cx);
            }));
            rows.push(
                div()
                    .id(("rule-row", index))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .px_3()
                    .py(px(6.0))
                    .rounded(px(6.0))
                    .bg(surface)
                    .child(
                        div()
                            .text_xs()
                            .font_family("Menlo")
                            .text_color(fg)
                            .child(rule.clone()),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(fg_muted)
                                    .child(active_group.modes),
                            )
                            .child(remove),
                    )
                    .into_any_element(),
            );
        }
        let count_in_group = rows.len();
        if rows.is_empty() {
            rows.push(
                div()
                    .py_4()
                    .text_xs()
                    .text_color(fg_muted)
                    .child(format!("暂无{}规则", active_group.label))
                    .into_any_element(),
            );
        }

        blocks.push(panel(
            surface,
            border,
            fg,
            fg_muted,
            "共享直连策略",
            &format!(
                "{} · {} 条规则",
                direct_mode_label(&summary.direct_mode),
                summary.direct_rules.len()
            ),
            div()
                .flex()
                .flex_col()
                .gap_4()
                .child(field_box(
                    "模式",
                    div().flex().gap_2().children(modes).into_any_element(),
                    fg_muted,
                ))
                .child(
                    div()
                        .flex()
                        .gap_3()
                        .child(badge(
                            format!("规则数量 {} 条", summary.direct_rules.len()),
                            info,
                        ))
                        .child(badge(
                            if summary.tun_enabled {
                                "TUN + HTTP / SOCKS5"
                            } else {
                                "HTTP / SOCKS5 代理"
                            },
                            success,
                        )),
                )
                .child(div().text_xs().text_color(fg_muted).child(
                    "HTTP/SOCKS5 可填域名；TUN 优先填 IP/CIDR；TUN 域名规则需开启代理 DNS。",
                ))
                .into_any_element(),
        ));

        blocks.push(panel(
            surface,
            border,
            fg,
            fg_muted,
            "规则管理",
            &format!(
                "{} 组",
                GROUPS
                    .iter()
                    .filter(|group| summary
                        .direct_rules
                        .iter()
                        .any(|rule| rule_group_key(rule) == group.key))
                    .count()
            ),
            div()
                .flex()
                .flex_col()
                .gap_3()
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_2()
                        .child(div().text_xs().text_color(fg_muted).child("快捷预设"))
                        .child(div().flex().flex_wrap().gap_2().children(presets)),
                )
                .child(
                    div()
                        .flex()
                        .gap_2()
                        .items_center()
                        .child(div().flex_1().child(draft_input))
                        .child(add_button),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_2()
                        .child(div().flex().flex_wrap().gap_2().children(tabs))
                        .child(
                            div()
                                .text_xs()
                                .text_color(fg_muted)
                                .child(format!("{} 条 · {}", count_in_group, active_group.modes)),
                        )
                        .child(
                            div()
                                .id("rules-scroll")
                                .flex()
                                .flex_col()
                                .gap_2()
                                .max_h(px(280.0))
                                .overflow_y_scroll()
                                .children(rows),
                        ),
                )
                .into_any_element(),
        ));

        div()
            .id("routing-scroll")
            .flex()
            .flex_col()
            .gap_4()
            .flex_1()
            .h_full()
            .overflow_y_scroll()
            .p_5()
            .children(blocks)
            .into_any_element()
    }
}
