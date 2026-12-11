use gpui::{div, prelude::*, px, AnyElement, ClickEvent, Context, SharedString, Svg};
use gpuikit::elements::text_field::text_field;
use gpuikit::theme::{ActiveTheme, Themeable};
use gpuikit::DefaultIcons;

use super::WorkspaceView;
use crate::logic::direct_rule_domains::{
    direct_rule_covers_domain, direct_rules_matching_domains_and_addresses,
    selected_domains_to_new_direct_rules,
};
use crate::logic::formatters::{
    dns_answer_label, dns_record_matches_filter, format_bytes, format_rate, hour_label,
    is_agent_direct_dns_record, is_agent_dns_cache_record, is_agent_or_system_dns_record,
    is_system_dns_record,
};
use crate::logic::overview_layout::{build_overview_cards, OverviewCardView};
use crate::models::AgentConfigSummary;
use desktop_agent_be::telemetry::DnsResolutionRecord;

mod cards;
mod dns;
mod drag;
mod status;

impl WorkspaceView {
    pub(super) fn render_overview(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme();
        let fg = theme.fg();
        let fg_muted = theme.fg_muted();
        let surface = theme.surface();
        let border = theme.border();
        let Some(summary) = self.summary().cloned() else {
            return div()
                .flex_1()
                .p_5()
                .text_color(fg_muted)
                .child("配置未加载")
                .into_any_element();
        };
        let order = self.prefs.read(cx).overview_card_order();
        let cards = build_overview_cards(&order);
        let mut rows: Vec<AnyElement> = Vec::new();
        let mut row: Vec<AnyElement> = Vec::new();
        let mut row_span = 0;
        for card in cards {
            let element = self.overview_card(&card, &summary, surface, border, fg, fg_muted, cx);
            if card.span >= 12 {
                if !row.is_empty() {
                    rows.push(
                        div()
                            .flex()
                            .gap_4()
                            .w_full()
                            .children(row.drain(..).collect::<Vec<_>>())
                            .into_any_element(),
                    );
                    row_span = 0;
                }
                rows.push(element);
                continue;
            }
            row.push(element);
            row_span += card.span;
            if row_span >= 12 {
                rows.push(
                    div()
                        .flex()
                        .gap_4()
                        .w_full()
                        .children(row.drain(..).collect::<Vec<_>>())
                        .into_any_element(),
                );
                row_span = 0;
            }
        }
        if !row.is_empty() {
            rows.push(
                div()
                    .flex()
                    .gap_4()
                    .w_full()
                    .children(row)
                    .into_any_element(),
            );
        }
        div()
            .id("overview-scroll")
            .flex_1()
            .h_full()
            .overflow_y_scroll()
            .p_5()
            .child(div().flex().flex_col().gap_4().w_full().children(rows))
            .into_any_element()
    }
}

fn kv_list(rows: &[(&str, String)], fg: gpui::Hsla, fg_muted: gpui::Hsla) -> AnyElement {
    let children = rows
        .iter()
        .map(|(label, value)| {
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    div()
                        .text_xs()
                        .text_color(fg_muted)
                        .child((*label).to_string()),
                )
                .child(
                    div()
                        .text_xs()
                        .font_weight(gpui::FontWeight::MEDIUM)
                        .text_color(fg)
                        .child(value.clone()),
                )
                .into_any_element()
        })
        .collect::<Vec<_>>();
    div()
        .flex()
        .flex_col()
        .gap_2()
        .children(children)
        .into_any_element()
}

fn empty_hint(icon: Svg, message: &str, color: gpui::Hsla) -> AnyElement {
    div()
        .flex()
        .items_center()
        .justify_center()
        .gap_2()
        .p_4()
        .text_xs()
        .text_color(color)
        .child(icon.size(px(16.0)).text_color(color))
        .child(message.to_string())
        .into_any_element()
}

pub(super) fn active_forwarding_label(summary: &AgentConfigSummary) -> String {
    if summary.tun_enabled {
        "TUN + HTTP / SOCKS5".to_string()
    } else {
        "HTTP / SOCKS5 代理".to_string()
    }
}

pub(super) fn direct_mode_label(mode: &str) -> &'static str {
    match mode {
        "proxy_all" => "全部代理",
        "direct_all" => "全部直连",
        "rule_based" => "按规则分流",
        _ => "按规则分流",
    }
}

fn transport_mode_label(mode: &str) -> &'static str {
    match mode {
        "auto" => "自动：加密 UDP → TCP",
        "udp" => "TCP + 加密 UDP",
        _ => "全 TCP",
    }
}

fn quic_label(summary: &AgentConfigSummary) -> String {
    if summary.tun_quic_policy == "block" {
        "全部阻断".to_string()
    } else {
        match summary.transport_mode.as_str() {
            "auto" => "直连或自动回退代理",
            "udp" => "直连或经加密 UDP 代理",
            _ => "直连或经 TCP 代理",
        }
        .to_string()
    }
}
