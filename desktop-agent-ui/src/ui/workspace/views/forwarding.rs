use gpui::{div, prelude::*, px, AnyElement, Context};
use gpuikit::elements::text_field::text_field;
use gpuikit::theme::{ActiveTheme, Themeable};
use gpuikit::traits::disableable::Disableable;

use super::super::WorkspaceView;
use crate::ui::widgets::badge;

impl WorkspaceView {
    pub(crate) fn render_forwarding(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme();
        let surface = theme.surface();
        let border = theme.border();
        let fg = theme.fg();
        let fg_muted = theme.fg_muted();
        let success = theme.success();
        let info = theme.info();
        let accent = theme.accent();
        let warning = theme.warning();
        let locked = self.agent.running;
        let summary = self.summary().cloned();
        let Some(summary) = summary else {
            return super::empty_state("配置尚未加载", fg_muted).into_any_element();
        };

        let field = |title: &str, help: Option<&str>, input: AnyElement| {
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(
                    div()
                        .text_xs()
                        .text_color(fg_muted)
                        .child(title.to_string()),
                )
                .child(input)
                .when_some(help, |this, help| {
                    this.child(div().text_xs().text_color(fg_muted).child(help.to_string()))
                })
        };

        let listen = self
            .config_input("listen_addr", cx)
            .map(|input| text_field(&input, cx).disabled(locked).into_any_element())
            .unwrap_or_else(|| div().into_any_element());
        let tun_name = self
            .config_input("tun_name", cx)
            .map(|input| text_field(&input, cx).disabled(locked).into_any_element())
            .unwrap_or_else(|| div().into_any_element());
        let tun_ipv4 = self
            .config_input("tun_ipv4", cx)
            .map(|input| text_field(&input, cx).disabled(locked).into_any_element())
            .unwrap_or_else(|| div().into_any_element());

        let toggle = |id: &'static str, label: &'static str, on: bool, cx: &mut Context<Self>| {
            let track = if on { success } else { border };
            let knob = if on { surface } else { fg_muted };
            div()
                .id(id)
                .flex()
                .items_center()
                .gap_2()
                .when(!locked, |this| this.cursor_pointer())
                .child(
                    div()
                        .flex()
                        .items_center()
                        .h(px(20.0))
                        .w(px(36.0))
                        .px(px(2.0))
                        .rounded_full()
                        .bg(track)
                        .when(on, |this| this.justify_end())
                        .child(div().h(px(16.0)).w(px(16.0)).rounded_full().bg(knob)),
                )
                .child(div().text_sm().text_color(fg).child(label))
                .on_click(cx.listener(move |view, _: &gpui::ClickEvent, _, cx| {
                    let Some(summary) = view.summary().cloned() else {
                        return;
                    };
                    let next = match id {
                        "toggle-tun-enabled" => !summary.tun_enabled,
                        "toggle-tun-udp" => !summary.tun_proxy_udp,
                        "toggle-tun-dns" => !summary.tun_proxy_dns,
                        _ => return,
                    };
                    let field = match id {
                        "toggle-tun-enabled" => "tun_enabled",
                        "toggle-tun-udp" => "tun_proxy_udp",
                        _ => "tun_proxy_dns",
                    };
                    view.set_field(field, crate::logic::config_toml::FieldInput::Bool(next), cx);
                }))
        };

        let quic_value = summary.tun_quic_policy.clone();
        let quic_select = div()
            .flex()
            .gap_2()
            .child(option_pill(
                "quic-allow",
                "允许",
                quic_value == "allow",
                locked,
                "tun_quic_policy",
                "allow",
                accent,
                surface,
                border,
                fg,
                fg_muted,
                cx,
            ))
            .child(option_pill(
                "quic-block",
                "阻断",
                quic_value != "allow",
                locked,
                "tun_quic_policy",
                "block",
                accent,
                surface,
                border,
                fg,
                fg_muted,
                cx,
            ));

        let config_hint = if locked {
            Some("Agent 运行中，配置只读")
        } else {
            None
        };

        div()
            .flex()
            .flex_col()
            .gap_4()
            .flex_1()
            .h_full()
            .p_5()
            .when_some(config_hint, |this, hint| {
                this.child(
                    div()
                        .p_2()
                        .rounded(px(8.0))
                        .bg(warning.opacity(0.12))
                        .text_xs()
                        .text_color(warning)
                        .child(hint),
                )
            })
            .child(
                section(
                    "HTTP / SOCKS5 代理",
                    &format!("{} · HTTP / SOCKS5", summary.listen_addr),
                    badge("随代理启动", success).into_any_element(),
                    div()
                        .flex()
                        .gap_4()
                        .child(card(surface, border, "代理入口", div().flex().flex_col().gap_3()
                            .child(kv_row("入站协议", "HTTP / SOCKS5", fg, fg_muted))
                            .child(kv_row("监听状态", "随代理启动", fg, fg_muted))
                            .child(field("监听地址", None, listen))))
                        .child(card(surface, border, "代理状态", div().flex().flex_col().gap_2()
                            .child(kv_row("监听", &summary.listen_addr, fg, fg_muted))
                            .child(kv_row("协议", "HTTP / SOCKS5", fg, fg_muted))
                            .child(kv_row("状态", "随代理启动", fg, fg_muted))))
                        .into_any_element(),
                    fg,
                    fg_muted,
                ),
            )
            .child(
                section(
                    "TUN 模式",
                    &format!("{} · {}", summary.tun_name, summary.tun_ipv4),
                    toggle("toggle-tun-enabled", if summary.tun_enabled { "已启用" } else { "未启用" }, summary.tun_enabled, cx).into_any_element(),
                    div()
                        .flex()
                        .gap_4()
                        .child(card(surface, border, "TUN 设备", div().flex().flex_col().gap_3()
                            .child(kv_row("转发方式", "虚拟网卡", fg, fg_muted))
                            .child(kv_row("当前状态", if summary.tun_enabled { "已启用" } else { "未启用" }, fg, fg_muted))
                            .child(field("名称", None, tun_name))
                            .child(field("IPv4 地址", Some("使用不与局域网或 VMware vmnet 重叠的 CIDR；默认 198.18.0.1/15。"), tun_ipv4))))
                        .child(card(surface, border, "TUN 专属策略", div().flex().flex_col().gap_3()
                            .child(toggle("toggle-tun-udp", "代理普通 UDP", summary.tun_proxy_udp, cx))
                            .child(div().text_xs().text_color(fg_muted).child("关闭后普通 UDP 直连；DNS 与 QUIC 单独分流。"))
                            .child(toggle("toggle-tun-dns", "DNS 经 Proxy", summary.tun_proxy_dns, cx))
                            .child(div().text_xs().text_color(fg_muted).child("仅控制传统 DNS（53 端口）。"))
                            .child(field("QUIC（UDP/443）策略", Some("允许：UDP/443 按规则转发；阻断：回退 TCP/TLS。"), quic_select.into_any_element()))))
                        .into_any_element(),
                    fg,
                    fg_muted,
                ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(badge("提示", info))
                    .child(div().text_xs().text_color(fg_muted).child("修改后需保存配置并重启 Agent 生效。")),
            )
            .into_any_element()
    }
}

fn section(
    title: &str,
    subtitle: &str,
    trailing: AnyElement,
    body: AnyElement,
    fg: gpui::Hsla,
    fg_muted: gpui::Hsla,
) -> AnyElement {
    div()
        .flex()
        .flex_col()
        .gap_3()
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
                                .child(title.to_string()),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(fg_muted)
                                .child(subtitle.to_string()),
                        ),
                )
                .child(trailing),
        )
        .child(body)
        .into_any_element()
}

fn card(
    surface: gpui::Hsla,
    border: gpui::Hsla,
    title: &str,
    body: impl IntoElement,
) -> AnyElement {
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
                .text_sm()
                .font_weight(gpui::FontWeight::SEMIBOLD)
                .child(title.to_string()),
        )
        .child(body)
        .into_any_element()
}

fn kv_row(label: &str, value: &str, fg: gpui::Hsla, fg_muted: gpui::Hsla) -> AnyElement {
    div()
        .flex()
        .items_center()
        .justify_between()
        .child(
            div()
                .text_xs()
                .text_color(fg_muted)
                .child(label.to_string()),
        )
        .child(div().text_sm().text_color(fg).child(value.to_string()))
        .into_any_element()
}

#[allow(clippy::too_many_arguments)]
fn option_pill(
    id: &'static str,
    label: &'static str,
    active: bool,
    disabled: bool,
    field: &'static str,
    value: &'static str,
    accent: gpui::Hsla,
    surface: gpui::Hsla,
    border: gpui::Hsla,
    fg: gpui::Hsla,
    fg_muted: gpui::Hsla,
    cx: &mut Context<WorkspaceView>,
) -> AnyElement {
    let color = if active { fg } else { fg_muted };
    div()
        .id(id)
        .flex()
        .items_center()
        .justify_center()
        .h(px(32.0))
        .px_4()
        .rounded(px(8.0))
        .border_1()
        .border_color(if active { accent } else { border })
        .bg(if active {
            accent.opacity(0.18)
        } else {
            surface
        })
        .text_sm()
        .text_color(color)
        .when(disabled, |this| this.opacity(0.55))
        .when(!disabled, |this| this.cursor_pointer())
        .child(label.to_string())
        .on_click(cx.listener(move |view, _: &gpui::ClickEvent, _, cx| {
            if disabled {
                return;
            }
            view.set_field(
                field,
                crate::logic::config_toml::FieldInput::Text(value.to_string()),
                cx,
            );
        }))
        .into_any_element()
}
