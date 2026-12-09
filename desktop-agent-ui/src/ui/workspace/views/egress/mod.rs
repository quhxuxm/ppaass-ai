mod parts;

use self::parts::{field_box, field_pair, panel, pill};

use gpui::{div, prelude::*, AnyElement, Context};
use gpuikit::elements::text_field::text_field;
use gpuikit::theme::{ActiveTheme, Themeable};
use gpuikit::traits::disableable::Disableable;

use super::super::WorkspaceView;
use crate::ui::widgets::badge;

const TRANSPORT_MODES: [(&str, &str); 3] =
    [("auto", "自动模式"), ("udp", "原生 UDP"), ("tcp", "全 TCP")];

const COMPRESSIONS: [&str; 4] = ["none", "lz4", "gzip", "zstd"];

impl WorkspaceView {
    pub(crate) fn render_egress(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme();
        let surface = theme.surface();
        let border = theme.border();
        let fg = theme.fg();
        let fg_muted = theme.fg_muted();
        let accent = theme.accent();
        let info = theme.info();
        let success = theme.success();
        let locked = self.agent.running || !self.capabilities().can_edit_egress;
        let Some(summary) = self.summary().cloned() else {
            return super::empty_state("配置尚未加载", fg_muted).into_any_element();
        };

        let mut blocks: Vec<AnyElement> = Vec::new();

        let mut transports = Vec::new();
        for (value, label) in TRANSPORT_MODES {
            transports.push(pill(
                value,
                label,
                summary.transport_mode == value,
                locked,
                "transport_mode",
                value,
                accent,
                surface,
                border,
                fg,
                fg_muted,
                cx,
            ));
        }
        let mut compressions = Vec::new();
        for value in COMPRESSIONS {
            compressions.push(pill(
                value,
                value,
                summary.compression_mode == value,
                locked,
                "compression_mode",
                value,
                accent,
                surface,
                border,
                fg,
                fg_muted,
                cx,
            ));
        }
        let timeout = self.text_input("connect_timeout_secs", locked, cx);

        blocks.push(panel(
            surface,
            border,
            fg,
            fg_muted,
            "传输策略",
            "TCP 始终走 TCP",
            badge("TCP 始终走 TCP", info).into_any_element(),
            div()
                .flex()
                .flex_col()
                .gap_4()
                .child(field_box(
                    "UDP 代理通道",
                    div()
                        .flex()
                        .flex_wrap()
                        .gap_2()
                        .children(transports)
                        .into_any_element(),
                    Some("自动：原生 UDP 超时后仅该 session 转 TCP/Yamux；TCP 始终走 TCP。"),
                    fg_muted,
                ))
                .child(field_pair(
                    field_box("控制连接超时", timeout, Some("单位：秒"), fg_muted),
                    field_box(
                        "消息压缩",
                        div()
                            .flex()
                            .flex_wrap()
                            .gap_2()
                            .children(compressions)
                            .into_any_element(),
                        None,
                        fg_muted,
                    ),
                ))
                .into_any_element(),
        ));

        if summary.transport_mode == "tcp" {
            blocks.push(panel(
                surface,
                border,
                fg,
                fg_muted,
                "TCP 数据",
                "两种模式均使用 TCP",
                badge("HTTP / SOCKS5 / TUN TCP", success).into_any_element(),
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(div().text_sm().text_color(fg).child("TCP 转发"))
                    .child(
                        div()
                            .text_xs()
                            .text_color(fg_muted)
                            .child("TCP 目标始终使用独立 TCP 连接。"),
                    )
                    .into_any_element(),
            ));
        }

        if summary.transport_mode != "tcp" {
            let udp_pool = self.text_input("udp_session_pool_size", locked, cx);
            blocks.push(panel(
                surface,
                border,
                fg,
                fg_muted,
                "UDP 数据 · 原生加密 UDP",
                if summary.transport_mode == "auto" {
                    "自动模式首选"
                } else {
                    "UDP 模式"
                },
                badge(
                    if summary.transport_mode == "auto" {
                        "自动模式首选"
                    } else {
                        "UDP 模式"
                    },
                    success,
                )
                .into_any_element(),
                div()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(div().text_sm().text_color(fg).child("加密 UDP 会话池"))
                            .child(
                                div()
                                    .text_sm()
                                    .text_color(fg)
                                    .child(format!("{} 条", summary.udp_session_pool_size)),
                            ),
                    )
                    .child(field_box(
                        "UDP 会话数",
                        udp_pool,
                        Some("已认证 UDP 会话数，范围 1–8，默认 4。"),
                        fg_muted,
                    ))
                    .child(
                        div()
                            .text_xs()
                            .text_color(fg_muted)
                            .child("RSA 认证，UDP 数据使用 AES-256-GCM；不重传、不保序。"),
                    )
                    .into_any_element(),
            ));
        }

        if summary.transport_mode != "udp" {
            let sessions = self.text_input("udp_yamux_sessions", locked, cx);
            let streams = self.text_input("udp_yamux_max_streams_per_session", locked, cx);
            let open_timeout = self.text_input("udp_yamux_open_stream_timeout_secs", locked, cx);
            let keepalive = self.text_input("udp_yamux_keepalive_interval_secs", locked, cx);
            let write_timeout =
                self.text_input("udp_yamux_connection_write_timeout_secs", locked, cx);
            let window = self.text_input("udp_yamux_stream_window_size_kb", locked, cx);
            blocks.push(panel(
                surface,
                border,
                fg,
                fg_muted,
                "UDP 数据 · TCP/Yamux",
                if summary.transport_mode == "auto" {
                    "自动回退通道"
                } else {
                    "全 TCP 模式"
                },
                badge(
                    if summary.transport_mode == "auto" {
                        "自动回退通道"
                    } else {
                        "全 TCP 模式"
                    },
                    info,
                )
                .into_any_element(),
                div()
                    .flex()
                    .flex_col()
                    .gap_4()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(div().text_sm().text_color(fg).child("UDP Yamux"))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(fg_muted)
                                    .child(format!("{} max sessions", summary.udp_yamux_sessions)),
                            ),
                    )
                    .child(field_pair(
                        field_box("外层连接", sessions, Some("Yamux 外层连接上限。"), fg_muted),
                        field_box(
                            "并发子流",
                            streams,
                            Some("单连接最大 UDP 子流数。"),
                            fg_muted,
                        ),
                    ))
                    .child(field_pair(
                        field_box(
                            "打开子流超时",
                            open_timeout,
                            Some("申请 Yamux 子流的超时。"),
                            fg_muted,
                        ),
                        field_box(
                            "Keepalive",
                            keepalive,
                            Some("Yamux 保活间隔；0 为关闭。"),
                            fg_muted,
                        ),
                    ))
                    .child(field_pair(
                        field_box("写超时", write_timeout, Some("Yamux 写入超时。"), fg_muted),
                        field_box(
                            "流控窗口",
                            window,
                            Some("单个 UDP 子流缓冲窗口。"),
                            fg_muted,
                        ),
                    ))
                    .into_any_element(),
            ));
        }

        div()
            .id("egress-scroll")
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

    fn text_input(&self, field: &'static str, disabled: bool, cx: &gpui::App) -> AnyElement {
        self.config_input(field, cx)
            .map(|input| text_field(&input, cx).disabled(disabled).into_any_element())
            .unwrap_or_else(|| div().into_any_element())
    }
}
