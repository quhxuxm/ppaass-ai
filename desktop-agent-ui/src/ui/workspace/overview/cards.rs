use super::*;

impl WorkspaceView {
    pub(super) fn overview_card(
        &mut self,
        card: &OverviewCardView,
        summary: &AgentConfigSummary,
        surface: gpui::Hsla,
        border: gpui::Hsla,
        fg: gpui::Hsla,
        fg_muted: gpui::Hsla,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = cx.theme();
        let accent = theme.accent();
        let success = theme.success();
        let info = theme.info();
        let warning = theme.warning();
        let key = card.key.as_str();
        let title = match key {
            "status" => "运行状态",
            "proxy" => "HTTP / SOCKS5",
            "speed" => "实时网速",
            "traffic" => "今日流量",
            "dns" => "代理 DNS",
            "tun" => "TUN",
            _ => "共享策略",
        };
        let subtitle = if key == "status" {
            self.agent
                .binary_path
                .as_ref()
                .map(|path| crate::logic::formatters::short_path(Some(path)))
                .unwrap_or_else(|| "桌面代理".to_string())
        } else {
            String::new()
        };
        let badge = match key {
            "status" => Some((
                if self.agent.running {
                    "运行中"
                } else {
                    "空闲"
                }
                .to_string(),
                if self.agent.running {
                    success
                } else {
                    fg_muted
                },
            )),
            "proxy" => Some(("随代理启动".to_string(), success)),
            "speed" => Some(("系统".to_string(), info)),
            "traffic" => Some((
                self.traffic
                    .baseline
                    .as_ref()
                    .map(|baseline| baseline.date.clone())
                    .unwrap_or_default(),
                fg_muted,
            )),
            "dns" => Some((
                if summary.tun_proxy_dns {
                    format!("{} 条", self.recent_dns_records().len())
                } else {
                    "系统".to_string()
                },
                if summary.tun_proxy_dns {
                    info
                } else {
                    fg_muted
                },
            )),
            "tun" => Some((
                if summary.tun_enabled {
                    "已启用"
                } else {
                    "未启用"
                }
                .to_string(),
                if summary.tun_enabled {
                    success
                } else {
                    fg_muted
                },
            )),
            _ => Some((direct_mode_label(&summary.direct_mode).to_string(), info)),
        };

        let content: AnyElement = match key {
            "status" => {
                let tiles = [
                    ("当前转发", active_forwarding_label(summary)),
                    ("代理入口", summary.listen_addr.clone()),
                    (
                        "传输策略",
                        transport_mode_label(&summary.transport_mode).to_string(),
                    ),
                    ("压缩", summary.compression_mode.clone()),
                    ("日志", summary.log_level.clone()),
                ];
                let mut grid = Vec::new();
                for (label, value) in tiles {
                    grid.push(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .min_w(px(140.0))
                            .flex_1()
                            .p_2()
                            .rounded(px(8.0))
                            .bg(accent.opacity(0.05))
                            .child(div().text_xs().text_color(fg_muted).child(label))
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(gpui::FontWeight::MEDIUM)
                                    .text_color(fg)
                                    .child(value),
                            )
                            .into_any_element(),
                    );
                }
                div()
                    .flex()
                    .flex_wrap()
                    .gap_2()
                    .children(grid)
                    .into_any_element()
            }
            "proxy" => kv_list(
                &[
                    ("监听", summary.listen_addr.clone()),
                    ("协议", "HTTP / SOCKS5".to_string()),
                    ("凭据", "随账户自动应用".to_string()),
                ],
                fg,
                fg_muted,
            ),
            "speed" => self.speed_card(cx),
            "traffic" => self.traffic_card(cx),
            "dns" => self.dns_card(summary, fg, fg_muted, accent, success, info, warning, cx),
            "tun" => kv_list(
                &[
                    ("设备", summary.tun_name.clone()),
                    ("地址", summary.tun_ipv4.clone()),
                    ("MTU", summary.tun_mtu.to_string()),
                    (
                        "普通 UDP",
                        if summary.tun_proxy_udp {
                            "按规则分流"
                        } else {
                            "Agent 直连"
                        }
                        .to_string(),
                    ),
                    ("QUIC 应用流量", quic_label(summary)),
                    (
                        "DNS",
                        if summary.tun_proxy_dns {
                            "经 Proxy 解析"
                        } else {
                            "系统解析"
                        }
                        .to_string(),
                    ),
                ],
                fg,
                fg_muted,
            ),
            _ => kv_list(
                &[
                    ("服务对象", "代理入口与 TUN 模式".to_string()),
                    ("规则", format!("{} 条", summary.direct_rules.len())),
                ],
                fg,
                fg_muted,
            ),
        };

        let prev_key = card.key.clone();
        let next_key = card.key.clone();
        let mut trailing = div().flex().items_center().gap_2();
        trailing = trailing.child(
            div()
                .flex()
                .items_center()
                .gap_1()
                .child(
                    div()
                        .id(SharedString::from(format!("card-prev-{key}")))
                        .px(px(5.0))
                        .rounded(px(5.0))
                        .text_xs()
                        .text_color(fg_muted)
                        .cursor_pointer()
                        .child("‹")
                        .on_click(cx.listener(move |view, _: &ClickEvent, _, cx| {
                            view.prefs.update(cx, |prefs, cx| {
                                prefs.move_overview_card(&prev_key, -1, cx)
                            });
                        })),
                )
                .child(
                    div()
                        .id(SharedString::from(format!("card-next-{key}")))
                        .px(px(5.0))
                        .rounded(px(5.0))
                        .text_xs()
                        .text_color(fg_muted)
                        .cursor_pointer()
                        .child("›")
                        .on_click(cx.listener(move |view, _: &ClickEvent, _, cx| {
                            view.prefs
                                .update(cx, |prefs, cx| prefs.move_overview_card(&next_key, 1, cx));
                        })),
                ),
        );
        if let Some((label, color)) = badge {
            trailing = trailing.child(crate::ui::widgets::badge(label, color));
        }
        let header = div()
            .flex()
            .items_start()
            .justify_between()
            .gap_2()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .text_sm()
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(fg)
                            .child(title),
                    )
                    .when(!subtitle.is_empty(), |this| {
                        this.child(div().text_xs().text_color(fg_muted).child(subtitle))
                    }),
            )
            .child(trailing);

        div()
            .id(SharedString::from(format!("overview-{key}")))
            .flex()
            .flex_col()
            .gap_3()
            .p_4()
            .rounded(px(12.0))
            .border_1()
            .border_color(border)
            .bg(surface)
            .when(card.span < 12, |this| this.flex_1())
            .child(header)
            .child(content)
            .into_any_element()
    }

    pub(super) fn speed_card(&self, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme();
        let fg = theme.fg();
        let fg_muted = theme.fg_muted();
        let accent = theme.accent();
        let success = theme.success();
        let download = self.traffic.download_bps;
        let upload = self.traffic.upload_bps;
        let max = (256 * 1024u64).max(download).max(upload) as f64 * 1.25;
        let gauge = |label: &str, value: u64, color: gpui::Hsla| {
            let percent = ((value as f64 / max) * 100.0).clamp(0.0, 100.0) as f32;
            div()
                .flex()
                .flex_col()
                .gap_2()
                .flex_1()
                .child(
                    div()
                        .text_2xl()
                        .text_color(fg)
                        .child(format_rate(value as f64)),
                )
                .child(
                    div()
                        .h(px(8.0))
                        .w(px(180.0))
                        .rounded_full()
                        .bg(color.opacity(0.15))
                        .child(
                            div()
                                .h(px(8.0))
                                .w(px(1.8 * percent))
                                .rounded_full()
                                .bg(color),
                        ),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(fg_muted)
                        .child(label.to_string()),
                )
        };
        div()
            .flex()
            .gap_4()
            .child(gauge("下载", download, accent))
            .child(gauge("上传", upload, success))
            .into_any_element()
    }

    pub(super) fn traffic_card(&self, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme();
        let fg_muted = theme.fg_muted();
        let accent = theme.accent();
        let success = theme.success();
        let buckets = &self.traffic.hourly.buckets;
        let max = buckets
            .iter()
            .map(|bucket| bucket.download_bytes.max(bucket.upload_bytes))
            .max()
            .unwrap_or(0)
            .max(1) as f64;
        let mut bars = Vec::new();
        for bucket in buckets {
            let download = ((bucket.download_bytes as f64 / max) * 100.0) as f32;
            let upload = ((bucket.upload_bytes as f64 / max) * 100.0) as f32;
            bars.push(
                div()
                    .flex()
                    .flex_1()
                    .items_end()
                    .gap(px(1.0))
                    .h_full()
                    .child(
                        div()
                            .flex_1()
                            .h(px(1.2 * download.max(1.0)))
                            .bg(accent.opacity(0.8))
                            .rounded_t(px(2.0)),
                    )
                    .child(
                        div()
                            .flex_1()
                            .h(px(1.2 * upload.max(1.0)))
                            .bg(success.opacity(0.8))
                            .rounded_t(px(2.0)),
                    )
                    .into_any_element(),
            );
        }
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(crate::ui::widgets::badge(
                        format!(
                            "下载 {}",
                            format_bytes(self.traffic.day_download_bytes as f64)
                        ),
                        accent,
                    ))
                    .child(crate::ui::widgets::badge(
                        format!(
                            "上传 {}",
                            format_bytes(self.traffic.day_upload_bytes as f64)
                        ),
                        success,
                    )),
            )
            .child(div().flex().items_end().gap_1().h(px(120.0)).children(bars))
            .child(
                div()
                    .flex()
                    .justify_between()
                    .text_color(fg_muted)
                    .text_xs()
                    .children(
                        [0u32, 6, 12, 18, 23]
                            .into_iter()
                            .map(|hour| div().child(hour_label(hour)))
                            .collect::<Vec<_>>(),
                    ),
            )
            .into_any_element()
    }
}
