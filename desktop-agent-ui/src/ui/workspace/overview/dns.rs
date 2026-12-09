use super::*;

impl WorkspaceView {
    pub(super) fn recent_dns_records(&self) -> Vec<DnsResolutionRecord> {
        let mut records = self
            .dns_records
            .iter()
            .filter(|record| is_agent_or_system_dns_record(record))
            .cloned()
            .collect::<Vec<_>>();
        records.sort_by(|left, right| right.timestamp_ms.cmp(&left.timestamp_ms));
        records.truncate(80);
        records
    }

    pub(super) fn dns_card(
        &mut self,
        summary: &AgentConfigSummary,
        fg: gpui::Hsla,
        fg_muted: gpui::Hsla,
        accent: gpui::Hsla,
        success: gpui::Hsla,
        info: gpui::Hsla,
        warning: gpui::Hsla,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        if !summary.tun_proxy_dns {
            return empty_hint(DefaultIcons::info_circled(), "代理 DNS 未启用", fg_muted);
        }
        let displayed = self.recent_dns_records();
        if displayed.is_empty() {
            return empty_hint(DefaultIcons::globe(), "等待经过代理的 DNS 请求", fg_muted);
        }
        let filter = self.dns_filter.read(cx).content().trim().to_string();

        let filtered: Vec<(DnsResolutionRecord, bool)> = displayed
            .into_iter()
            .map(|record| {
                let direct = summary
                    .direct_rules
                    .iter()
                    .any(|rule| direct_rule_covers_domain(rule, &dns_domain(&record)));
                (record, direct)
            })
            .filter(|(record, direct)| {
                let extra = if *direct {
                    vec!["已直连 direct".to_string()]
                } else {
                    Vec::new()
                };
                dns_record_matches_filter(record, &filter, &extra)
            })
            .collect();

        let mut selectable: Vec<String> = Vec::new();
        for (record, _) in &filtered {
            let domain = dns_domain(record);
            let key = domain.to_lowercase();
            if !domain.is_empty()
                && !selectable
                    .iter()
                    .any(|item| item.eq_ignore_ascii_case(&key))
            {
                selectable.push(domain);
            }
        }
        let selected_records: Vec<&DnsResolutionRecord> = filtered
            .iter()
            .filter(|(record, _)| {
                self.dns_selected
                    .iter()
                    .any(|domain| domain.eq_ignore_ascii_case(&dns_domain(record)))
            })
            .map(|(record, _)| record)
            .collect();
        let addresses: Vec<String> = selected_records
            .iter()
            .flat_map(|record| record.answers.iter().cloned())
            .collect();
        let add_rules = selected_domains_to_new_direct_rules(
            &self.dns_selected,
            &addresses,
            &summary.direct_rules,
        );
        let remove_rules = direct_rules_matching_domains_and_addresses(
            &summary.direct_rules,
            &self.dns_selected,
            &addresses,
        );
        let all_selected = !selectable.is_empty()
            && selectable.iter().all(|domain| {
                self.dns_selected
                    .iter()
                    .any(|item| item.eq_ignore_ascii_case(domain))
            });
        let running = self.agent.running;
        let select_all_label = if filter.is_empty() {
            if all_selected {
                "清空"
            } else {
                "全选"
            }
        } else if all_selected {
            "取消结果"
        } else {
            "全选结果"
        };

        let mut rows = Vec::new();
        for (record, direct) in filtered {
            let domain = dns_domain(&record);
            let selected = self
                .dns_selected
                .iter()
                .any(|item| item.eq_ignore_ascii_case(&domain));
            let mut tags = Vec::new();
            if direct {
                tags.push(crate::ui::widgets::badge("已直连", info));
            }
            if is_agent_dns_cache_record(&record) {
                tags.push(crate::ui::widgets::badge("缓存命中", success));
            }
            if is_agent_direct_dns_record(&record) {
                tags.push(crate::ui::widgets::badge("直连解析", info));
            }
            if is_system_dns_record(&record) {
                tags.push(crate::ui::widgets::badge("系统 DNS", warning));
            }
            tags.push(crate::ui::widgets::badge(
                record.record_type.clone(),
                fg_muted,
            ));
            let status_color = if record.status == "NOERROR" {
                success
            } else {
                warning
            };
            rows.push(
                div()
                    .id(SharedString::from(format!(
                        "dns-{}-{}-{}",
                        record.timestamp_ms, record.client, record.query
                    )))
                    .flex()
                    .items_center()
                    .gap_3()
                    .p_2()
                    .rounded(px(8.0))
                    .cursor_pointer()
                    .when(selected, |this| this.bg(accent.opacity(0.12)))
                    .when(direct, |this| this.border_l_2().border_color(info))
                    .hover(|style| style.bg(accent.opacity(0.06)))
                    .child(
                        div()
                            .size(px(14.0))
                            .flex_none()
                            .rounded(px(4.0))
                            .border_1()
                            .border_color(if selected { accent } else { fg_muted })
                            .when(selected, |this| this.bg(accent)),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .flex_1()
                            .min_w(px(0.0))
                            .child(div().text_sm().text_color(fg).child(record.query.clone()))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(fg_muted)
                                    .child(dns_answer_label(&record)),
                            ),
                    )
                    .child(div().flex().gap_1().flex_wrap().children(tags))
                    .child(div().text_xs().text_color(status_color).child(format!(
                        "{} · {} ms",
                        dns_status_label(&record.status),
                        record.duration_ms.max(1)
                    )))
                    .on_click(cx.listener(move |view, _: &ClickEvent, _, cx| {
                        toggle_dns_domain(&mut view.dns_selected, &domain);
                        cx.notify();
                    }))
                    .into_any_element(),
            );
        }

        let _filter_query_empty = filter.is_empty();
        let toggle_btn = crate::ui::widgets::ghost_button(
            "dns-select-all",
            select_all_label,
            !selectable.is_empty(),
            cx,
        )
        .on_click(cx.listener(move |view, _: &ClickEvent, _, cx| {
            let domains = selectable.clone();
            let all = domains.iter().all(|domain| {
                view.dns_selected
                    .iter()
                    .any(|item| item.eq_ignore_ascii_case(domain))
            });
            if all {
                view.dns_selected.retain(|item| {
                    !domains
                        .iter()
                        .any(|domain| domain.eq_ignore_ascii_case(item))
                });
            } else {
                for domain in domains {
                    if !view
                        .dns_selected
                        .iter()
                        .any(|item| item.eq_ignore_ascii_case(&domain))
                    {
                        view.dns_selected.push(domain);
                    }
                }
            }
            cx.notify();
        }));

        let add_enabled = !add_rules.is_empty();
        let add_label = if running { "添加并重启" } else { "添加" };
        let add_btn = crate::ui::widgets::ghost_button("dns-add-rules", add_label, add_enabled, cx)
            .when(add_enabled, |this| {
                let rules = add_rules.clone();
                this.on_click(cx.listener(move |view, _: &ClickEvent, _, cx| {
                    view.dns_selected.clear();
                    if view.agent.running {
                        view.add_direct_rules_and_restart(rules.clone(), cx);
                    } else {
                        view.add_direct_rules(rules.clone(), cx);
                    }
                    cx.notify();
                }))
            });
        let remove_enabled = !remove_rules.is_empty();
        let remove_label = if running { "移出并重启" } else { "移出" };
        let remove_btn =
            crate::ui::widgets::danger_button("dns-remove-rules", remove_label, remove_enabled, cx)
                .when(remove_enabled, |this| {
                    let rules = remove_rules.clone();
                    this.on_click(cx.listener(move |view, _: &ClickEvent, _, cx| {
                        view.dns_selected.clear();
                        if view.agent.running {
                            view.remove_direct_rules_and_restart(rules.clone(), cx);
                        } else {
                            let Some(config) = view.config.clone() else {
                                return;
                            };
                            let keys: Vec<String> =
                                rules.iter().map(|rule| rule.to_lowercase()).collect();
                            let next = crate::logic::direct_rules::normalize_rules(
                                &config.summary.direct_rules,
                            )
                            .into_iter()
                            .filter(|rule| !keys.contains(&rule.to_lowercase()))
                            .collect();
                            view.remove_rules_without_restart(next, cx);
                        }
                        cx.notify();
                    }))
                });

        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div().flex_1().child(
                            text_field(&self.dns_filter, cx)
                                .placeholder("过滤域名、IP、客户端或状态")
                                .full_width(true),
                        ),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(fg_muted)
                            .child(format!("显示 {} 条", rows.len())),
                    )
                    .child(toggle_btn)
                    .child(add_btn)
                    .child(remove_btn),
            )
            .child(
                div()
                    .id("dns-record-scroll")
                    .flex()
                    .flex_col()
                    .gap_1()
                    .max_h(px(260.0))
                    .overflow_y_scroll()
                    .children(rows),
            )
            .into_any_element()
    }
}

fn dns_domain(record: &DnsResolutionRecord) -> String {
    record.query.trim().trim_end_matches('.').to_string()
}

fn toggle_dns_domain(selected: &mut Vec<String>, domain: &str) {
    if domain.is_empty() {
        return;
    }
    if let Some(index) = selected
        .iter()
        .position(|item| item.eq_ignore_ascii_case(domain))
    {
        selected.remove(index);
    } else {
        selected.push(domain.to_string());
    }
}

fn dns_status_label(status: &str) -> &str {
    match status {
        "NOERROR" => "成功",
        "NXDOMAIN" => "不存在",
        "TIMEOUT" => "超时",
        _ => status,
    }
}
