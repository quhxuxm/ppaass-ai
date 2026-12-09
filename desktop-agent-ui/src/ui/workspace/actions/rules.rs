use super::*;

impl WorkspaceView {
    pub(crate) fn add_direct_rules(&mut self, rules: Vec<String>, cx: &mut Context<Self>) {
        let Some(config) = self.config.clone() else {
            return;
        };
        if !self.ensure_config_editable(true, cx) {
            return;
        }
        let next = normalize_rules(
            &config
                .summary
                .direct_rules
                .iter()
                .cloned()
                .chain(rules)
                .collect::<Vec<_>>(),
        );
        self.update_direct_rules(next, false, cx);
        self.rule_draft.clear();
        self.rule_draft_input
            .update(cx, |input, cx| input.set_content_silent("", cx));
        self.show_toast(ToastKind::Success, "规则已更新", cx);
    }

    pub(crate) fn add_draft_rules(&mut self, cx: &mut Context<Self>) {
        let rules = parse_rule_input(&self.rule_draft);
        self.add_direct_rules(rules, cx);
    }

    pub(crate) fn remove_direct_rule(&mut self, index: usize, cx: &mut Context<Self>) {
        let Some(config) = self.config.clone() else {
            return;
        };
        if !self.ensure_config_editable(true, cx) {
            return;
        }
        let rules = normalize_rules(&config.summary.direct_rules);
        let next = rules
            .into_iter()
            .enumerate()
            .filter(|(current, _)| *current != index)
            .map(|(_, rule)| rule)
            .collect();
        self.update_direct_rules(next, false, cx);
    }

    pub(crate) fn add_direct_rules_and_restart(
        &mut self,
        rules: Vec<String>,
        cx: &mut Context<Self>,
    ) {
        let Some(config) = self.config.clone() else {
            return;
        };
        let next = normalize_rules(
            &config
                .summary
                .direct_rules
                .iter()
                .cloned()
                .chain(rules)
                .collect::<Vec<_>>(),
        );
        self.apply_rules_and_restart(
            next,
            (
                "所选 DNS 没有可添加的直连规则",
                "直连规则已添加并保存",
                "直连规则已添加，Agent 已重启",
            ),
            cx,
        );
    }

    pub(crate) fn remove_direct_rules_and_restart(
        &mut self,
        rules: Vec<String>,
        cx: &mut Context<Self>,
    ) {
        let Some(config) = self.config.clone() else {
            return;
        };
        let remove_keys: Vec<String> = normalize_rules(&rules)
            .into_iter()
            .map(|rule| rule.to_lowercase())
            .collect();
        let next = normalize_rules(&config.summary.direct_rules)
            .into_iter()
            .filter(|rule| !remove_keys.contains(&rule.to_lowercase()))
            .collect();
        self.apply_rules_and_restart(
            next,
            (
                "所选 DNS 没有可移出的直连规则",
                "直连规则已移出并保存",
                "直连规则已移出，Agent 已重启",
            ),
            cx,
        );
    }

    pub(crate) fn remove_rules_without_restart(
        &mut self,
        rules: Vec<String>,
        cx: &mut Context<Self>,
    ) {
        self.update_direct_rules(rules, false, cx);
        self.show_toast(ToastKind::Success, "规则已更新", cx);
    }

    pub(crate) fn update_direct_rules(
        &mut self,
        rules: Vec<String>,
        allow_while_running: bool,
        cx: &mut Context<Self>,
    ) {
        if self.config.is_none()
            || (!allow_while_running && !self.ensure_config_editable(false, cx))
        {
            return;
        }
        let normalized = normalize_rules(&rules);
        let can_view_raw = self.capabilities().can_view_raw_config;
        let Some(config) = self.config.as_mut() else {
            return;
        };
        config.summary.direct_rules = normalized.clone();
        if can_view_raw {
            let value = crate::logic::config_toml::ConfigFieldValue::Rules(normalized);
            if let Some(raw) =
                crate::logic::config_toml::apply_field_to_toml(&config.raw, "direct_rules", &value)
            {
                config.raw = raw;
            }
        }
        self.diagnostics = None;
        self.dirty = true;
        cx.notify();
    }

    pub(crate) fn apply_rules_and_restart(
        &mut self,
        next_rules: Vec<String>,
        messages: (&'static str, &'static str, &'static str),
        cx: &mut Context<Self>,
    ) {
        let Some(config) = self.config.clone() else {
            return;
        };
        if self.busy {
            self.show_toast(ToastKind::Info, "正在处理其他操作", cx);
            return;
        }
        let current = normalize_rules(&config.summary.direct_rules);
        let next = normalize_rules(&next_rules);
        if current.len() == next.len()
            && current
                .iter()
                .zip(next.iter())
                .all(|(left, right)| left.eq_ignore_ascii_case(right))
        {
            self.show_toast(ToastKind::Info, messages.0, cx);
            return;
        }
        self.update_direct_rules(next.clone(), true, cx);
        let Some(updated) = self.config.clone() else {
            return;
        };
        let services = self.services.clone();
        let runtime = self.runtime.clone();
        let can_view_raw = self.capabilities().can_view_raw_config;
        let was_running = self.agent.running;
        self.busy = true;
        cx.notify();
        cx.spawn(
            async move |this: WeakEntity<WorkspaceView>, cx: &mut AsyncApp| {
                let timer = cx
                    .background_executor()
                    .timer(std::time::Duration::from_millis(1800));
                let result = apply_rules_sequence(
                    services,
                    runtime.clone(),
                    updated,
                    can_view_raw,
                    was_running,
                    timer,
                )
                .await;
                match result {
                    Ok(restarted) => {
                        let state = get_agent_state(runtime.clone()).await.ok();
                        let logs = state.as_ref().map(|state| state.logs.clone());
                        this.update(cx, |view, cx| {
                            view.busy = false;
                            if let Some(state) = state {
                                view.agent = state;
                            }
                            if was_running && !view.agent.running {
                                let message = logs
                                    .and_then(|logs| logs.last().cloned())
                                    .unwrap_or_else(|| "直连规则已保存，但 Agent 重启失败".into());
                                view.show_toast(ToastKind::Error, message, cx);
                            } else {
                                view.config = Some(restarted);
                                view.dirty = false;
                                view.show_toast(
                                    ToastKind::Success,
                                    if was_running { messages.2 } else { messages.1 },
                                    cx,
                                );
                            }
                            cx.notify();
                        })
                        .ok();
                    }
                    Err(error) => {
                        let state = get_agent_state(runtime).await.ok();
                        this.update(cx, |view, cx| {
                            view.busy = false;
                            if let Some(state) = state {
                                view.agent = state;
                            }
                            view.show_toast(ToastKind::Error, error, cx);
                            cx.notify();
                        })
                        .ok();
                    }
                }
            },
        )
        .detach();
    }
}

async fn apply_rules_sequence(
    services: crate::services::AppServices,
    runtime: std::sync::Arc<crate::runtime::AgentRuntime>,
    config: crate::models::LoadedAgentConfig,
    can_view_raw: bool,
    was_running: bool,
    wait: impl std::future::Future<Output = ()>,
) -> Result<crate::models::LoadedAgentConfig, String> {
    let path = config.path.clone();
    let saved = if can_view_raw {
        save_agent_config(services.clone(), runtime.clone(), path.clone(), config.raw).await?
    } else {
        save_agent_config_summary(
            services.clone(),
            runtime.clone(),
            path.clone(),
            config.summary,
        )
        .await?
    };
    if !was_running {
        return Ok(saved);
    }
    let state = stop_agent(runtime.clone()).await?;
    if state.running {
        return Err("直连规则已保存，但 Agent 停止失败".into());
    }
    start_agent(runtime.clone(), path).await?;
    wait.await;
    let state = get_agent_state(runtime).await?;
    if !state.running {
        return Err(state
            .logs
            .last()
            .cloned()
            .unwrap_or_else(|| "直连规则已保存，但 Agent 重启失败".into()));
    }
    Ok(saved)
}
