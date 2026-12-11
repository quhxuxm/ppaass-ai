use leptos::prelude::*;
use serde_json::json;

use crate::bridge::{invoke, sleep_ms};
use crate::config::apply_field_to_toml;
use crate::models::AgentState;
use crate::state::{AppState, ToastKind};

use super::{refresh_agent, save_config};

pub fn set_direct_rules(state: AppState, rules: Vec<String>, allow_while_running: bool) {
    if !allow_while_running && state.config_locked() {
        state.show_toast(ToastKind::Error, "代理运行中，停止后再修改配置");
        return;
    }
    let Some(mut config) = state.config.get() else {
        return;
    };
    let rules = normalize_rules(rules);
    if state.can_view_raw_config() {
        config.raw = apply_field_to_toml(&config.raw, "direct_rules", &json!(rules));
    }
    config.summary.direct_rules = rules;
    state.config.set(Some(config));
    state.diagnostics.set(None);
    state.dirty.set(true);
}

pub fn normalize_rules(rules: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    rules
        .into_iter()
        .map(|rule| rule.trim().to_string())
        .filter(|rule| !rule.is_empty())
        .filter(|rule| seen.insert(rule.to_lowercase()))
        .collect()
}

pub async fn add_rules_and_restart(state: AppState, rules: Vec<String>) {
    let Some(config) = state.config.get() else {
        return;
    };
    let mut next = config.summary.direct_rules.clone();
    next.extend(rules);
    apply_rules_and_restart(state, normalize_rules(next), true).await;
}

pub async fn remove_rules_and_restart(state: AppState, rules: Vec<String>) {
    let Some(config) = state.config.get() else {
        return;
    };
    let remove: std::collections::HashSet<String> = normalize_rules(rules)
        .into_iter()
        .map(|rule| rule.to_lowercase())
        .collect();
    let next: Vec<String> = config
        .summary
        .direct_rules
        .into_iter()
        .filter(|rule| !remove.contains(&rule.to_lowercase()))
        .collect();
    apply_rules_and_restart(state, normalize_rules(next), false).await;
}

async fn apply_rules_and_restart(state: AppState, rules: Vec<String>, adding: bool) {
    if state.busy.get() {
        state.show_toast(ToastKind::Info, "正在处理其他操作");
        return;
    }
    let current = state
        .config
        .get()
        .map(|config| config.summary.direct_rules)
        .unwrap_or_default();
    if normalize_rules(current.clone()) == rules {
        state.show_toast(
            ToastKind::Info,
            if adding {
                "所选 DNS 没有可添加的直连规则"
            } else {
                "所选 DNS 没有可移出的直连规则"
            },
        );
        return;
    }
    let was_running = state.agent.get().running;
    state.busy.set(true);
    set_direct_rules(state, rules, true);
    if !save_config(state).await {
        state.busy.set(false);
        return;
    }
    if !was_running {
        state.busy.set(false);
        state.show_toast(
            ToastKind::Success,
            if adding {
                "直连规则已添加并保存"
            } else {
                "直连规则已移出并保存"
            },
        );
        return;
    }
    let _ = invoke::<AgentState>("stop_agent", json!({})).await;
    let path = state
        .config
        .get()
        .map(|config| config.path)
        .unwrap_or_default();
    let _ = invoke::<AgentState>("start_agent", json!({ "configPath": path })).await;
    sleep_ms(1800).await;
    refresh_agent(state).await;
    state.busy.set(false);
    if state.agent.get().running {
        state.show_toast(
            ToastKind::Success,
            if adding {
                "直连规则已添加，Agent 已重启"
            } else {
                "直连规则已移出，Agent 已重启"
            },
        );
    } else {
        state.show_toast(ToastKind::Error, "直连规则已保存，但 Agent 重启失败");
    }
}
