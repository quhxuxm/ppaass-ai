use serde_json::json;
use toml_edit::{Array, DocumentMut, Item, Table, value};

use crate::bridge::invoke;
use crate::models::{AgentState, LoadedAgentConfig};
use crate::state::{AppState, ToastKind};

use super::config::persist_config;

pub fn set_direct_rules(state: AppState, rules: Vec<String>) -> bool {
    if state.config_locked() {
        return false;
    }
    let Some(mut config) = state.config.get() else {
        return false;
    };
    if let Err(error) = update_rules(
        &mut config,
        normalize_rules(rules),
        state.can_view_raw_config(),
    ) {
        state.show_toast(ToastKind::Error, error);
        return false;
    }
    state.config.set(Some(config));
    state.diagnostics.set(None);
    state.dirty.set(true);
    true
}

fn update_rules(
    config: &mut LoadedAgentConfig,
    rules: Vec<String>,
    raw_capable: bool,
) -> Result<(), String> {
    if raw_capable {
        let mut document = config
            .raw
            .parse::<DocumentMut>()
            .map_err(|error| format!("配置 TOML 解析失败：{error}"))?;
        let direct_access = document
            .entry("direct_access")
            .or_insert_with(|| Item::Table(Table::new()))
            .as_table_like_mut()
            .ok_or_else(|| "配置中的 direct_access 必须是 TOML 表".to_string())?;
        let entries: Array = rules.iter().map(String::as_str).collect();
        direct_access.insert("rules", value(entries));
        config.raw = document.to_string();
    }
    config.summary.direct_rules = rules;
    Ok(())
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

pub async fn add_rules_and_restart(state: AppState, rules: Vec<String>) -> bool {
    let Some(config) = state.config.get() else {
        return false;
    };
    let mut next = config.summary.direct_rules.clone();
    next.extend(rules);
    apply_rules_and_restart(state, config, normalize_rules(next), true).await
}

pub async fn remove_rules_and_restart(state: AppState, rules: Vec<String>) -> bool {
    let Some(config) = state.config.get() else {
        return false;
    };
    let remove: std::collections::HashSet<String> = normalize_rules(rules)
        .into_iter()
        .map(|rule| rule.to_lowercase())
        .collect();
    let next: Vec<String> = config
        .summary
        .direct_rules
        .iter()
        .filter(|rule| !remove.contains(&rule.to_lowercase()))
        .cloned()
        .collect();
    apply_rules_and_restart(state, config, normalize_rules(next), false).await
}

async fn apply_rules_and_restart(
    state: AppState,
    mut config: LoadedAgentConfig,
    rules: Vec<String>,
    adding: bool,
) -> bool {
    if state.busy.get() {
        state.show_toast(ToastKind::Info, "正在处理其他操作");
        return false;
    }
    if normalize_rules(config.summary.direct_rules.clone()) == rules {
        state.show_toast(
            ToastKind::Info,
            if adding {
                "所选 DNS 没有可添加的直连规则"
            } else {
                "所选 DNS 没有可移出的直连规则"
            },
        );
        return false;
    }
    let raw_capable = state.can_view_raw_config();
    if let Err(error) = update_rules(&mut config, rules, raw_capable) {
        state.show_toast(ToastKind::Error, error);
        return false;
    }
    let was_running = state.agent.with(|agent| agent.running);
    state.busy.set(true);
    let saved = match persist_config(config, raw_capable).await {
        Ok(saved) => saved,
        Err(error) => {
            state.busy.set(false);
            state.show_toast(ToastKind::Error, format!("无法保存直连规则：{error}"));
            return false;
        }
    };
    let path = saved.path.clone();
    state.config.set(Some(saved));
    state.diagnostics.set(None);
    state.dirty.set(false);
    let result = if was_running {
        restart_agent(state, path).await
    } else {
        Ok(())
    };
    state.busy.set(false);
    match result {
        Ok(()) => state.show_toast(
            ToastKind::Success,
            match (adding, was_running) {
                (true, true) => "直连规则已添加，Agent 已重启",
                (false, true) => "直连规则已移出，Agent 已重启",
                (true, false) => "直连规则已添加并保存",
                (false, false) => "直连规则已移出并保存",
            },
        ),
        Err(error) => state.show_toast(ToastKind::Error, format!("直连规则已保存，{error}")),
    }
    true
}

async fn restart_agent(state: AppState, path: String) -> Result<(), String> {
    let stopped = invoke::<AgentState>("stop_agent", json!({}))
        .await
        .map_err(|error| format!("停止 Agent 失败：{error}"))?;
    if stopped.running {
        state.agent.set(stopped);
        return Err("Agent 仍在运行，未能重启".to_string());
    }
    match invoke::<AgentState>("start_agent", json!({ "configPath": path })).await {
        Ok(started) => {
            let running = started.running;
            state.agent.set(started);
            if running {
                Ok(())
            } else {
                Err("启动 Agent 后未进入运行状态".to_string())
            }
        }
        Err(error) => {
            state.agent.set(stopped);
            Err(format!("启动 Agent 失败：{error}"))
        }
    }
}
