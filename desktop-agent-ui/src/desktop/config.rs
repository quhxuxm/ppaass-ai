use serde_json::{Value, json};

use crate::auth_actions;
use crate::bridge::invoke;
use crate::config::{apply_field_to_toml, redact_managed_identity, summarize_raw};
use crate::models::*;
use crate::state::{AppState, ToastKind};

use super::refresh_agent;

pub async fn boot(state: AppState) {
    if let Some(config) = auth_actions::load_config(state).await {
        state.config.set(Some(config));
        state.status_text.set("就绪".to_string());
    } else {
        state.status_text.set("配置异常".to_string());
    }
    refresh_agent(state).await;
    state.loading.set(false);
    if state.is_admin() && state.active_account() {
        crate::admin::load_inbox(state).await;
    }
}

pub async fn refresh_config_from_disk(state: AppState) {
    if state.dirty.get() {
        return;
    }
    let Some(current) = state.config.get() else {
        return;
    };
    if let Ok(loaded) =
        invoke::<LoadedAgentConfig>("load_agent_config", json!({ "path": current.path })).await
    {
        if state.busy.get()
            || state.dirty.get()
            || !state
                .config
                .with(|config| config.as_ref() == Some(&current))
        {
            return;
        }
        if current.raw != loaded.raw
            || current.path != loaded.path
            || current.summary != loaded.summary
        {
            state.config.set(Some(loaded));
            state.diagnostics.set(None);
        }
    }
}

fn editable(state: AppState) -> bool {
    if state.busy.get() {
        return false;
    }
    if state.config_locked() {
        state.show_toast(ToastKind::Error, "代理运行中，停止后再修改配置");
        return false;
    }
    true
}

pub fn set_field(state: AppState, field: &str, value: Value) {
    if !editable(state) {
        return;
    }
    let Some(mut config) = state.config.get() else {
        return;
    };
    apply_to_summary(&mut config.summary, field, &value);
    if state.can_view_raw_config() {
        config.raw = apply_field_to_toml(&config.raw, field, &value);
    }
    state.config.set(Some(config));
    state.diagnostics.set(None);
    state.dirty.set(true);
}

pub fn set_raw_config(state: AppState, raw: String) {
    if !state.can_view_raw_config() || !editable(state) {
        return;
    }
    let Some(mut config) = state.config.get() else {
        return;
    };
    let raw = redact_managed_identity(&raw);
    let summary = summarize_raw(&raw);
    config.raw = raw;
    config.summary = summary;
    state.config.set(Some(config));
    state.dirty.set(true);
}

pub async fn save_config(state: AppState) -> bool {
    if !editable(state) {
        return false;
    }
    let Some(config) = state.config.get() else {
        return false;
    };
    state.busy.set(true);
    let result = persist_config(config, state.can_view_raw_config()).await;
    state.busy.set(false);
    match result {
        Ok(loaded) => {
            state.config.set(Some(loaded));
            state.dirty.set(false);
            state.show_toast(ToastKind::Success, "配置已保存");
            true
        }
        Err(error) => {
            state.show_toast(ToastKind::Error, error);
            false
        }
    }
}

pub(super) async fn persist_config(
    config: LoadedAgentConfig,
    raw_capable: bool,
) -> Result<LoadedAgentConfig, String> {
    if !crate::bridge::has_tauri() {
        return Ok(config);
    }
    let args = if raw_capable {
        json!({ "path": config.path, "raw": config.raw })
    } else {
        json!({ "path": config.path, "summary": config.summary })
    };
    let command = if raw_capable {
        "save_agent_config"
    } else {
        "save_agent_config_summary"
    };
    invoke(command, args).await
}

pub async fn reload_all(state: AppState) {
    state.busy.set(true);
    let path = state.config.get().map(|config| config.path);
    let args = match path {
        Some(path) => json!({ "path": path }),
        None => json!({}),
    };
    let result = if crate::bridge::has_tauri() {
        invoke::<LoadedAgentConfig>("load_agent_config", args).await
    } else {
        match auth_actions::load_config(state).await {
            Some(config) => Ok(config),
            None => Err("无法读取配置".to_string()),
        }
    };
    refresh_agent(state).await;
    state.busy.set(false);
    match result {
        Ok(loaded) => {
            state.config.set(Some(loaded));
            state.diagnostics.set(None);
            state.dirty.set(false);
            state.show_toast(ToastKind::Success, "已重新载入");
        }
        Err(error) => state.show_toast(ToastKind::Error, error),
    }
}

pub async fn restore_default_config(state: AppState) {
    if !editable(state) {
        return;
    }
    if !state.can_view_raw_config() {
        state.show_toast(
            ToastKind::Error,
            "当前账户没有查看原始配置的权限，无法恢复完整默认配置",
        );
        return;
    }
    let Some(config) = state.config.get() else {
        return;
    };
    if !crate::bridge::has_tauri() {
        state.show_toast(ToastKind::Error, "当前环境无法读取内置默认配置");
        return;
    }
    state.busy.set(true);
    let result =
        invoke::<LoadedAgentConfig>("load_default_agent_config", json!({ "path": config.path }))
            .await;
    state.busy.set(false);
    match result {
        Ok(loaded) => {
            state.config.set(Some(loaded));
            state.rule_draft.set(String::new());
            state.diagnostics.set(None);
            state.dirty.set(true);
            state.show_toast(ToastKind::Success, "已恢复默认配置，保存后生效");
        }
        Err(error) => state.show_toast(ToastKind::Error, error),
    }
}

fn apply_to_summary(summary: &mut AgentConfigSummary, field: &str, value: &Value) {
    match field {
        "listen_addr" => summary.listen_addr = value.as_str().unwrap_or("").to_string(),
        "transport_mode" => summary.transport_mode = value.as_str().unwrap_or("udp").to_string(),
        "udp_session_pool_size" => {
            summary.udp_session_pool_size = value.as_u64().unwrap_or(4).clamp(1, 8) as usize
        }
        "connect_timeout_secs" => summary.connect_timeout_secs = value.as_u64().unwrap_or(30),
        "compression_mode" => {
            summary.compression_mode = value.as_str().unwrap_or("none").to_string()
        }
        "log_level" => summary.log_level = value.as_str().unwrap_or("info").to_string(),
        "runtime_threads" => {
            let threads = value.as_u64().unwrap_or(1).max(1) as usize;
            summary.runtime_threads = Some(threads);
            summary.effective_runtime_threads = threads;
        }
        "udp_yamux_sessions" => {
            summary.udp_yamux_sessions = value.as_u64().unwrap_or(5).max(1) as usize
        }
        "udp_yamux_max_streams_per_session" => {
            summary.udp_yamux_max_streams_per_session = value.as_u64().unwrap_or(32).max(1) as usize
        }
        "udp_yamux_open_stream_timeout_secs" => {
            summary.udp_yamux_open_stream_timeout_secs = value.as_u64().unwrap_or(10)
        }
        "udp_yamux_keepalive_interval_secs" => {
            summary.udp_yamux_keepalive_interval_secs = value.as_u64().unwrap_or(30)
        }
        "udp_yamux_connection_write_timeout_secs" => {
            summary.udp_yamux_connection_write_timeout_secs = value.as_u64().unwrap_or(10)
        }
        "udp_yamux_stream_window_size_kb" => {
            summary.udp_yamux_stream_window_size_kb =
                value.as_u64().unwrap_or(8192).max(256) as usize
        }
        "tun_enabled" => summary.tun_enabled = value.as_bool().unwrap_or(false),
        "tun_name" => summary.tun_name = value.as_str().unwrap_or("").to_string(),
        "tun_ipv4" => summary.tun_ipv4 = value.as_str().unwrap_or("").to_string(),
        "tun_mtu" => summary.tun_mtu = value.as_u64().unwrap_or(1500),
        "tun_proxy_udp" => summary.tun_proxy_udp = value.as_bool().unwrap_or(true),
        "tun_proxy_dns" => summary.tun_proxy_dns = value.as_bool().unwrap_or(true),
        "tun_quic_policy" => {
            summary.tun_quic_policy = value.as_str().unwrap_or("allow").to_string()
        }
        "tun_packet_capture_file" => {
            summary.tun_packet_capture_file = value.as_str().unwrap_or("").to_string()
        }
        "direct_mode" => summary.direct_mode = value.as_str().unwrap_or("proxy_all").to_string(),
        "direct_rules" => {
            summary.direct_rules = value
                .as_array()
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|item| item.as_str().map(|text| text.to_string()))
                        .collect()
                })
                .unwrap_or_default();
        }
        _ => {}
    }
}
