use serde_json::json;

use crate::bridge::{invoke, sleep_ms};
use crate::models::{AgentState, ConnectivityReport, PacketCaptureRuntimeStatus};
use crate::state::{AppState, ToastKind};

pub async fn refresh_agent(state: AppState) {
    if !crate::bridge::has_tauri() {
        return;
    }
    if let Ok(agent) = invoke::<AgentState>("get_agent_state", json!({})).await {
        let running = agent.running;
        state.agent.set(agent);
        if running && state.can_capture() {
            if let Ok(status) =
                invoke::<PacketCaptureRuntimeStatus>("get_packet_capture_runtime_status", json!({}))
                    .await
            {
                state.packet_capture.set(status);
            }
        } else if !running {
            state
                .packet_capture
                .set(PacketCaptureRuntimeStatus::default());
        }
    }
}

pub async fn start_agent(state: AppState) {
    if state.busy.get() {
        return;
    }
    let Some(config) = state.config.get() else {
        return;
    };
    if state.dirty.get() && !super::save_config(state).await {
        return;
    }
    state.busy.set(true);
    let result = invoke::<AgentState>("start_agent", json!({ "configPath": config.path })).await;
    state.busy.set(false);
    match result {
        Ok(agent) => {
            state.agent.set(agent);
            sleep_ms(1800).await;
            refresh_agent(state).await;
            let running = state.agent.get().running;
            state.show_toast(
                if running {
                    ToastKind::Success
                } else {
                    ToastKind::Error
                },
                if running {
                    "代理已启动"
                } else {
                    "代理启动失败"
                },
            );
        }
        Err(error) => {
            refresh_agent(state).await;
            state.show_toast(ToastKind::Error, error);
        }
    }
}

pub async fn stop_agent(state: AppState) {
    if state.busy.get() {
        return;
    }
    state.busy.set(true);
    let result = invoke::<AgentState>("stop_agent", json!({})).await;
    state.busy.set(false);
    match result {
        Ok(agent) => {
            let still_running = agent.running;
            state.agent.set(agent);
            state.show_toast(
                if still_running {
                    ToastKind::Error
                } else {
                    ToastKind::Success
                },
                if still_running {
                    "代理仍在运行"
                } else {
                    "代理已停止"
                },
            );
        }
        Err(error) => {
            refresh_agent(state).await;
            state.show_toast(ToastKind::Error, error);
        }
    }
}

pub async fn run_diagnostics(state: AppState) {
    let Some(config) = state.config.get() else {
        return;
    };
    state.diagnostics_running.set(true);
    state.diagnostics.set(None);
    let result =
        invoke::<ConnectivityReport>("run_connectivity_tests", json!({ "path": config.path }))
            .await;
    state.diagnostics_running.set(false);
    match result {
        Ok(report) => {
            let total = report.results.len() + report.tun_results.len();
            let passed = report.results.iter().filter(|item| item.success).count()
                + report
                    .tun_results
                    .iter()
                    .filter(|item| item.success)
                    .count();
            state.diagnostics.set(Some(report));
            state.show_toast(
                if total > 0 && passed == total {
                    ToastKind::Success
                } else {
                    ToastKind::Error
                },
                format!("诊断完成：{passed}/{total}"),
            );
        }
        Err(error) => state.show_toast(ToastKind::Error, error),
    }
}

pub async fn toggle_capture(state: AppState, enabled: bool) {
    if !state.can_capture() {
        state.show_toast(ToastKind::Error, "当前账户没有使用抓包功能的权限");
        return;
    }
    if !state.agent.get().running {
        state.show_toast(ToastKind::Error, "Agent 未运行，请先启动 Agent");
        return;
    }
    state.busy.set(true);
    let result = invoke::<PacketCaptureRuntimeStatus>(
        "set_packet_capture_enabled",
        json!({ "enabled": enabled }),
    )
    .await;
    state.busy.set(false);
    match result {
        Ok(status) => {
            state.packet_capture.set(status);
            state.capture_refresh.update(|value| *value += 1);
            state.show_toast(
                ToastKind::Success,
                if enabled {
                    "抓包已开启，无需重启 Agent"
                } else {
                    "抓包已关闭，无需重启 Agent"
                },
            );
        }
        Err(error) => state.show_toast(ToastKind::Error, error),
    }
}

pub async fn clear_capture(state: AppState) {
    if !state.can_capture() {
        state.show_toast(ToastKind::Error, "当前账户没有使用抓包功能的权限");
        return;
    }
    let Some(config) = state.config.get() else {
        return;
    };
    state.busy.set(true);
    let result = invoke::<PacketCaptureRuntimeStatus>(
        "clear_packet_capture",
        json!({ "configPath": config.path }),
    )
    .await;
    state.busy.set(false);
    match result {
        Ok(status) => {
            state.packet_capture.set(status);
            state.capture_refresh.update(|value| *value += 1);
            state.show_toast(ToastKind::Success, "抓包文件已清空");
        }
        Err(error) => state.show_toast(ToastKind::Error, error),
    }
}
