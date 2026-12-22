use std::cell::Cell;

use serde_json::json;

use crate::bridge::{has_tauri, invoke, sleep_ms, spawn, storage_get, storage_set};
use crate::models::{AgentUpdatePhase, AgentUpdateStatus, AuthPhase};
use crate::state::{AppState, ToastKind};

const AUTO_INSTALL_KEY: &str = "ppaass-auto-install-update";
const POLL_INTERVAL_MS: u32 = 5000;

thread_local! {
    static STARTED: Cell<bool> = const { Cell::new(false) };
}

pub fn load_auto_install() -> bool {
    storage_get(AUTO_INSTALL_KEY)
        .map(|value| !matches!(value.as_str(), "0" | "false"))
        .unwrap_or(true)
}

fn save_auto_install(enabled: bool) {
    storage_set(AUTO_INSTALL_KEY, if enabled { "1" } else { "0" });
}

fn apply_status(state: AppState, status: AgentUpdateStatus) {
    let latest_changed = state
        .update_status
        .with(|current| current.latest_version != status.latest_version);
    if latest_changed {
        state.update_dismissed_version.set(None);
    }
    state.update_status.set(status);
}

pub async fn refresh_update_status(state: AppState) {
    if !has_tauri() {
        return;
    }
    if let Ok(status) = invoke::<AgentUpdateStatus>("get_agent_update_status", json!({})).await {
        apply_status(state, status);
    }
}

pub fn start_check(state: AppState, manual: bool) {
    if !has_tauri() || state.update_busy.get() {
        return;
    }
    state.update_busy.set(true);
    spawn(async move {
        let result = invoke::<AgentUpdateStatus>("check_agent_update", json!({})).await;
        state.update_busy.set(false);
        match result {
            Ok(status) => {
                let phase = status.phase;
                let latest = status.latest_version.clone();
                apply_status(state, status);
                if manual {
                    let message = match phase {
                        AgentUpdatePhase::Available => {
                            format!("发现新版本 v{}", latest.unwrap_or_default())
                        }
                        AgentUpdatePhase::UpToDate => "当前已是最新版本".to_string(),
                        _ => "更新检查完成".to_string(),
                    };
                    let kind = if phase == AgentUpdatePhase::Available {
                        ToastKind::Info
                    } else {
                        ToastKind::Success
                    };
                    state.show_toast(kind, message);
                }
            }
            Err(error) => {
                refresh_update_status(state).await;
                if manual {
                    state.show_toast(ToastKind::Error, error);
                }
            }
        }
    });
}

fn update_operation_active(state: AppState) -> bool {
    state.update_busy.get()
        || matches!(
            state.update_status.get().phase,
            AgentUpdatePhase::Checking
                | AgentUpdatePhase::Downloading
                | AgentUpdatePhase::Installing
        )
}

pub fn start_install(state: AppState, automatic: bool) {
    if !has_tauri() || state.update_busy.get() {
        return;
    }
    if state.dirty.get() {
        if !automatic {
            state.show_toast(ToastKind::Error, "有未保存的配置更改，请先保存后再安装更新");
        }
        return;
    }
    if state.busy.get() {
        if !automatic {
            state.show_toast(ToastKind::Error, "当前操作进行中，请稍后再安装更新");
        }
        return;
    }
    state.update_busy.set(true);
    spawn(async move {
        let result = invoke::<AgentUpdateStatus>("install_agent_update", json!({})).await;
        state.update_busy.set(false);
        match result {
            Ok(status) => {
                let phase = status.phase;
                let latest = status.latest_version.clone();
                apply_status(state, status);
                if !automatic && phase == AgentUpdatePhase::UpToDate {
                    state.show_toast(ToastKind::Success, "当前已是最新版本");
                } else if phase == AgentUpdatePhase::Available {
                    let message = match latest {
                        Some(version) => format!("新版本 v{version} 尚未安装"),
                        None => "新版本尚未安装".to_string(),
                    };
                    state.show_toast(ToastKind::Info, message);
                }
            }
            Err(error) => {
                refresh_update_status(state).await;
                state.show_toast(ToastKind::Error, error);
            }
        }
    });
}

pub fn maybe_auto_install_update(state: AppState) {
    if !has_tauri() || !state.update_auto_install.get() || update_operation_active(state) {
        return;
    }
    if state.phase.get() != AuthPhase::Authenticated || state.loading.get() {
        return;
    }
    let status = state.update_status.get();
    if status.phase != AgentUpdatePhase::Available {
        return;
    }
    let Some(latest) = status.latest_version.as_deref() else {
        return;
    };
    if state.update_dismissed_version.get().as_deref() == Some(latest) {
        return;
    }
    if state.agent.get().running || state.dirty.get() || state.busy.get() {
        return;
    }
    start_install(state, true);
}

pub fn dismiss_update(state: AppState, version: String) {
    state.update_dismissed_version.set(Some(version));
}

pub fn set_auto_install(state: AppState, enabled: bool) {
    state.update_auto_install.set(enabled);
    save_auto_install(enabled);
    if enabled {
        maybe_auto_install_update(state);
    }
}

pub fn start_update_polling(state: AppState) {
    if STARTED.replace(true) {
        return;
    }
    spawn(async move {
        loop {
            refresh_update_status(state).await;
            maybe_auto_install_update(state);
            sleep_ms(POLL_INTERVAL_MS).await;
        }
    });
}
