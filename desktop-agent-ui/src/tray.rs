use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex, OnceLock,
};

use tracing::info;

use crate::agent::{get_agent_state_inner, start_agent_command, stop_agent_inner_command};
use crate::config::{
    apply_managed_credentials_to_config, load_config_from_path, locate_config_path,
    prepare_config_for_account, remember_trusted_config_baseline, toggle_tun_enabled_in_config,
    validate_config_candidate_against_trusted_baseline,
};
use crate::runtime::AgentRuntime;
use crate::services::{AppServices, UiEvent};

static TUN_TOGGLE_IN_PROGRESS: AtomicBool = AtomicBool::new(false);
static EXIT_IN_PROGRESS: AtomicBool = AtomicBool::new(false);
static RESTORE_HANDLER: OnceLock<Mutex<Option<Arc<dyn Fn() + Send + Sync>>>> = OnceLock::new();
static TUN_CHECKED_HANDLER: OnceLock<Mutex<Option<Arc<dyn Fn(bool) + Send + Sync>>>> =
    OnceLock::new();

fn restore_handler_slot() -> &'static Mutex<Option<Arc<dyn Fn() + Send + Sync>>> {
    RESTORE_HANDLER.get_or_init(|| Mutex::new(None))
}

fn tun_checked_handler_slot() -> &'static Mutex<Option<Arc<dyn Fn(bool) + Send + Sync>>> {
    TUN_CHECKED_HANDLER.get_or_init(|| Mutex::new(None))
}

pub fn set_restore_handler(handler: impl Fn() + Send + Sync + 'static) {
    if let Ok(mut slot) = restore_handler_slot().lock() {
        *slot = Some(Arc::new(handler));
    }
}

pub fn set_tun_checked_handler(handler: impl Fn(bool) + Send + Sync + 'static) {
    if let Ok(mut slot) = tun_checked_handler_slot().lock() {
        *slot = Some(Arc::new(handler));
    }
}

pub fn restore_main_window() {
    let handler = restore_handler_slot()
        .lock()
        .ok()
        .and_then(|slot| slot.clone());
    if let Some(handler) = handler {
        handler();
    }
}

pub fn sync_tray_tun_checked(enabled: bool) {
    let handler = tun_checked_handler_slot()
        .lock()
        .ok()
        .and_then(|slot| slot.clone());
    if let Some(handler) = handler {
        handler(enabled);
    }
}

pub(crate) fn current_tun_enabled(runtime: &AgentRuntime) -> bool {
    tun_enabled_for_path(current_ui_config_path(runtime).as_deref())
}

fn current_ui_config_path(runtime: &AgentRuntime) -> Option<PathBuf> {
    runtime
        .ui_config_path
        .lock()
        .ok()
        .and_then(|path| path.clone())
        .or_else(|| {
            runtime
                .config_path
                .lock()
                .ok()
                .and_then(|path| path.clone())
        })
}

fn tun_enabled_for_path(path: Option<&Path>) -> bool {
    let config_path = path.map(Path::to_path_buf).or_else(locate_config_path);
    let Some(path) = config_path else {
        return false;
    };
    load_config_from_path(&path)
        .map(|config| config.summary.tun_enabled)
        .unwrap_or(false)
}

pub fn request_exit(runtime: Arc<AgentRuntime>, services: AppServices) {
    if EXIT_IN_PROGRESS.swap(true, Ordering::SeqCst) {
        services.emit(UiEvent::TrayInfo("正在退出，请稍候".to_string()));
        return;
    }
    if TUN_TOGGLE_IN_PROGRESS.load(Ordering::SeqCst) {
        EXIT_IN_PROGRESS.store(false, Ordering::SeqCst);
        services.emit(UiEvent::TrayError(
            "TUN 模式正在切换，请稍后再退出".to_string(),
        ));
        return;
    }

    services.emit(UiEvent::TrayInfo("正在停止 Agent 并退出".to_string()));
    let exit_services = services.clone();
    services.spawn(async move {
        let stop_runtime = runtime.clone();
        let result = tokio::task::spawn_blocking(move || stop_agent_inner_command(&stop_runtime))
            .await
            .map_err(|error| format!("停止 Agent 任务执行失败：{error}"))
            .and_then(|result| result);
        match result {
            Ok(state) if state.running => {
                EXIT_IN_PROGRESS.store(false, Ordering::SeqCst);
                exit_services.emit(UiEvent::AgentStateUpdated(state));
                exit_services.emit(UiEvent::TrayError("Agent 仍在运行，已取消退出".to_string()));
                restore_main_window();
            }
            Ok(state) => {
                exit_services.emit(UiEvent::AgentStateUpdated(state));
                exit_services.emit(UiEvent::Quit);
            }
            Err(error) => {
                EXIT_IN_PROGRESS.store(false, Ordering::SeqCst);
                exit_services.emit(UiEvent::TrayError(format!(
                    "退出前停止 Agent 失败：{error}"
                )));
                restore_main_window();
            }
        }
    });
}

pub fn request_tun_toggle(runtime: Arc<AgentRuntime>, services: AppServices) {
    if !runtime.is_authenticated() {
        let config_path = current_ui_config_path(&runtime);
        sync_tray_tun_checked(tun_enabled_for_path(config_path.as_deref()));
        services.emit(UiEvent::TrayError(
            "请先登录 Proxy Registry 账号".to_string(),
        ));
        restore_main_window();
        return;
    }

    if EXIT_IN_PROGRESS.load(Ordering::SeqCst) {
        let config_path = current_ui_config_path(&runtime);
        sync_tray_tun_checked(tun_enabled_for_path(config_path.as_deref()));
        services.emit(UiEvent::TrayInfo("正在退出，请稍候".to_string()));
        return;
    }

    if TUN_TOGGLE_IN_PROGRESS.swap(true, Ordering::SeqCst) {
        let config_path = current_ui_config_path(&runtime);
        sync_tray_tun_checked(tun_enabled_for_path(config_path.as_deref()));
        services.emit(UiEvent::TrayError("TUN 模式正在切换，请稍候".to_string()));
        return;
    }

    let config_path = current_ui_config_path(&runtime);
    let toggle_services = services.clone();
    let task_services = services.clone();
    services.spawn(async move {
        let task_runtime = runtime.clone();
        let result = tokio::task::spawn_blocking(move || {
            toggle_tun_mode_and_restart(&task_runtime, &toggle_services, config_path)
        })
        .await
        .map_err(|error| format!("TUN 模式切换任务执行失败：{error}"))
        .and_then(|result| result);
        TUN_TOGGLE_IN_PROGRESS.store(false, Ordering::SeqCst);
        if let Err(error) = result {
            let config_path = current_ui_config_path(&runtime);
            sync_tray_tun_checked(tun_enabled_for_path(config_path.as_deref()));
            task_services.emit(UiEvent::TrayError(error));
        }
    });
}

fn toggle_tun_mode_and_restart(
    runtime: &Arc<AgentRuntime>,
    services: &AppServices,
    config_path: Option<PathBuf>,
) -> Result<(), String> {
    let session = runtime.require_authenticated_session()?;
    let config_path = config_path
        .or_else(locate_config_path)
        .ok_or_else(|| "找不到 Agent 配置文件。请确认 agent.toml 存在。".to_string())?;
    let candidate = load_config_from_path(&config_path)?;
    validate_config_candidate_against_trusted_baseline(runtime, &session.account, &candidate)?;
    let managed = apply_managed_credentials_to_config(
        &config_path,
        &session.account.username,
        &session.private_key_path,
    )?;
    let config = toggle_tun_enabled_in_config(Some(Path::new(&managed.path)))?;
    let enabled = config.summary.tun_enabled;
    let restart_path = config.path.clone();
    remember_trusted_config_baseline(runtime, &config)?;
    if let Ok(mut config_path) = runtime.ui_config_path.lock() {
        *config_path = Some(PathBuf::from(&restart_path));
    }
    sync_tray_tun_checked(enabled);
    services.emit(UiEvent::ConfigUpdated(prepare_config_for_account(
        config,
        &session.account,
    )?));

    let state = get_agent_state_inner(runtime)?;
    services.emit(UiEvent::AgentStateUpdated(state.clone()));
    if !state.running {
        return Ok(());
    }

    services.emit(UiEvent::TrayInfo(
        "正在重启 Agent 以应用 TUN 模式".to_string(),
    ));
    let stopped = stop_agent_inner_command(runtime)?;
    services.emit(UiEvent::AgentStateUpdated(stopped));
    let started = start_agent_command(runtime, restart_path)?;
    let running = started.running;
    services.emit(UiEvent::AgentStateUpdated(started));
    if !running {
        return Err("Agent 已重启，但当前未处于运行状态".to_string());
    }
    let status = if enabled { "启用" } else { "关闭" };
    info!(enabled, "Agent 已重启以应用 TUN 模式");
    services.emit(UiEvent::TrayInfo(format!(
        "Agent 已重启，TUN 模式已{status}"
    )));

    Ok(())
}
