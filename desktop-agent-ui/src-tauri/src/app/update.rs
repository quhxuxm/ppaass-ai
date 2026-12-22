use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tauri::{AppHandle, State};
use tauri_plugin_updater::{Update, UpdaterExt};
use tokio::sync::Mutex as AsyncMutex;
use url::Url;

use crate::agent::stop_agent_inner_command;
use crate::models::{AgentUpdatePhase, AgentUpdateStatus};
use crate::process_util::run_blocking;
use crate::runtime::AgentRuntime;

const INITIAL_CHECK_DELAY: Duration = Duration::from_secs(15);
const CHECK_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
const UPDATE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub struct AgentUpdateManager {
    status: Arc<Mutex<AgentUpdateStatus>>,
    operation: Arc<AsyncMutex<()>>,
}

impl AgentUpdateManager {
    pub fn new(current_version: String) -> Self {
        Self {
            status: Arc::new(Mutex::new(AgentUpdateStatus {
                current_version,
                ..AgentUpdateStatus::default()
            })),
            operation: Arc::new(AsyncMutex::new(())),
        }
    }

    fn status(&self) -> AgentUpdateStatus {
        self.status
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn modify(&self, update: impl FnOnce(&mut AgentUpdateStatus)) {
        let mut status = self
            .status
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        update(&mut status);
    }

    fn lock_operation(&self) -> Result<tokio::sync::MutexGuard<'_, ()>, String> {
        self.operation
            .try_lock()
            .map_err(|_| "更新任务正在进行，请稍候再试".to_string())
    }

    fn mark_failed(&self, message: String) -> String {
        self.modify(|status| {
            status.phase = AgentUpdatePhase::Failed;
            status.error = Some(message.clone());
        });
        message
    }
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or_default()
}

fn updates_disabled() -> bool {
    std::env::var("PPAASS_DESKTOP_UPDATE_DISABLED")
        .map(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes"
            )
        })
        .unwrap_or(false)
}

fn build_updater(app: &AppHandle) -> Result<tauri_plugin_updater::Updater, String> {
    let mut builder = app.updater_builder().timeout(UPDATE_TIMEOUT);
    if let Ok(endpoint) = std::env::var("PPAASS_DESKTOP_UPDATE_ENDPOINT") {
        let endpoint = endpoint.trim();
        if !endpoint.is_empty() {
            let url = Url::parse(endpoint).map_err(|error| format!("更新地址无效：{error}"))?;
            builder = builder
                .endpoints(vec![url])
                .map_err(|error| format!("更新地址无效：{error}"))?;
        }
    }
    if let Ok(pubkey) = std::env::var("PPAASS_DESKTOP_UPDATE_PUBKEY") {
        let pubkey = pubkey.trim();
        if !pubkey.is_empty() {
            builder = builder.pubkey(pubkey.to_string());
        }
    }
    builder
        .build()
        .map_err(|error| format!("初始化更新组件失败：{error}"))
}

async fn perform_check(
    app: &AppHandle,
    manager: &AgentUpdateManager,
) -> Result<Option<Update>, String> {
    manager.modify(|status| {
        status.phase = AgentUpdatePhase::Checking;
        status.error = None;
    });
    let checked = async {
        let updater = build_updater(app)?;
        updater
            .check()
            .await
            .map_err(|error| format!("检查更新失败：{error}"))
    }
    .await;
    let checked_at = now_millis();
    match checked {
        Ok(Some(update)) => {
            let latest_version = update.version.clone();
            let notes = update.body.clone();
            let published_at = update.date.map(|date| date.to_string());
            manager.modify(|status| {
                status.phase = AgentUpdatePhase::Available;
                status.latest_version = Some(latest_version);
                status.notes = notes;
                status.published_at = published_at;
                status.downloaded_bytes = 0;
                status.total_bytes = None;
                status.error = None;
                status.checked_at = Some(checked_at);
            });
            Ok(Some(update))
        }
        Ok(None) => {
            manager.modify(|status| {
                status.phase = AgentUpdatePhase::UpToDate;
                status.latest_version = None;
                status.notes = None;
                status.published_at = None;
                status.downloaded_bytes = 0;
                status.total_bytes = None;
                status.error = None;
                status.checked_at = Some(checked_at);
            });
            Ok(None)
        }
        Err(error) => {
            manager.modify(|status| {
                status.phase = AgentUpdatePhase::Failed;
                status.error = Some(error.clone());
                status.checked_at = Some(checked_at);
            });
            Err(error)
        }
    }
}

pub async fn check_for_update(
    app: &AppHandle,
    manager: &AgentUpdateManager,
) -> Result<AgentUpdateStatus, String> {
    if updates_disabled() {
        return Err("自动更新已禁用".to_string());
    }
    let _guard = manager.lock_operation()?;
    perform_check(app, manager).await?;
    Ok(manager.status())
}

pub async fn install_update(
    app: &AppHandle,
    runtime: &Arc<AgentRuntime>,
    manager: &AgentUpdateManager,
) -> Result<AgentUpdateStatus, String> {
    if updates_disabled() {
        return Err("自动更新已禁用".to_string());
    }
    let _guard = manager.lock_operation()?;
    let Some(update) = perform_check(app, manager).await? else {
        return Ok(manager.status());
    };

    manager.modify(|status| {
        status.phase = AgentUpdatePhase::Downloading;
        status.downloaded_bytes = 0;
        status.total_bytes = None;
        status.error = None;
    });
    let progress_manager = manager.clone();
    let bytes = update
        .download(
            move |chunk, total| {
                progress_manager.modify(|status| {
                    status.downloaded_bytes = status.downloaded_bytes.saturating_add(chunk as u64);
                    if total.is_some() {
                        status.total_bytes = total;
                    }
                });
            },
            || {},
        )
        .await
        .map_err(|error| manager.mark_failed(format!("下载更新失败：{error}")))?;

    let runtime = runtime.clone();
    let stopped = run_blocking("停止 Agent", move || stop_agent_inner_command(&runtime))
        .await
        .map_err(|error| manager.mark_failed(format!("停止 Agent 失败，无法安装更新：{error}")))?;
    if stopped.running {
        return Err(manager.mark_failed("Agent 未能停止，无法安装更新".to_string()));
    }

    let downloaded = bytes.len() as u64;
    manager.modify(|status| {
        status.phase = AgentUpdatePhase::Installing;
        status.downloaded_bytes = downloaded;
        status.total_bytes = Some(downloaded);
        status.error = None;
    });
    match update.install(&bytes) {
        Ok(()) => {
            manager.modify(|status| {
                status.phase = AgentUpdatePhase::Installing;
                status.error = None;
            });
            app.restart();
        }
        Err(error) => Err(manager.mark_failed(format!("安装更新失败：{error}"))),
    }
}

pub fn start_update_checker(app: AppHandle, manager: AgentUpdateManager) {
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(INITIAL_CHECK_DELAY).await;
        loop {
            if !updates_disabled() {
                if let Err(error) = check_for_update(&app, &manager).await {
                    tracing::warn!(%error, "检查 Agent 更新失败");
                }
            }
            tokio::time::sleep(CHECK_INTERVAL).await;
        }
    });
}

#[tauri::command]
pub(crate) fn get_agent_update_status(manager: State<'_, AgentUpdateManager>) -> AgentUpdateStatus {
    manager.status()
}

#[tauri::command]
pub(crate) async fn check_agent_update(
    app: AppHandle,
    manager: State<'_, AgentUpdateManager>,
) -> Result<AgentUpdateStatus, String> {
    let manager = manager.inner().clone();
    check_for_update(&app, &manager).await
}

#[tauri::command]
pub(crate) async fn install_agent_update(
    app: AppHandle,
    runtime: State<'_, Arc<AgentRuntime>>,
    manager: State<'_, AgentUpdateManager>,
) -> Result<AgentUpdateStatus, String> {
    let manager = manager.inner().clone();
    let runtime = runtime.inner().clone();
    install_update(&app, &runtime, &manager).await
}
