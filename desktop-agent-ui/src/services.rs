use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::models::{AgentAdminKeyRequestUpdate, AgentAuthState, AgentState, LoadedAgentConfig};

const APP_DIRECTORY: &str = "com.ppaass.agent";
const CREDENTIALS_DIR: &str = "credentials";

static APP_PATHS: OnceLock<AppPaths> = OnceLock::new();
static TOKIO_HANDLE: OnceLock<tokio::runtime::Handle> = OnceLock::new();

#[derive(Clone, Debug)]
pub struct AppPaths {
    data_dir: PathBuf,
    local_data_dir: PathBuf,
    resource_dir: PathBuf,
}

impl AppPaths {
    fn discover() -> Result<Self, String> {
        let data_root =
            dirs::data_dir().ok_or_else(|| "无法定位当前用户的应用数据目录".to_string())?;
        let local_root = dirs::data_local_dir().unwrap_or_else(|| data_root.clone());
        Ok(Self {
            data_dir: data_root.join(APP_DIRECTORY),
            local_data_dir: local_root.join(APP_DIRECTORY),
            resource_dir: resource_dir_for_current_exe(),
        })
    }

    pub fn install() -> Result<&'static AppPaths, String> {
        if let Some(paths) = APP_PATHS.get() {
            return Ok(paths);
        }
        let paths = Self::discover()?;
        let _ = APP_PATHS.set(paths);
        APP_PATHS
            .get()
            .ok_or_else(|| "无法初始化应用数据目录".to_string())
    }

    pub fn get() -> Option<&'static AppPaths> {
        APP_PATHS.get()
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn local_data_dir(&self) -> &Path {
        &self.local_data_dir
    }

    pub fn resource_dir(&self) -> &Path {
        &self.resource_dir
    }

    pub fn credentials_dir(&self) -> PathBuf {
        #[cfg(windows)]
        {
            self.local_data_dir.join(CREDENTIALS_DIR)
        }
        #[cfg(not(windows))]
        {
            self.data_dir.join(CREDENTIALS_DIR)
        }
    }

    pub fn resolve_resource(&self, relative: &str) -> Result<PathBuf, String> {
        self.resource_candidates(relative)
            .into_iter()
            .find(|candidate| candidate.is_file())
            .ok_or_else(|| format!("找不到内置 Agent 资源：{relative}"))
    }

    fn resource_candidates(&self, relative: &str) -> Vec<PathBuf> {
        let mut candidates = Vec::new();
        push_unique_path(&mut candidates, self.resource_dir.join(relative));
        if let Ok(executable) = std::env::current_exe() {
            if let Some(parent) = executable.parent() {
                push_unique_path(&mut candidates, parent.join(relative));
                push_unique_path(&mut candidates, parent.join("resources").join(relative));
                for ancestor in parent.ancestors().take(8) {
                    push_unique_path(&mut candidates, ancestor.join(relative));
                }
            }
        }
        if let Ok(current_dir) = std::env::current_dir() {
            for ancestor in current_dir.ancestors().take(8) {
                push_unique_path(&mut candidates, ancestor.join(relative));
                push_unique_path(&mut candidates, ancestor.join("resources").join(relative));
            }
        }
        candidates
    }
}

fn resource_dir_for_current_exe() -> PathBuf {
    let executable_dir = std::env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."));
    #[cfg(target_os = "macos")]
    if let Some(contents_dir) = executable_dir.parent() {
        let resources_dir = contents_dir.join("Resources");
        if resources_dir.is_dir() {
            return resources_dir;
        }
    }
    executable_dir
}

fn push_unique_path(candidates: &mut Vec<PathBuf>, path: PathBuf) {
    if !candidates.iter().any(|candidate| candidate == &path) {
        candidates.push(path);
    }
}

#[derive(Debug, Clone)]
pub enum UiEvent {
    AuthStatus(&'static str),
    AuthStateUpdated(AgentAuthState),
    AgentStateUpdated(AgentState),
    ConfigUpdated(LoadedAgentConfig),
    AdminKeyRequestsUpdated(AgentAdminKeyRequestUpdate),
    NotifyAdminKeyRequests(usize),
    ShowWindow,
    TrayTunState(bool),
    TrayInfo(String),
    TrayError(String),
    Quit,
}

#[derive(Clone)]
pub struct AppServices {
    paths: AppPaths,
    events: tokio::sync::mpsc::UnboundedSender<UiEvent>,
    tokio: tokio::runtime::Handle,
}

impl AppServices {
    pub fn new(
        paths: AppPaths,
        events: tokio::sync::mpsc::UnboundedSender<UiEvent>,
        tokio: tokio::runtime::Handle,
    ) -> Self {
        let _ = TOKIO_HANDLE.set(tokio.clone());
        Self {
            paths,
            events,
            tokio,
        }
    }

    pub fn paths(&self) -> &AppPaths {
        &self.paths
    }

    pub fn events(&self) -> &tokio::sync::mpsc::UnboundedSender<UiEvent> {
        &self.events
    }

    pub fn emit(&self, event: UiEvent) {
        let _ = self.events.send(event);
    }

    pub fn spawn<F>(&self, future: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        self.tokio.spawn(future);
    }
}

pub async fn on_tokio<F>(future: F) -> F::Output
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    let (sender, receiver) = tokio::sync::oneshot::channel();
    let handle = TOKIO_HANDLE.get().expect("Tokio 运行时尚未初始化").clone();
    handle.spawn(async move {
        let _ = sender.send(future.await);
    });
    receiver.await.expect("异步命令任务已丢弃")
}
