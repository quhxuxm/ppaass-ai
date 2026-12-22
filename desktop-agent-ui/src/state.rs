use crate::reactive::prelude::*;

use crate::bridge::{sleep_ms, spawn};
use crate::models::*;

pub const PERMISSION_PACKET_CAPTURE: &str = "agent.packet_capture";
pub const PERMISSION_EGRESS_EDIT: &str = "agent.egress.edit";
pub const PERMISSION_RUNTIME_THREADS_EDIT: &str = "agent.runtime_threads.edit";
pub const PERMISSION_PROXY_ENTRY_SELECT: &str = "agent.proxy_entry.select";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastKind {
    Info,
    Success,
    Error,
}

impl ToastKind {
    pub fn class(self) -> &'static str {
        match self {
            ToastKind::Info => "info",
            ToastKind::Success => "success",
            ToastKind::Error => "error",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Toast {
    pub kind: ToastKind,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct TrafficState {
    pub snapshot: Option<NetworkTrafficSnapshot>,
    pub download_bps: u64,
    pub upload_bps: u64,
    pub day_download_bytes: u64,
    pub day_upload_bytes: u64,
    pub hourly_download: [u64; 24],
    pub hourly_upload: [u64; 24],
    pub date: String,
    pub last_received: u64,
    pub last_transmitted: u64,
    pub last_sampled_at_ms: u128,
}

impl Default for TrafficState {
    fn default() -> Self {
        Self {
            snapshot: None,
            download_bps: 0,
            upload_bps: 0,
            day_download_bytes: 0,
            day_upload_bytes: 0,
            hourly_download: [0; 24],
            hourly_upload: [0; 24],
            date: String::new(),
            last_received: 0,
            last_transmitted: 0,
            last_sampled_at_ms: 0,
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
pub struct AppState {
    pub phase: UiSignal<AuthPhase>,
    pub auth: UiSignal<AgentAuthState>,
    pub error: UiSignal<String>,
    pub account_management_loading: UiSignal<bool>,
    pub logging_in: UiSignal<bool>,
    pub logging_out: UiSignal<bool>,
    pub key_rotation_loading: UiSignal<bool>,
    pub config: UiSignal<Option<LoadedAgentConfig>>,
    pub loading: UiSignal<bool>,
    pub busy: UiSignal<bool>,
    pub dirty: UiSignal<bool>,
    pub status_text: UiSignal<String>,
    pub active_tab: UiSignal<TabKey>,
    pub rule_draft: UiSignal<String>,
    pub agent: UiSignal<AgentState>,
    pub diagnostics: UiSignal<Option<ConnectivityReport>>,
    pub diagnostics_running: UiSignal<bool>,
    pub packet_capture: UiSignal<PacketCaptureRuntimeStatus>,
    pub capture_refresh: UiSignal<u64>,
    pub traffic: UiSignal<TrafficState>,
    pub dns_records: UiSignal<Vec<DnsResolutionRecord>>,
    pub toast: UiSignal<Option<Toast>>,
    pub sidebar_collapsed: UiSignal<bool>,
    pub theme: UiSignal<String>,
    pub locale: UiSignal<String>,
    pub admin_inbox: UiSignal<AdminKeyRequestInbox>,
    pub admin_loading: UiSignal<bool>,
    pub admin_error: UiSignal<String>,
    pub admin_busy: UiSignal<Option<String>>,
    pub rotate_dialog: UiSignal<bool>,
    pub update_status: UiSignal<AgentUpdateStatus>,
    pub update_auto_install: UiSignal<bool>,
    pub update_busy: UiSignal<bool>,
    pub update_dismissed_version: UiSignal<Option<String>>,
}

impl AppState {
    pub fn new() -> Self {
        Self {
            phase: UiSignal::new(AuthPhase::Checking),
            auth: UiSignal::new(AgentAuthState::default()),
            error: UiSignal::new(String::new()),
            account_management_loading: UiSignal::new(false),
            logging_in: UiSignal::new(false),
            logging_out: UiSignal::new(false),
            key_rotation_loading: UiSignal::new(false),
            config: UiSignal::new(None),
            loading: UiSignal::new(true),
            busy: UiSignal::new(false),
            dirty: UiSignal::new(false),
            status_text: UiSignal::new("初始化".to_string()),
            active_tab: UiSignal::new(TabKey::Overview),
            rule_draft: UiSignal::new(String::new()),
            agent: UiSignal::new(AgentState::default()),
            diagnostics: UiSignal::new(None),
            diagnostics_running: UiSignal::new(false),
            packet_capture: UiSignal::new(PacketCaptureRuntimeStatus::default()),
            capture_refresh: UiSignal::new(0),
            traffic: UiSignal::new(TrafficState::default()),
            dns_records: UiSignal::new(Vec::new()),
            toast: UiSignal::new(None),
            sidebar_collapsed: UiSignal::new(false),
            theme: UiSignal::new(crate::theme::DEFAULT_THEME.to_string()),
            locale: UiSignal::new("zh-CN".to_string()),
            admin_inbox: UiSignal::new(AdminKeyRequestInbox::default()),
            admin_loading: UiSignal::new(false),
            admin_error: UiSignal::new(String::new()),
            admin_busy: UiSignal::new(None),
            rotate_dialog: UiSignal::new(false),
            update_status: UiSignal::new(AgentUpdateStatus::default()),
            update_auto_install: UiSignal::new(true),
            update_busy: UiSignal::new(false),
            update_dismissed_version: UiSignal::new(None),
        }
    }

    pub fn account(&self) -> Option<AgentAuthAccount> {
        self.auth.get().account
    }

    pub fn is_admin(&self) -> bool {
        self.account()
            .map(|account| account.is_admin())
            .unwrap_or(false)
    }

    pub fn account_status(&self) -> AccountStatus {
        self.auth.get().account_status.unwrap_or_default()
    }

    pub fn active_account(&self) -> bool {
        self.account_status() == AccountStatus::Active
    }

    pub fn has_permission(&self, permission: &str) -> bool {
        self.account()
            .map(|account| account.has_permission(permission))
            .unwrap_or(false)
    }

    pub fn can_capture(&self) -> bool {
        self.has_permission(PERMISSION_PACKET_CAPTURE)
    }

    pub fn can_edit_egress(&self) -> bool {
        self.has_permission(PERMISSION_EGRESS_EDIT)
    }

    pub fn can_edit_runtime_threads(&self) -> bool {
        self.has_permission(PERMISSION_RUNTIME_THREADS_EDIT)
    }

    pub fn can_select_proxy_entry(&self) -> bool {
        self.has_permission(PERMISSION_PROXY_ENTRY_SELECT)
    }

    pub fn can_view_raw_config(&self) -> bool {
        self.is_admin()
    }

    pub fn summary(&self) -> AgentConfigSummary {
        self.config
            .get()
            .map(|config| config.summary)
            .unwrap_or_else(|| crate::config::summarize_raw(&crate::config::fallback_raw_config()))
    }

    pub fn config_locked(&self) -> bool {
        self.busy.get() || self.agent.with(|agent| agent.running)
    }

    pub fn show_toast(self, kind: ToastKind, message: impl Into<String>) {
        let message = message.into();
        self.toast.set(Some(Toast {
            kind,
            message: message.clone(),
        }));
        spawn(async move {
            sleep_ms(2600).await;
            self.toast.set(None);
        });
    }

    pub fn apply_auth_state(&self, next: AgentAuthState) {
        if self.auth.with_untracked(|current| *current == next) {
            return;
        }
        let status = next.account_status;
        self.auth.set(next);
        if status != Some(AccountStatus::Active) {
            self.admin_inbox.set(AdminKeyRequestInbox::default());
        }
    }
}

pub fn provide_state() -> AppState {
    use_context_provider(AppState::new)
}

pub fn expect_state() -> AppState {
    consume_context::<AppState>()
}
