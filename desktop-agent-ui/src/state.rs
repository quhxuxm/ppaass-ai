use leptos::prelude::*;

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

#[derive(Clone, Copy)]
pub struct AppState {
    pub phase: RwSignal<AuthPhase>,
    pub auth: RwSignal<AgentAuthState>,
    pub error: RwSignal<String>,
    pub account_management_loading: RwSignal<bool>,
    pub logging_in: RwSignal<bool>,
    pub logging_out: RwSignal<bool>,
    pub key_rotation_loading: RwSignal<bool>,
    pub config: RwSignal<Option<LoadedAgentConfig>>,
    pub loading: RwSignal<bool>,
    pub busy: RwSignal<bool>,
    pub dirty: RwSignal<bool>,
    pub status_text: RwSignal<String>,
    pub active_tab: RwSignal<TabKey>,
    pub rule_draft: RwSignal<String>,
    pub agent: RwSignal<AgentState>,
    pub diagnostics: RwSignal<Option<ConnectivityReport>>,
    pub diagnostics_running: RwSignal<bool>,
    pub packet_capture: RwSignal<PacketCaptureRuntimeStatus>,
    pub capture_refresh: RwSignal<u64>,
    pub traffic: RwSignal<TrafficState>,
    pub dns_records: RwSignal<Vec<DnsResolutionRecord>>,
    pub toast: RwSignal<Option<Toast>>,
    pub sidebar_collapsed: RwSignal<bool>,
    pub theme: RwSignal<String>,
    pub locale: RwSignal<String>,
    pub admin_inbox: RwSignal<AdminKeyRequestInbox>,
    pub admin_loading: RwSignal<bool>,
    pub admin_error: RwSignal<String>,
    pub admin_busy: RwSignal<Option<String>>,
    pub rotate_dialog: RwSignal<bool>,
}

impl AppState {
    pub fn new() -> Self {
        Self {
            phase: RwSignal::new(AuthPhase::Checking),
            auth: RwSignal::new(AgentAuthState::default()),
            error: RwSignal::new(String::new()),
            account_management_loading: RwSignal::new(false),
            logging_in: RwSignal::new(false),
            logging_out: RwSignal::new(false),
            key_rotation_loading: RwSignal::new(false),
            config: RwSignal::new(None),
            loading: RwSignal::new(true),
            busy: RwSignal::new(false),
            dirty: RwSignal::new(false),
            status_text: RwSignal::new("初始化".to_string()),
            active_tab: RwSignal::new(TabKey::Overview),
            rule_draft: RwSignal::new(String::new()),
            agent: RwSignal::new(AgentState::default()),
            diagnostics: RwSignal::new(None),
            diagnostics_running: RwSignal::new(false),
            packet_capture: RwSignal::new(PacketCaptureRuntimeStatus::default()),
            capture_refresh: RwSignal::new(0),
            traffic: RwSignal::new(TrafficState::default()),
            dns_records: RwSignal::new(Vec::new()),
            toast: RwSignal::new(None),
            sidebar_collapsed: RwSignal::new(false),
            theme: RwSignal::new("midnight".to_string()),
            locale: RwSignal::new("zh-CN".to_string()),
            admin_inbox: RwSignal::new(AdminKeyRequestInbox::default()),
            admin_loading: RwSignal::new(false),
            admin_error: RwSignal::new(String::new()),
            admin_busy: RwSignal::new(None),
            rotate_dialog: RwSignal::new(false),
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
        self.agent.get().running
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
    let state = AppState::new();
    provide_context(state);
    state
}

pub fn expect_state() -> AppState {
    expect_context::<AppState>()
}
