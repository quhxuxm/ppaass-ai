use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use gpui::{AsyncApp, Context, Entity, WeakEntity};

use super::account::{capabilities_for, Capabilities};
use super::i18n::tr;
use super::preferences::Preferences;
use crate::logic::traffic::{
    ensure_traffic_baseline, ensure_traffic_hourly_store, TrafficBaseline, TrafficHourlyStore,
    TrafficTotals,
};
use crate::models::{
    AgentAuthAccount, AgentAuthAccountStatus, AgentAuthState, AgentConfigSummary, AgentState,
    ConnectivityReport, LoadedAgentConfig, NetworkTrafficSnapshot, PacketCaptureRuntimeStatus,
};
use crate::runtime::AgentRuntime;
use crate::services::{AppServices, UiEvent};
use desktop_agent_be::telemetry::DnsResolutionRecord;
use gpuikit::input::InputState;

mod actions;
mod config_values;
mod construction;
mod overview;
mod polling;
mod shell;
mod summary_fields;
mod tabs;
mod views;

pub use tabs::{Tab, TABS};

pub enum WorkspaceEvent {
    LoggedOut(AgentAuthState),
}

pub struct TrafficState {
    pub snapshot: Option<NetworkTrafficSnapshot>,
    pub previous: Option<TrafficTotals>,
    pub baseline: Option<TrafficBaseline>,
    pub hourly: TrafficHourlyStore,
    pub download_bps: u64,
    pub upload_bps: u64,
    pub day_download_bytes: u64,
    pub day_upload_bytes: u64,
}

impl TrafficState {
    fn empty() -> Self {
        let now = TrafficTotals {
            received_bytes: 0,
            transmitted_bytes: 0,
            sampled_at_ms: 0,
        };
        Self {
            snapshot: None,
            previous: None,
            baseline: Some(ensure_traffic_baseline(None, &now)),
            hourly: ensure_traffic_hourly_store(None, &now),
            download_bps: 0,
            upload_bps: 0,
            day_download_bytes: 0,
            day_upload_bytes: 0,
        }
    }
}

pub enum ToastKind {
    Success,
    Error,
    Info,
}

pub struct ToastMessage {
    pub kind: ToastKind,
    pub message: String,
    pub token: u64,
}

impl gpui::EventEmitter<WorkspaceEvent> for WorkspaceView {}

pub struct WorkspaceView {
    pub(super) services: AppServices,
    pub(super) runtime: Arc<AgentRuntime>,
    pub(super) prefs: Entity<Preferences>,
    pub(super) auth: AgentAuthState,
    pub(super) active_tab: Tab,
    pub(super) agent: AgentState,
    pub(super) config: Option<LoadedAgentConfig>,
    pub(super) loading: bool,
    pub(super) busy: bool,
    pub(super) dirty: bool,
    pub(super) status_text: String,
    pub(super) diagnostics: Option<ConnectivityReport>,
    pub(super) diagnostics_running: bool,
    pub(super) capture: PacketCaptureRuntimeStatus,
    pub(super) capture_report: Option<crate::packet_capture::PacketCaptureReport>,
    pub(super) capture_loading: bool,
    pub(super) capture_query: Entity<InputState>,
    pub(super) capture_min_input: Entity<InputState>,
    pub(super) capture_direction: &'static str,
    pub(super) capture_protocol: String,
    pub(super) capture_selected: Option<usize>,
    pub(super) admin_inbox: crate::models::AgentAdminKeyRequestInbox,
    pub(super) admin_loading: bool,
    pub(super) admin_error: Option<String>,
    pub(super) admin_busy: Option<String>,
    pub(super) approval_request: Option<String>,
    pub(super) approval_proxy_ids: Vec<String>,
    pub(super) approval_days: String,
    pub(super) approval_reason: String,
    pub(super) rejection_request: Option<String>,
    pub(super) rejection_reason: String,
    pub(super) approval_days_input: Entity<InputState>,
    pub(super) approval_reason_input: Entity<InputState>,
    pub(super) rejection_reason_input: Entity<InputState>,
    pub(super) traffic: TrafficState,
    pub(super) dns_records: Vec<DnsResolutionRecord>,
    pub(super) dns_filter: Entity<InputState>,
    pub(super) dns_selected: Vec<String>,
    pub(super) toml_input: Entity<InputState>,
    pub(super) config_inputs: HashMap<&'static str, Entity<InputState>>,
    pub(super) rule_draft: String,
    pub(super) rule_group: &'static str,
    pub(super) rule_draft_input: Entity<InputState>,
    pub(super) topbar_more_open: bool,
    pub(super) proxy_open: bool,
    pub(super) proxy_loading: bool,
    pub(super) proxy_switching: bool,
    pub(super) proxy_error: Option<String>,
    pub(super) proxy_selection: crate::models::AgentProxyEntrySelection,
    pub(super) proxy_pending: Vec<String>,
    pub(super) proxy_testing: Option<String>,
    pub(super) proxy_speed: HashMap<String, String>,
    pub(super) admin_pending: usize,
    pub(super) rotate_open: bool,
    pub(super) rotate_busy: bool,
    pub(super) rotate_password: String,
    pub(super) rotate_reason: String,
    pub(super) rotate_password_entity: Entity<crate::ui::password_input::PasswordInput>,
    pub(super) rotate_reason_input: Entity<InputState>,
    pub(super) toast: Option<ToastMessage>,
    pub(super) toast_token: u64,
}

impl WorkspaceView {
    pub fn account(&self) -> Option<&AgentAuthAccount> {
        self.auth.account.as_ref()
    }

    pub fn capabilities(&self) -> Capabilities {
        self.auth
            .account
            .as_ref()
            .map(capabilities_for)
            .unwrap_or_default()
    }

    pub fn summary(&self) -> Option<&AgentConfigSummary> {
        self.config.as_ref().map(|config| &config.summary)
    }

    pub fn account_status(&self) -> Option<AgentAuthAccountStatus> {
        self.auth.account_status
    }

    fn visible_tabs(&self) -> Vec<Tab> {
        let capabilities = self.capabilities();
        let admin_active = self
            .account()
            .map(|account| account.role == "admin")
            .unwrap_or(false)
            && matches!(
                self.auth.account_status,
                None | Some(AgentAuthAccountStatus::Active)
            );
        TABS.into_iter()
            .filter(|tab| match tab {
                Tab::Capture => capabilities.can_capture_packets,
                Tab::AdminRequests => admin_active,
                Tab::Egress => capabilities.can_edit_egress,
                Tab::Toml => capabilities.can_view_raw_config,
                _ => true,
            })
            .collect()
    }

    pub fn text(&self, source: &str, cx: &gpui::App) -> String {
        tr(self.prefs.read(cx).locale(), source).to_string()
    }

    pub fn show_toast(
        &mut self,
        kind: ToastKind,
        message: impl Into<String>,
        cx: &mut Context<Self>,
    ) {
        self.toast_token = self.toast_token.wrapping_add(1);
        let token = self.toast_token;
        self.toast = Some(ToastMessage {
            kind,
            message: message.into(),
            token,
        });
        cx.notify();
        cx.spawn(
            async move |this: WeakEntity<WorkspaceView>, cx: &mut AsyncApp| {
                cx.background_executor()
                    .timer(Duration::from_millis(2600))
                    .await;
                this.update(cx, |view, cx| {
                    if view.toast.as_ref().map(|toast| toast.token) == Some(token) {
                        view.toast = None;
                        cx.notify();
                    }
                })
                .ok();
            },
        )
        .detach();
    }

    pub fn apply_auth_state(&mut self, state: AgentAuthState, cx: &mut Context<Self>) {
        if let Some(config) = state.config.clone() {
            if self.config.is_none() {
                self.config = Some(config);
            }
        }
        self.auth = state;
        if !self.visible_tabs().contains(&self.active_tab) {
            self.active_tab = Tab::Overview;
        }
        cx.notify();
    }

    pub fn apply_agent_state(&mut self, state: AgentState, cx: &mut Context<Self>) {
        self.agent = state;
        cx.notify();
    }

    pub fn apply_config(
        &mut self,
        loaded: LoadedAgentConfig,
        notify: bool,
        cx: &mut Context<Self>,
    ) {
        if self.config.is_some() && self.dirty {
            if let Some(config) = self.config.as_mut() {
                config.summary.tun_enabled = loaded.summary.tun_enabled;
            }
        } else {
            let raw = loaded.raw.clone();
            self.config = Some(loaded);
            self.dirty = false;
            self.toml_input
                .update(cx, |input, cx| input.set_content_silent(raw, cx));
            self.sync_config_inputs(cx);
        }
        self.diagnostics = None;
        if notify {
            let enabled = self
                .summary()
                .map(|summary| summary.tun_enabled)
                .unwrap_or(false);
            self.show_toast(
                ToastKind::Success,
                format!(
                    "{} TUN 模式{}",
                    if enabled {
                        "已从系统菜单启用"
                    } else {
                        "已从系统菜单关闭"
                    },
                    if self.agent.running {
                        "，正在重启代理"
                    } else {
                        ""
                    }
                ),
                cx,
            );
            self.refresh_agent_state(cx);
        }
        cx.notify();
    }

    pub fn apply_event(&mut self, event: UiEvent, cx: &mut Context<Self>) {
        match event {
            UiEvent::TrayInfo(message) => self.show_toast(ToastKind::Info, message, cx),
            UiEvent::TrayError(message) => self.show_toast(ToastKind::Error, message, cx),
            UiEvent::AuthStateUpdated(state) => self.apply_auth_state(state, cx),
            UiEvent::AgentStateUpdated(state) => self.apply_agent_state(state, cx),
            UiEvent::ConfigUpdated(loaded) => self.apply_config(loaded, true, cx),
            UiEvent::AdminKeyRequestsUpdated(update) => {
                self.admin_loading = false;
                self.admin_inbox = update.inbox;
                self.admin_error = update.error;
                cx.notify();
            }
            UiEvent::ShowWindow | UiEvent::TrayTunState(_) => {}
            UiEvent::NotifyAdminKeyRequests(count) => {
                self.admin_pending = count;
                cx.notify();
            }
            UiEvent::AuthStatus(_) | UiEvent::Quit => {}
        }
    }
}
