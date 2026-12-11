use std::collections::HashMap;
use std::sync::Arc;

use gpui::AppContext as _;
use gpui::{Context, Entity};
use gpuikit::input::InputState;

use super::config_values;
use super::{Tab, TrafficState, WorkspaceView};
use crate::models::{AgentAuthState, AgentState, PacketCaptureRuntimeStatus};
use crate::runtime::AgentRuntime;
use crate::services::AppServices;
use crate::ui::preferences::Preferences;

impl WorkspaceView {
    pub fn new(
        services: AppServices,
        runtime: Arc<AgentRuntime>,
        prefs: Entity<Preferences>,
        auth: AgentAuthState,
        cx: &mut Context<Self>,
    ) -> Self {
        let mut view = Self {
            services,
            runtime,
            prefs,
            auth,
            active_tab: Tab::Overview,
            agent: AgentState {
                running: false,
                managed: false,
                pid: None,
                config_path: None,
                binary_path: None,
                logs: Vec::new(),
            },
            config: None,
            loading: true,
            busy: false,
            dirty: false,
            status_text: "初始化".into(),
            diagnostics: None,
            diagnostics_running: false,
            capture: PacketCaptureRuntimeStatus {
                available: false,
                enabled: false,
                file: None,
            },
            capture_report: None,
            capture_loading: false,
            capture_query: cx.new(InputState::new_singleline),
            capture_min_input: cx.new(InputState::new_singleline),
            capture_direction: "all",
            capture_protocol: "all".into(),
            capture_selected: None,
            admin_inbox: Default::default(),
            admin_loading: false,
            admin_error: None,
            admin_busy: None,
            approval_request: None,
            approval_proxy_ids: Vec::new(),
            approval_days: "30".into(),
            approval_reason: String::new(),
            rejection_request: None,
            rejection_reason: String::new(),
            approval_days_input: cx.new(InputState::new_singleline),
            approval_reason_input: cx.new(InputState::new_singleline),
            rejection_reason_input: cx.new(InputState::new_singleline),
            traffic: TrafficState::empty(),
            dns_records: Vec::new(),
            dns_filter: cx.new(InputState::new_singleline),
            dns_selected: Vec::new(),
            toml_input: cx.new(InputState::new_multiline),
            config_inputs: HashMap::new(),
            rule_draft: String::new(),
            rule_group: "wildcard",
            rule_draft_input: cx.new(InputState::new_singleline),
            topbar_more_open: false,
            proxy_open: false,
            proxy_loading: false,
            proxy_switching: false,
            proxy_error: None,
            proxy_selection: crate::models::AgentProxyEntrySelection {
                entries: Vec::new(),
                selected_proxy_entry_ids: Vec::new(),
            },
            proxy_pending: Vec::new(),
            proxy_testing: None,
            proxy_speed: HashMap::new(),
            admin_pending: 0,
            rotate_open: false,
            rotate_busy: false,
            rotate_password: String::new(),
            rotate_reason: String::new(),
            rotate_password_entity: cx
                .new(|cx| crate::ui::password_input::PasswordInput::new("当前密码", cx)),
            rotate_reason_input: cx.new(InputState::new_singleline),
            toast: None,
            toast_token: 0,
        };
        view.config = view.auth.config.clone();
        let observed_prefs = view.prefs.clone();
        cx.observe(&observed_prefs, |_, _, cx| cx.notify()).detach();
        let observed_dns_filter = view.dns_filter.clone();
        cx.observe(&observed_dns_filter, |_, _, cx| cx.notify())
            .detach();
        for field in config_values::TEXT_FIELDS {
            if view.config_inputs.contains_key(field) {
                continue;
            }
            let input = cx.new(InputState::new_singleline);
            let observed = input.clone();
            cx.observe(&observed, move |view, observed, cx| {
                let value = observed.read(cx).content().to_string();
                view.set_field(
                    field,
                    crate::logic::config_toml::FieldInput::Text(value),
                    cx,
                );
            })
            .detach();
            view.config_inputs.insert(field, input);
        }
        let rotate_password = view.rotate_password_entity.clone();
        cx.subscribe(
            &rotate_password,
            |view, _, event: &crate::ui::password_input::PasswordInputEvent, cx| {
                if matches!(
                    event,
                    crate::ui::password_input::PasswordInputEvent::Changed
                ) {
                    view.rotate_password = view.rotate_password_entity.read(cx).value().to_string();
                    cx.notify();
                }
            },
        )
        .detach();
        let observed_rotate_reason = view.rotate_reason_input.clone();
        cx.observe(&observed_rotate_reason, |view, observed, cx| {
            view.rotate_reason = observed.read(cx).content().to_string();
            cx.notify();
        })
        .detach();
        let observed_days = view.approval_days_input.clone();
        cx.observe(&observed_days, |view, observed, cx| {
            view.approval_days = observed.read(cx).content().to_string();
            cx.notify();
        })
        .detach();
        let observed_approval_reason = view.approval_reason_input.clone();
        cx.observe(&observed_approval_reason, |view, observed, cx| {
            view.approval_reason = observed.read(cx).content().to_string();
            cx.notify();
        })
        .detach();
        let observed_rejection_reason = view.rejection_reason_input.clone();
        cx.observe(&observed_rejection_reason, |view, observed, cx| {
            view.rejection_reason = observed.read(cx).content().to_string();
            cx.notify();
        })
        .detach();
        let observed_query = view.capture_query.clone();
        cx.observe(&observed_query, |_, _, cx| cx.notify()).detach();
        let observed_min = view.capture_min_input.clone();
        cx.observe(&observed_min, |_, _, cx| cx.notify()).detach();
        let observed_rule_draft = view.rule_draft_input.clone();
        cx.observe(&observed_rule_draft, |view, observed, cx| {
            view.rule_draft = observed.read(cx).content().to_string();
        })
        .detach();
        let observed_toml = view.toml_input.clone();
        cx.observe(&observed_toml, |view, _, cx| {
            if !view.capabilities().can_view_raw_config || view.agent.running {
                return;
            }
            let raw = view.toml_input.read(cx).content();
            view.set_raw_config(raw.to_string(), cx);
        })
        .detach();
        view.spawn_initial_load(cx);
        view.spawn_polling(cx);
        if view
            .account()
            .map(|account| account.role == "admin")
            .unwrap_or(false)
        {
            if let Ok(inbox) = crate::app::get_agent_admin_key_request_inbox(&view.runtime) {
                view.admin_inbox = inbox;
            }
            view.refresh_admin_requests(cx);
        }
        view.spawn_capture_polling(cx);
        view
    }
}
