use gpui::{div, prelude::*, px, AnyElement, AsyncApp, Context, Entity, WeakEntity, Window};
use gpuikit::theme::{ActiveTheme, Themeable};
use gpuikit::DefaultIcons;
use tokio::sync::mpsc::UnboundedReceiver;

use super::login::{LoginEvent, LoginView};
use super::preferences::Preferences;
use super::workspace::{WorkspaceEvent, WorkspaceView};
use crate::app::get_agent_auth_state;
use crate::models::AgentAuthState;
use crate::runtime::AgentRuntime;
use crate::services::{AppServices, UiEvent};

pub struct RootView {
    services: AppServices,
    runtime: std::sync::Arc<AgentRuntime>,
    prefs: Entity<Preferences>,
    login: Entity<LoginView>,
    workspace: Option<Entity<WorkspaceView>>,
    auth_status: Option<&'static str>,
    checking: bool,
    pending_admin_requests: usize,
    restore_requested: bool,
}

impl RootView {
    pub fn new(
        services: AppServices,
        runtime: std::sync::Arc<AgentRuntime>,
        events: UnboundedReceiver<UiEvent>,
        cx: &mut Context<Self>,
    ) -> Self {
        let prefs = cx.new(|cx| Preferences::new(services.clone(), cx));
        let login =
            cx.new(|cx| LoginView::new(services.clone(), runtime.clone(), prefs.clone(), cx));
        cx.observe(&prefs, |_, _, cx| cx.notify()).detach();
        cx.subscribe(&login, |this, _, event: &LoginEvent, cx| {
            let LoginEvent::Authenticated(state) = event;
            this.ensure_workspace(state.clone(), cx);
            cx.notify();
        })
        .detach();

        let mut root = Self {
            services,
            runtime,
            prefs,
            login,
            workspace: None,
            auth_status: None,
            checking: true,
            pending_admin_requests: 0,
            restore_requested: false,
        };
        root.spawn_auth_check(cx);
        root.spawn_event_pump(events, cx);
        root
    }

    fn spawn_auth_check(&mut self, cx: &mut Context<Self>) {
        let runtime = self.runtime.clone();
        cx.spawn(async move |this: WeakEntity<RootView>, cx: &mut AsyncApp| {
            match get_agent_auth_state(runtime).await {
                Ok(state) => {
                    this.update(cx, |root, cx| {
                        root.checking = false;
                        if state.authenticated {
                            root.ensure_workspace(state, cx);
                        }
                        cx.notify();
                    })
                    .ok();
                }
                Err(error) => {
                    tracing::warn!(%error, "检查 Agent 登录状态失败");
                    this.update(cx, |root, cx| {
                        root.checking = false;
                        root.show_login_error(format!("无法检查 Agent 登录状态：{error}"), cx);
                    })
                    .ok();
                }
            }
        })
        .detach();
    }

    fn spawn_event_pump(&mut self, mut events: UnboundedReceiver<UiEvent>, cx: &mut Context<Self>) {
        cx.spawn(async move |this: WeakEntity<RootView>, cx: &mut AsyncApp| {
            while let Some(event) = events.recv().await {
                let handled = this.update(cx, |root, cx| root.handle_event(event, cx).is_ok());
                if !matches!(handled, Ok(true)) {
                    break;
                }
            }
        })
        .detach();
    }

    fn handle_event(&mut self, event: UiEvent, cx: &mut Context<Self>) -> Result<(), ()> {
        match event {
            UiEvent::Quit => {
                cx.quit();
                return Err(());
            }
            UiEvent::ShowWindow => {
                self.restore_requested = true;
                cx.notify();
            }
            UiEvent::TrayTunState(enabled) => {
                crate::tray_setup::apply_tun_checked(enabled);
            }
            UiEvent::AuthStateUpdated(state) => {
                if state.authenticated {
                    self.ensure_workspace(state, cx);
                } else {
                    self.workspace = None;
                    if let Some(workspace) = &self.workspace {
                        let _ = workspace;
                    }
                }
                self.prefs.update(cx, |_, cx| cx.notify());
            }
            UiEvent::AuthStatus(status) => {
                self.auth_status = Some(status);
                if let Some(workspace) = self.workspace.clone() {
                    workspace.update(cx, |view, cx| {
                        view.apply_event(UiEvent::AuthStatus(status), cx)
                    });
                }
                cx.notify();
            }
            UiEvent::NotifyAdminKeyRequests(count) => {
                self.pending_admin_requests = count;
                cx.notify();
            }
            other => {
                if let Some(workspace) = self.workspace.clone() {
                    workspace.update(cx, |view, cx| view.apply_event(other, cx));
                }
            }
        }
        cx.notify();
        Ok(())
    }

    fn ensure_workspace(&mut self, state: AgentAuthState, cx: &mut Context<Self>) {
        if let Some(workspace) = &self.workspace {
            workspace.update(cx, |view, cx| view.apply_auth_state(state, cx));
            return;
        }
        let workspace = cx.new(|cx| {
            WorkspaceView::new(
                self.services.clone(),
                self.runtime.clone(),
                self.prefs.clone(),
                state,
                cx,
            )
        });
        cx.subscribe(&workspace, |this, _, event: &WorkspaceEvent, cx| {
            let WorkspaceEvent::LoggedOut(_) = event;
            this.workspace = None;
            cx.notify();
        })
        .detach();
        self.workspace = Some(workspace);
        cx.notify();
    }

    fn show_login_error(&mut self, message: String, cx: &mut Context<Self>) {
        let login = self.login.clone();
        login.update(cx, |view, cx| view.show_error(message, cx));
        cx.notify();
    }

    fn loading(&self, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme();
        let fg_muted = theme.fg_muted();
        let accent = theme.accent();
        div()
            .size_full()
            .flex()
            .items_center()
            .justify_center()
            .gap_3()
            .text_color(fg_muted)
            .child(DefaultIcons::reload().size(px(18.0)).text_color(accent))
            .child("正在检查登录状态…")
            .into_any_element()
    }
}

impl Render for RootView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.restore_requested {
            self.restore_requested = false;
            window.activate_window();
            window.request_attention();
        }
        let theme = cx.theme();
        let bg = theme.bg();
        let fg = theme.fg();
        let content: AnyElement = if let Some(workspace) = &self.workspace {
            workspace.clone().into_any_element()
        } else if self.checking {
            self.loading(cx)
        } else {
            self.login.clone().into_any_element()
        };
        div().size_full().bg(bg).text_color(fg).child(content)
    }
}
