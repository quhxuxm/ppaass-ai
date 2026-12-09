use gpui::{
    div, prelude::*, px, App, AppContext, AsyncApp, ClickEvent, Context, Entity, WeakEntity, Window,
};
use gpuikit::elements::alert::alert;
use gpuikit::elements::checkbox::{checkbox, Checkbox, CheckboxChanged};
use gpuikit::elements::text_field::text_field;
use gpuikit::input::{InputState, InputStateEvent, SubmitOn};
use gpuikit::theme::{ActiveTheme, Themeable};
use gpuikit::DefaultIcons;

use super::account::{login_error, login_form_valid};
use super::password_input::{PasswordInput, PasswordInputEvent};
use super::preferences::Preferences;
use super::remembered::{self, RememberedLogin};
use super::widgets::{accent_button, ghost_button};
use crate::app::login_and_provision_agent;
use crate::models::{AgentAuthState, AgentLoginRequest};
use crate::runtime::AgentRuntime;
use crate::services::AppServices;

pub enum LoginEvent {
    Authenticated(AgentAuthState),
}

impl gpui::EventEmitter<LoginEvent> for LoginView {}

mod card;

pub struct LoginView {
    services: AppServices,
    runtime: std::sync::Arc<AgentRuntime>,
    prefs: Entity<Preferences>,
    username: Entity<InputState>,
    password: Entity<PasswordInput>,
    remember: Entity<Checkbox>,
    remember_checked: bool,
    error: Option<String>,
    busy: bool,
    account_busy: bool,
}

impl LoginView {
    pub fn new(
        services: AppServices,
        runtime: std::sync::Arc<AgentRuntime>,
        prefs: Entity<Preferences>,
        cx: &mut Context<Self>,
    ) -> Self {
        let remembered = remembered::load_remembered_login();
        let username = cx.new(|cx| {
            let mut state = InputState::new_singleline(cx).submit_on(SubmitOn::Enter);
            if let Some(login) = remembered.as_ref() {
                state.set_content_silent(login.username.clone(), cx);
            }
            state
        });
        let password = cx.new(|cx| PasswordInput::new("至少 8 位", cx));
        if let Some(login) = remembered.as_ref() {
            password.update(cx, |input, cx| input.set_value(login.password.clone(), cx));
        }
        let remember = cx.new(|_| checkbox("remember-login", remembered.is_some()));
        let remember_checked = remembered.is_some();

        cx.observe(&prefs, |_, _, cx| cx.notify()).detach();
        cx.subscribe(&remember, |this, _, event: &CheckboxChanged, cx| {
            this.remember_checked = event.checked;
            cx.notify();
        })
        .detach();
        cx.subscribe(&password, |this, _, event: &PasswordInputEvent, cx| {
            if matches!(event, PasswordInputEvent::Submitted) {
                this.submit(cx);
            }
        })
        .detach();
        cx.subscribe(&username, |this, _, event: &InputStateEvent, cx| {
            if matches!(event, InputStateEvent::Submit) {
                this.submit(cx);
            }
        })
        .detach();

        Self {
            services,
            runtime,
            prefs,
            username,
            password,
            remember,
            remember_checked,
            error: None,
            busy: false,
            account_busy: false,
        }
    }

    fn set_error(&mut self, message: impl Into<String>, cx: &mut Context<Self>) {
        self.error = Some(message.into());
        cx.notify();
    }

    pub fn show_error(&mut self, message: impl Into<String>, cx: &mut Context<Self>) {
        self.set_error(message, cx);
    }

    fn prefs<'a>(&'a self, cx: &'a App) -> &'a Preferences {
        self.prefs.read(cx)
    }

    fn submit(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let username = self.username.read(cx).content().trim().to_string();
        let password = self.password.read(cx).value().to_string();
        if !login_form_valid(&username, &password) {
            let prefs = self.prefs(cx);
            let message = if username.is_empty() {
                prefs.text("请输入用户名")
            } else {
                prefs.text("密码至少需要 8 位")
            };
            self.set_error(message, cx);
            return;
        }
        self.busy = true;
        self.error = None;
        cx.notify();

        let services = self.services.clone();
        let runtime = self.runtime.clone();
        let remember_checked = self.remember_checked;
        cx.spawn(
            async move |this: WeakEntity<LoginView>, cx: &mut AsyncApp| {
                let request = AgentLoginRequest { username, password };
                let result = login_and_provision_agent(services, runtime, request).await;
                this.update(cx, |view, cx| match result {
                    Ok(state) => {
                        view.busy = false;
                        view.apply_remembered(remember_checked, cx);
                        cx.emit(LoginEvent::Authenticated(state));
                        cx.notify();
                    }
                    Err(error) => {
                        view.busy = false;
                        view.set_error(login_error(error, "登录或应用 Agent 凭据失败"), cx);
                    }
                })
                .ok();
            },
        )
        .detach();
    }

    fn apply_remembered(&self, remember: bool, cx: &mut App) {
        let username = self.username.read(cx).content().trim().to_string();
        let password = self.password.read(cx).value().to_string();
        if remember {
            remembered::save_remembered_login(&RememberedLogin { username, password });
        } else {
            remembered::clear_remembered_login();
        }
    }

    fn manage_account(&mut self, cx: &mut Context<Self>) {
        if self.busy || self.account_busy {
            return;
        }
        self.account_busy = true;
        self.error = None;
        cx.notify();
        let services = self.services.clone();
        let runtime = self.runtime.clone();
        cx.spawn(
            async move |this: WeakEntity<LoginView>, cx: &mut AsyncApp| {
                let result = crate::app::open_user_account_management(services, runtime).await;
                this.update(cx, |view, cx| {
                    view.account_busy = false;
                    if let Err(error) = result {
                        let message = view.prefs(cx).text("无法打开注册和账户管理页面");
                        view.set_error(login_error(error, &message), cx);
                    } else {
                        cx.notify();
                    }
                })
                .ok();
            },
        )
        .detach();
    }
}

impl Render for LoginView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let bg = theme.bg();
        let fg = theme.fg();
        let accent = theme.accent();
        div()
            .size_full()
            .flex()
            .items_center()
            .justify_center()
            .bg(bg)
            .text_color(fg)
            .child(
                div()
                    .absolute()
                    .top(px(-120.0))
                    .left(px(-80.0))
                    .size(px(340.0))
                    .rounded_full()
                    .bg(accent.opacity(0.08)),
            )
            .child(
                div()
                    .absolute()
                    .bottom(px(-140.0))
                    .right(px(-60.0))
                    .size(px(380.0))
                    .rounded_full()
                    .bg(accent.opacity(0.06)),
            )
            .child(self.login_card(cx))
    }
}
