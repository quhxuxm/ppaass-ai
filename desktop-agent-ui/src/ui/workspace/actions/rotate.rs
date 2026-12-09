use super::*;

use crate::app::rotate_agent_key;
use crate::models::AgentKeyRotationRequest;
use crate::ui::remembered::load_remembered_login;

impl WorkspaceView {
    pub(crate) fn open_rotate_dialog(&mut self, cx: &mut Context<Self>) {
        let remembered = load_remembered_login();
        let username = self.account().map(|account| account.username.clone());
        let password = remembered
            .filter(|login| Some(login.username.clone()) == username)
            .map(|login| login.password)
            .unwrap_or_default();
        self.rotate_password = password.clone();
        self.rotate_reason.clear();
        self.rotate_password_entity
            .update(cx, |input, cx| input.set_value(password.clone(), cx));
        self.rotate_reason_input
            .update(cx, |input, cx| input.set_content_silent("", cx));
        self.rotate_open = true;
        self.rotate_busy = false;
        cx.notify();
    }

    pub(crate) fn close_rotate_dialog(&mut self, cx: &mut Context<Self>) {
        if self.rotate_busy {
            return;
        }
        self.rotate_open = false;
        self.rotate_password.clear();
        self.rotate_reason.clear();
        self.rotate_password_entity
            .update(cx, |input, cx| input.set_value("", cx));
        self.rotate_reason_input
            .update(cx, |input, cx| input.set_content_silent("", cx));
        cx.notify();
    }

    pub(crate) fn confirm_key_rotation(&mut self, cx: &mut Context<Self>) {
        if self.rotate_busy {
            return;
        }
        let password = self.rotate_password.clone();
        if password.len() < 8 {
            self.show_toast(ToastKind::Error, "请输入当前密码", cx);
            return;
        }
        let reason = self.rotate_reason.trim().to_string();
        if self
            .account()
            .map(|account| account.role == "admin")
            .unwrap_or(false)
            && reason.is_empty()
        {
            self.show_toast(ToastKind::Error, "管理员重新生成密钥必须填写操作原因", cx);
            return;
        }
        let request = AgentKeyRotationRequest {
            password,
            reason: (!reason.is_empty()).then_some(reason),
        };
        self.rotate_busy = true;
        let services = self.services.clone();
        let runtime = self.runtime.clone();
        cx.spawn(
            async move |this: WeakEntity<WorkspaceView>, cx: &mut AsyncApp| {
                let result = rotate_agent_key(services, runtime, request).await;
                this.update(cx, |view, cx| {
                    view.rotate_busy = false;
                    match result {
                        Ok(state) => {
                            view.rotate_open = false;
                            view.rotate_password.clear();
                            view.rotate_reason.clear();
                            view.rotate_password_entity
                                .update(cx, |input, cx| input.set_value("", cx));
                            view.rotate_reason_input
                                .update(cx, |input, cx| input.set_content_silent("", cx));
                            view.apply_auth_state(state, cx);
                            view.show_toast(ToastKind::Success, "新密钥已生成并应用到 Agent", cx);
                        }
                        Err(error) => view.show_toast(ToastKind::Error, error, cx),
                    }
                    cx.notify();
                })
                .ok();
            },
        )
        .detach();
        cx.notify();
    }
}
