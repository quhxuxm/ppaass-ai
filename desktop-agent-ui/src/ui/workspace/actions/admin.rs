use super::*;

use crate::app::{
    approve_agent_admin_key_request_command, refresh_agent_admin_key_requests,
    reject_agent_admin_key_request_command,
};
use crate::models::{AgentAdminKeyRequestApproval, AgentAdminKeyRequestRejection};

impl WorkspaceView {
    pub(crate) fn refresh_admin_requests(&mut self, cx: &mut Context<Self>) {
        if self.admin_loading {
            return;
        }
        self.admin_loading = true;
        self.admin_error = None;
        let services = self.services.clone();
        let runtime = self.runtime.clone();
        cx.spawn(
            async move |this: WeakEntity<WorkspaceView>, cx: &mut AsyncApp| {
                let result = refresh_agent_admin_key_requests(services, runtime).await;
                this.update(cx, |view, cx| {
                    view.admin_loading = false;
                    match result {
                        Ok(inbox) => view.admin_inbox = inbox,
                        Err(error) => view.admin_error = Some(error),
                    }
                    cx.notify();
                })
                .ok();
            },
        )
        .detach();
        cx.notify();
    }

    pub(crate) fn approve_admin_request(&mut self, cx: &mut Context<Self>) {
        let Some(request_id) = self.approval_request.clone() else {
            return;
        };
        let days = self
            .approval_days
            .trim()
            .parse::<i64>()
            .unwrap_or(0)
            .clamp(1, 3650);
        let expires_at = chrono::Utc::now().timestamp() + days * 86_400;
        let reason = self.approval_reason.trim().to_string();
        if self.approval_proxy_ids.is_empty() || reason.is_empty() {
            self.show_toast(ToastKind::Error, "请选择 Proxy 地址并填写批准理由", cx);
            return;
        }
        let request = AgentAdminKeyRequestApproval {
            request_id: request_id.clone(),
            expires_at,
            proxy_address_ids: self.approval_proxy_ids.clone(),
            reason,
        };
        self.admin_busy = Some(request_id);
        let services = self.services.clone();
        let runtime = self.runtime.clone();
        cx.spawn(
            async move |this: WeakEntity<WorkspaceView>, cx: &mut AsyncApp| {
                let result =
                    approve_agent_admin_key_request_command(services, runtime, request).await;
                this.update(cx, |view, cx| {
                    view.admin_busy = None;
                    match result {
                        Ok(inbox) => {
                            view.admin_inbox = inbox;
                            view.approval_request = None;
                            view.approval_reason.clear();
                            view.show_toast(ToastKind::Success, "密钥申请已批准", cx);
                        }
                        Err(error) => {
                            view.admin_error = Some(error.clone());
                            view.show_toast(ToastKind::Error, error, cx);
                        }
                    }
                    cx.notify();
                })
                .ok();
            },
        )
        .detach();
        cx.notify();
    }

    pub(crate) fn reject_admin_request(&mut self, cx: &mut Context<Self>) {
        let Some(request_id) = self.rejection_request.clone() else {
            return;
        };
        let reason = self.rejection_reason.trim().to_string();
        if reason.is_empty() {
            self.show_toast(ToastKind::Error, "请输入拒绝理由", cx);
            return;
        }
        let request = AgentAdminKeyRequestRejection {
            request_id: request_id.clone(),
            reason,
        };
        self.admin_busy = Some(request_id);
        let services = self.services.clone();
        let runtime = self.runtime.clone();
        cx.spawn(
            async move |this: WeakEntity<WorkspaceView>, cx: &mut AsyncApp| {
                let result =
                    reject_agent_admin_key_request_command(services, runtime, request).await;
                this.update(cx, |view, cx| {
                    view.admin_busy = None;
                    match result {
                        Ok(inbox) => {
                            view.admin_inbox = inbox;
                            view.rejection_request = None;
                            view.rejection_reason.clear();
                            view.show_toast(ToastKind::Success, "密钥申请已拒绝", cx);
                        }
                        Err(error) => {
                            view.admin_error = Some(error.clone());
                            view.show_toast(ToastKind::Error, error, cx);
                        }
                    }
                    cx.notify();
                })
                .ok();
            },
        )
        .detach();
        cx.notify();
    }

    pub(crate) fn open_approval(
        &mut self,
        request_id: String,
        enabled_ids: Vec<String>,
        current_ids: Vec<String>,
        cx: &mut Context<Self>,
    ) {
        self.approval_request = Some(request_id);
        self.approval_proxy_ids = current_ids
            .into_iter()
            .filter(|id| enabled_ids.contains(id))
            .collect();
        if self.approval_proxy_ids.is_empty() {
            self.approval_proxy_ids = enabled_ids;
        }
        self.approval_days = "30".into();
        self.approval_reason.clear();
        cx.notify();
    }

    pub(crate) fn open_rejection(&mut self, request_id: String, cx: &mut Context<Self>) {
        self.rejection_request = Some(request_id);
        self.rejection_reason.clear();
        cx.notify();
    }
}
