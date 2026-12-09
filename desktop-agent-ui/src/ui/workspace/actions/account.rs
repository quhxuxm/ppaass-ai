use super::*;

impl WorkspaceView {
    pub(crate) fn logout(&mut self, cx: &mut Context<Self>) {
        let services = self.services.clone();
        let runtime = self.runtime.clone();
        self.busy = true;
        cx.notify();
        cx.spawn(
            async move |this: WeakEntity<WorkspaceView>, cx: &mut AsyncApp| {
                match crate::app::logout_agent(services, runtime).await {
                    Ok(state) => {
                        this.update(cx, |_view, cx| {
                            cx.emit(WorkspaceEvent::LoggedOut(state));
                            cx.notify();
                        })
                        .ok();
                    }
                    Err(error) => {
                        this.update(cx, |view, cx| {
                            view.busy = false;
                            view.show_toast(ToastKind::Error, error, cx);
                            cx.notify();
                        })
                        .ok();
                    }
                }
            },
        )
        .detach();
    }
    pub(crate) fn manage_account(&mut self, cx: &mut Context<Self>) {
        let services = self.services.clone();
        let runtime = self.runtime.clone();
        cx.spawn(
            async move |this: WeakEntity<WorkspaceView>, cx: &mut AsyncApp| {
                if let Err(error) = open_user_account_management(services, runtime).await {
                    this.update(cx, |view, cx| {
                        view.show_toast(
                            ToastKind::Error,
                            crate::ui::account::login_error(error, "无法打开注册和账户管理页面"),
                            cx,
                        );
                        cx.notify();
                    })
                    .ok();
                }
            },
        )
        .detach();
    }
    pub(crate) fn on_manage_account_click(
        &mut self,
        _: &ClickEvent,
        _: &mut gpui::Window,
        cx: &mut Context<Self>,
    ) {
        self.manage_account(cx);
    }
}
