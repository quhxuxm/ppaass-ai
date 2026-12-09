use super::*;

impl WorkspaceView {
    pub(crate) fn run_diagnostics(&mut self, cx: &mut Context<Self>) {
        if self.diagnostics_running {
            return;
        }
        let runtime = self.runtime.clone();
        let path = self.config.as_ref().map(|config| config.path.clone());
        self.diagnostics_running = true;
        cx.notify();
        cx.spawn(
            async move |this: WeakEntity<WorkspaceView>, cx: &mut AsyncApp| {
                let result = run_connectivity_tests(runtime, path).await;
                this.update(cx, |view, cx| {
                    view.diagnostics_running = false;
                    match result {
                        Ok(report) => view.diagnostics = Some(report),
                        Err(error) => view.show_toast(ToastKind::Error, error, cx),
                    }
                    cx.notify();
                })
                .ok();
            },
        )
        .detach();
    }
    pub(crate) fn toggle_capture(&mut self, enabled: bool, cx: &mut Context<Self>) {
        if !self.capabilities().can_capture_packets {
            self.show_toast(ToastKind::Error, "当前账户没有使用抓包功能的权限", cx);
            return;
        }
        if self.busy || self.capture.enabled == enabled {
            return;
        }
        if !self.agent.running {
            self.show_toast(ToastKind::Error, "Agent 未运行，请先启动 Agent", cx);
            return;
        }
        let runtime = self.runtime.clone();
        self.busy = true;
        cx.spawn(
            async move |this: WeakEntity<WorkspaceView>, cx: &mut AsyncApp| {
                let result = set_packet_capture_enabled(runtime.clone(), enabled).await;
                let status = crate::app::get_packet_capture_runtime_status(runtime)
                    .await
                    .ok();
                this.update(cx, |view, cx| {
                    view.busy = false;
                    match result {
                        Ok(capture) => view.capture = capture,
                        Err(error) => view.show_toast(ToastKind::Error, error, cx),
                    }
                    if let Some(status) = status {
                        view.capture = status;
                    }
                    cx.notify();
                })
                .ok();
            },
        )
        .detach();
    }
    pub(crate) fn clear_capture(&mut self, cx: &mut Context<Self>) {
        let runtime = self.runtime.clone();
        let path = self.config.as_ref().map(|config| config.path.clone());
        cx.spawn(
            async move |this: WeakEntity<WorkspaceView>, cx: &mut AsyncApp| {
                let result = clear_packet_capture(runtime, path).await;
                this.update(cx, |view, cx| {
                    match result {
                        Ok(status) => {
                            view.capture = status;
                            view.show_toast(ToastKind::Success, "抓包记录已清空", cx);
                        }
                        Err(error) => view.show_toast(ToastKind::Error, error, cx),
                    }
                    cx.notify();
                })
                .ok();
            },
        )
        .detach();
    }

    pub(crate) fn refresh_capture(&mut self, cx: &mut Context<Self>) {
        if !self.capabilities().can_capture_packets || self.capture_loading {
            return;
        }
        self.capture_loading = true;
        let runtime = self.runtime.clone();
        let path = self.config.as_ref().map(|config| config.path.clone());
        cx.spawn(
            async move |this: WeakEntity<WorkspaceView>, cx: &mut AsyncApp| {
                let result = get_packet_capture(runtime, path, Some(1000)).await;
                this.update(cx, |view, cx| {
                    view.capture_loading = false;
                    match result {
                        Ok(report) => view.capture_report = Some(report),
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
