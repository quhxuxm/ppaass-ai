use super::*;

use crate::app::{
    get_agent_proxy_entries, select_agent_proxy_entry_command, speed_test_agent_proxy_entry,
};
use crate::models::AgentProxyEntrySpeedResult;

fn speed_summary(result: &AgentProxyEntrySpeedResult) -> String {
    let mbps = (result.bytes_per_second as f64 * 8.0) / 1_000_000.0;
    let rate = if mbps >= 100.0 {
        format!("{mbps:.0}")
    } else {
        format!("{mbps:.1}")
    };
    format!("{rate} Mbps · {} ms", result.latency_ms.max(1))
}

impl WorkspaceView {
    pub(crate) fn open_proxy_dialog(&mut self, cx: &mut Context<Self>) {
        self.proxy_open = true;
        self.proxy_error = None;
        self.proxy_pending = self.proxy_selection.selected_proxy_entry_ids.clone();
        self.refresh_proxy_entries(cx);
        cx.notify();
    }

    pub(crate) fn close_proxy_dialog(&mut self, cx: &mut Context<Self>) {
        if self.proxy_switching {
            return;
        }
        self.proxy_open = false;
        self.proxy_error = None;
        self.proxy_pending = self.proxy_selection.selected_proxy_entry_ids.clone();
        cx.notify();
    }

    fn refresh_proxy_entries(&mut self, cx: &mut Context<Self>) {
        if self.proxy_loading {
            return;
        }
        self.proxy_loading = true;
        let runtime = self.runtime.clone();
        cx.spawn(
            async move |this: WeakEntity<WorkspaceView>, cx: &mut AsyncApp| {
                let result = get_agent_proxy_entries(runtime).await;
                this.update(cx, |view, cx| {
                    view.proxy_loading = false;
                    match result {
                        Ok(selection) => {
                            view.proxy_pending = selection.selected_proxy_entry_ids.clone();
                            view.proxy_selection = selection;
                            view.proxy_error = None;
                        }
                        Err(error) => view.proxy_error = Some(error),
                    }
                    cx.notify();
                })
                .ok();
            },
        )
        .detach();
        cx.notify();
    }

    pub(crate) fn toggle_proxy_entry(&mut self, id: String, cx: &mut Context<Self>) {
        if self.proxy_switching {
            return;
        }
        if self.proxy_pending.iter().any(|item| item == &id) {
            if self.proxy_pending.len() == 1 {
                self.proxy_error = Some("至少需要选择一个 Proxy Entry".to_string());
                cx.notify();
                return;
            }
            self.proxy_pending.retain(|item| item != &id);
        } else {
            self.proxy_pending.push(id);
        }
        self.proxy_error = None;
        cx.notify();
    }

    pub(crate) fn confirm_proxy_selection(&mut self, cx: &mut Context<Self>) {
        if self.proxy_switching {
            return;
        }
        let changed = self.proxy_pending.len()
            != self.proxy_selection.selected_proxy_entry_ids.len()
            || self
                .proxy_pending
                .iter()
                .any(|id| !self.proxy_selection.selected_proxy_entry_ids.contains(id));
        if self.proxy_pending.is_empty() || !changed {
            return;
        }
        self.proxy_switching = true;
        self.proxy_error = None;
        let services = self.services.clone();
        let runtime = self.runtime.clone();
        let ids = self.proxy_pending.clone();
        cx.spawn(
            async move |this: WeakEntity<WorkspaceView>, cx: &mut AsyncApp| {
                let result = select_agent_proxy_entry_command(services, runtime, ids).await;
                this.update(cx, |view, cx| {
                    view.proxy_switching = false;
                    match result {
                        Ok(selection) => {
                            view.proxy_selection = selection;
                            view.proxy_pending =
                                view.proxy_selection.selected_proxy_entry_ids.clone();
                            view.proxy_open = false;
                            view.refresh_agent_state(cx);
                            view.show_toast(ToastKind::Success, "Proxy Entry 已更新", cx);
                        }
                        Err(error) => {
                            view.proxy_error = Some(error);
                            view.refresh_proxy_entries(cx);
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

    pub(crate) fn speed_test_proxy_entry(&mut self, id: String, cx: &mut Context<Self>) {
        if self.proxy_testing.is_some() || self.proxy_switching {
            return;
        }
        self.proxy_testing = Some(id.clone());
        self.proxy_speed.remove(&id);
        self.proxy_error = None;
        let runtime = self.runtime.clone();
        cx.spawn(
            async move |this: WeakEntity<WorkspaceView>, cx: &mut AsyncApp| {
                let result = speed_test_agent_proxy_entry(runtime, id.clone()).await;
                this.update(cx, |view, cx| {
                    view.proxy_testing = None;
                    match result {
                        Ok(result) => {
                            view.proxy_speed.insert(id, speed_summary(&result));
                        }
                        Err(error) => {
                            view.proxy_speed
                                .insert(id, "测速失败 · 点击重试".to_string());
                            view.proxy_error = Some(error);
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
}
