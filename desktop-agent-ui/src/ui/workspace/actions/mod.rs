mod account;
mod admin;
mod proxy;
mod rotate;
mod rules;
mod tools;

use std::time::Duration;

use gpui::{AsyncApp, ClickEvent, Context, WeakEntity};

use super::{Tab, ToastKind, WorkspaceEvent, WorkspaceView};
use crate::app::{
    clear_packet_capture, get_agent_state, get_packet_capture, load_agent_config,
    load_default_agent_config, open_user_account_management, run_connectivity_tests,
    save_agent_config, save_agent_config_summary, set_packet_capture_enabled, start_agent,
    stop_agent,
};
use crate::logic::config_toml::{redact_managed_identity_from_toml, FieldInput};
use crate::logic::direct_rules::{normalize_rules, parse_rule_input};

impl WorkspaceView {
    pub(super) fn set_tab(&mut self, tab: Tab, cx: &mut Context<Self>) {
        if self.active_tab != tab && self.visible_tabs().contains(&tab) {
            self.active_tab = tab;
            cx.notify();
        }
    }

    pub(super) fn ensure_config_editable(&mut self, notify: bool, cx: &mut Context<Self>) -> bool {
        if !self.agent.running {
            return true;
        }
        if notify {
            self.show_toast(ToastKind::Error, "代理运行中，停止后再修改配置", cx);
        }
        false
    }

    pub(super) fn set_field(&mut self, field: &str, input: FieldInput, cx: &mut Context<Self>) {
        if self.config.is_none() || !self.ensure_config_editable(false, cx) {
            return;
        }
        let coerced = match crate::logic::config_toml::coerce_field(field, input) {
            Ok(value) => value,
            Err(error) => {
                self.show_toast(ToastKind::Error, error, cx);
                return;
            }
        };
        let can_view_raw = self.capabilities().can_view_raw_config;
        let Some(config) = self.config.as_mut() else {
            return;
        };
        super::summary_fields::apply_summary_field(&mut config.summary, field, &coerced);
        if field == "runtime_threads" {
            if let crate::logic::config_toml::ConfigFieldValue::Number(value) = coerced {
                config.summary.effective_runtime_threads = value.max(0) as usize;
            }
        }
        if can_view_raw {
            if let Some(raw) =
                crate::logic::config_toml::apply_field_to_toml(&config.raw, field, &coerced)
            {
                config.raw = raw;
            }
        }
        self.diagnostics = None;
        self.dirty = true;
        cx.notify();
    }

    pub(super) fn set_raw_config(&mut self, raw: String, cx: &mut Context<Self>) {
        if self.config.is_none()
            || !self.capabilities().can_view_raw_config
            || !self.ensure_config_editable(false, cx)
        {
            return;
        }
        let editable = redact_managed_identity_from_toml(&raw);
        let summary = crate::config::summarize_config(&editable).ok();
        if let Some(config) = self.config.as_mut() {
            config.raw = editable;
            if let Some(summary) = summary {
                config.summary = summary;
            }
        }
        self.dirty = true;
        cx.notify();
    }

    pub(super) fn save_config(&mut self, cx: &mut Context<Self>) {
        let Some(config) = self.config.clone() else {
            return;
        };
        if !self.ensure_config_editable(true, cx) || self.busy {
            return;
        }
        let services = self.services.clone();
        let runtime = self.runtime.clone();
        let can_view_raw = self.capabilities().can_view_raw_config;
        self.busy = true;
        cx.notify();
        cx.spawn(
            async move |this: WeakEntity<WorkspaceView>, cx: &mut AsyncApp| {
                let result = if can_view_raw {
                    save_agent_config(services, runtime, config.path, config.raw).await
                } else {
                    save_agent_config_summary(services, runtime, config.path, config.summary).await
                };
                this.update(cx, |view, cx| {
                    view.busy = false;
                    match result {
                        Ok(loaded) => {
                            let path = crate::logic::formatters::short_path(Some(&loaded.path));
                            view.config = Some(loaded);
                            view.dirty = false;
                            view.show_toast(ToastKind::Success, format!("已保存到 {path}"), cx);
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

    pub(super) fn reload_all(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let services = self.services.clone();
        let runtime = self.runtime.clone();
        let path = self.config.as_ref().map(|config| config.path.clone());
        self.busy = true;
        cx.notify();
        cx.spawn(
            async move |this: WeakEntity<WorkspaceView>, cx: &mut AsyncApp| {
                let loaded = load_agent_config(services, runtime.clone(), path).await;
                let state = get_agent_state(runtime).await.ok();
                this.update(cx, |view, cx| {
                    view.busy = false;
                    match loaded {
                        Ok(config) => {
                            view.config = Some(config);
                            view.dirty = false;
                            view.diagnostics = None;
                            view.show_toast(ToastKind::Success, "已重新载入", cx);
                        }
                        Err(error) => view.show_toast(ToastKind::Error, error, cx),
                    }
                    if let Some(state) = state {
                        view.agent = state;
                    }
                    cx.notify();
                })
                .ok();
            },
        )
        .detach();
    }

    pub(super) fn restore_default_config(&mut self, cx: &mut Context<Self>) {
        let Some(config) = self.config.clone() else {
            return;
        };
        if !self.ensure_config_editable(true, cx) || self.busy {
            return;
        }
        if !self.capabilities().can_view_raw_config {
            self.show_toast(
                ToastKind::Error,
                "当前账户没有查看原始配置的权限，无法恢复完整默认配置",
                cx,
            );
            return;
        }
        let services = self.services.clone();
        let runtime = self.runtime.clone();
        self.busy = true;
        cx.notify();
        cx.spawn(
            async move |this: WeakEntity<WorkspaceView>, cx: &mut AsyncApp| {
                let result = load_default_agent_config(services, runtime, Some(config.path)).await;
                this.update(cx, |view, cx| {
                    view.busy = false;
                    match result {
                        Ok(loaded) => {
                            view.config = Some(loaded);
                            view.rule_draft.clear();
                            view.diagnostics = None;
                            view.dirty = true;
                            view.show_toast(ToastKind::Success, "已恢复默认配置，保存后生效", cx);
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

    pub(super) fn start_agent(&mut self, cx: &mut Context<Self>) {
        let Some(config) = self.config.clone() else {
            return;
        };
        if self.busy {
            return;
        }
        let services = self.services.clone();
        let runtime = self.runtime.clone();
        let can_view_raw = self.capabilities().can_view_raw_config;
        let dirty = self.dirty;
        self.busy = true;
        cx.notify();
        cx.spawn(
            async move |this: WeakEntity<WorkspaceView>, cx: &mut AsyncApp| {
                let mut saved = None;
                if dirty {
                    let result = if can_view_raw {
                        save_agent_config(
                            services,
                            runtime.clone(),
                            config.path.clone(),
                            config.raw,
                        )
                        .await
                    } else {
                        save_agent_config_summary(
                            services,
                            runtime.clone(),
                            config.path.clone(),
                            config.summary,
                        )
                        .await
                    };
                    match result {
                        Ok(loaded) => saved = Some(loaded),
                        Err(error) => {
                            this.update(cx, |view, cx| {
                                view.busy = false;
                                view.show_toast(ToastKind::Error, error, cx);
                                cx.notify();
                            })
                            .ok();
                            return;
                        }
                    }
                }
                let result = start_agent(runtime.clone(), config.path).await;
                if result.is_ok() {
                    cx.background_executor()
                        .timer(Duration::from_millis(1800))
                        .await;
                }
                let state = get_agent_state(runtime).await.ok();
                this.update(cx, |view, cx| {
                    view.busy = false;
                    if let Some(loaded) = saved {
                        view.config = Some(loaded);
                        view.dirty = false;
                    }
                    if let Some(state) = state {
                        view.agent = state;
                    }
                    match result {
                        Ok(_) if view.agent.running => {
                            view.show_toast(ToastKind::Success, "代理已启动", cx)
                        }
                        Ok(_) => {
                            let message = view
                                .agent
                                .logs
                                .last()
                                .cloned()
                                .unwrap_or_else(|| "代理启动失败".into());
                            view.show_toast(ToastKind::Error, message, cx)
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

    pub(super) fn stop_agent(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let runtime = self.runtime.clone();
        self.busy = true;
        cx.notify();
        cx.spawn(
            async move |this: WeakEntity<WorkspaceView>, cx: &mut AsyncApp| {
                let result = stop_agent(runtime).await;
                this.update(cx, |view, cx| {
                    view.busy = false;
                    match result {
                        Ok(state) => {
                            view.agent = state;
                            if !view.agent.running {
                                view.capture = crate::models::PacketCaptureRuntimeStatus {
                                    available: false,
                                    enabled: false,
                                    file: None,
                                };
                                view.show_toast(ToastKind::Success, "代理已停止", cx);
                            } else {
                                view.show_toast(ToastKind::Error, "代理仍在运行", cx);
                            }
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
}
