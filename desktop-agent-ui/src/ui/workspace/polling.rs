use std::time::Duration;

use gpui::{AsyncApp, Context, WeakEntity};

use super::WorkspaceView;
use crate::app::{
    get_agent_state, get_dns_resolution_records, get_network_traffic_snapshot,
    get_packet_capture_runtime_status, load_agent_config,
};
use crate::logic::traffic::{
    day_totals, ensure_traffic_baseline, ensure_traffic_hourly_store, traffic_rates,
    update_hourly_traffic, TrafficTotals,
};
use crate::models::NetworkTrafficSnapshot;

pub(super) fn current_hour() -> u32 {
    use chrono::Timelike;
    chrono::Local::now().hour()
}

impl WorkspaceView {
    pub(super) fn spawn_initial_load(&mut self, cx: &mut Context<Self>) {
        let services = self.services.clone();
        let runtime = self.runtime.clone();
        let existing_path = self.config.as_ref().map(|config| config.path.clone());
        cx.spawn(
            async move |this: WeakEntity<WorkspaceView>, cx: &mut AsyncApp| {
                let loaded =
                    load_agent_config(services, runtime.clone(), existing_path.clone()).await;
                this.update(cx, |view, cx| {
                    match loaded {
                        Ok(config) => {
                            view.config = Some(config);
                            view.dirty = false;
                            view.status_text = "就绪".into();
                            view.sync_config_inputs(cx);
                        }
                        Err(_) if existing_path.is_none() => {}
                        Err(error) => {
                            view.status_text = "配置异常".into();
                            view.show_toast(super::ToastKind::Error, error, cx);
                        }
                    }
                    view.loading = false;
                    cx.notify();
                })
                .ok();
                if let Ok(state) = get_agent_state(runtime.clone()).await {
                    this.update(cx, |view, cx| view.apply_agent_state(state, cx))
                        .ok();
                }
                if let Ok(capture) = get_packet_capture_runtime_status(runtime).await {
                    this.update(cx, |view, cx| {
                        view.capture = capture;
                        cx.notify();
                    })
                    .ok();
                }
                this.update(cx, |view, cx| view.refresh_traffic(cx)).ok();
                this.update(cx, |view, cx| view.refresh_dns(cx)).ok();
            },
        )
        .detach();
    }

    pub(super) fn spawn_capture_polling(&mut self, cx: &mut Context<Self>) {
        let capture = cx.spawn(
            async move |this: WeakEntity<WorkspaceView>, cx: &mut AsyncApp| loop {
                cx.background_executor()
                    .timer(Duration::from_millis(1500))
                    .await;
                let Ok((active, loading, allowed)) = this.read_with(cx, |view, _| {
                    (
                        view.active_tab == super::Tab::Capture,
                        view.capture_loading,
                        view.capabilities().can_capture_packets,
                    )
                }) else {
                    break;
                };
                if active && !loading && allowed {
                    this.update(cx, |view, cx| view.refresh_capture(cx)).ok();
                }
            },
        );
        capture.detach();
    }

    pub(super) fn spawn_polling(&mut self, cx: &mut Context<Self>) {
        let agent = cx.spawn(
            async move |this: WeakEntity<WorkspaceView>, cx: &mut AsyncApp| loop {
                cx.background_executor()
                    .timer(Duration::from_millis(1200))
                    .await;
                let Some(runtime) = this.update(cx, |view, _| view.runtime.clone()).ok() else {
                    break;
                };
                let busy = this.read_with(cx, |view, _| view.busy).unwrap_or(true);
                if !busy {
                    if let Ok(state) = get_agent_state(runtime).await {
                        this.update(cx, |view, cx| view.apply_agent_state(state, cx))
                            .ok();
                    }
                }
            },
        );
        agent.detach();

        let traffic = cx.spawn(
            async move |this: WeakEntity<WorkspaceView>, cx: &mut AsyncApp| loop {
                cx.background_executor()
                    .timer(Duration::from_millis(1000))
                    .await;
                let Ok((runtime, busy)) =
                    this.read_with(cx, |view, _| (view.runtime.clone(), view.busy))
                else {
                    break;
                };
                if busy {
                    continue;
                }
                if let Ok(snapshot) = get_network_traffic_snapshot(runtime).await {
                    this.update(cx, |view, cx| view.update_traffic(snapshot, cx))
                        .ok();
                }
            },
        );
        traffic.detach();

        let config = cx.spawn(
            async move |this: WeakEntity<WorkspaceView>, cx: &mut AsyncApp| loop {
                cx.background_executor()
                    .timer(Duration::from_millis(1000))
                    .await;
                let Ok((services, runtime, path, dirty)) = this.read_with(cx, |view, _| {
                    (
                        view.services.clone(),
                        view.runtime.clone(),
                        view.config.as_ref().map(|config| config.path.clone()),
                        view.dirty || view.busy,
                    )
                }) else {
                    break;
                };
                if dirty {
                    continue;
                }
                let Some(path) = path else { continue };
                let loaded = load_agent_config(services, runtime, Some(path)).await;
                if let Ok(loaded) = loaded {
                    this.update(cx, |view, cx| {
                        let changed = view
                            .config
                            .as_ref()
                            .map(|current| current.path != loaded.path || current.raw != loaded.raw)
                            .unwrap_or(true);
                        if changed && !view.dirty {
                            view.apply_config(loaded, false, cx);
                        }
                    })
                    .ok();
                }
            },
        );
        config.detach();

        let dns = cx.spawn(
            async move |this: WeakEntity<WorkspaceView>, cx: &mut AsyncApp| loop {
                cx.background_executor()
                    .timer(Duration::from_millis(2500))
                    .await;
                let Ok((runtime, busy)) =
                    this.read_with(cx, |view, _| (view.runtime.clone(), view.busy))
                else {
                    break;
                };
                if busy {
                    continue;
                }
                if let Ok(records) = get_dns_resolution_records(runtime).await {
                    this.update(cx, |view, cx| {
                        view.dns_records = records;
                        cx.notify();
                    })
                    .ok();
                }
            },
        );
        dns.detach();
    }

    pub(super) fn refresh_agent_state(&mut self, cx: &mut Context<Self>) {
        let runtime = self.runtime.clone();
        cx.spawn(
            async move |this: WeakEntity<WorkspaceView>, cx: &mut AsyncApp| {
                if let Ok(state) = get_agent_state(runtime).await {
                    this.update(cx, |view, cx| view.apply_agent_state(state, cx))
                        .ok();
                }
            },
        )
        .detach();
    }

    pub(super) fn refresh_traffic(&mut self, cx: &mut Context<Self>) {
        let runtime = self.runtime.clone();
        cx.spawn(
            async move |this: WeakEntity<WorkspaceView>, cx: &mut AsyncApp| {
                if let Ok(snapshot) = get_network_traffic_snapshot(runtime).await {
                    this.update(cx, |view, cx| view.update_traffic(snapshot, cx))
                        .ok();
                }
            },
        )
        .detach();
    }

    pub(super) fn refresh_dns(&mut self, cx: &mut Context<Self>) {
        let runtime = self.runtime.clone();
        cx.spawn(
            async move |this: WeakEntity<WorkspaceView>, cx: &mut AsyncApp| {
                if let Ok(records) = get_dns_resolution_records(runtime).await {
                    this.update(cx, |view, cx| {
                        view.dns_records = records;
                        cx.notify();
                    })
                    .ok();
                }
            },
        )
        .detach();
    }

    pub(super) fn update_traffic(
        &mut self,
        snapshot: NetworkTrafficSnapshot,
        cx: &mut Context<Self>,
    ) {
        let totals = TrafficTotals {
            received_bytes: snapshot.total_received_bytes,
            transmitted_bytes: snapshot.total_transmitted_bytes,
            sampled_at_ms: snapshot.sampled_at_ms,
        };
        self.traffic.baseline = Some(ensure_traffic_baseline(
            self.traffic.baseline.as_ref(),
            &totals,
        ));
        self.traffic.hourly = ensure_traffic_hourly_store(Some(&self.traffic.hourly), &totals);
        let rates = traffic_rates(self.traffic.previous.as_ref(), &totals);
        self.traffic.download_bps = rates.0;
        self.traffic.upload_bps = rates.1;
        update_hourly_traffic(&mut self.traffic.hourly, &totals, current_hour());
        let (download, upload) = day_totals(&self.traffic.hourly);
        self.traffic.day_download_bytes = download;
        self.traffic.day_upload_bytes = upload;
        self.traffic.previous = Some(totals);
        self.traffic.snapshot = Some(snapshot);
        cx.notify();
    }
}
