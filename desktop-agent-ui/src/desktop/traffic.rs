use leptos::prelude::*;
use serde_json::json;

use crate::bridge::invoke;
use crate::formatters::{format_bytes, local_hour};
use crate::models::{DnsResolutionRecord, NetworkTrafficSnapshot};
use crate::state::{AppState, TrafficState};

pub async fn refresh_dns(state: AppState) {
    if !crate::bridge::has_tauri() {
        return;
    }
    if let Ok(records) =
        invoke::<Vec<DnsResolutionRecord>>("get_dns_resolution_records", json!({})).await
    {
        state.dns_records.set(records);
    }
}

pub async fn refresh_traffic(state: AppState) {
    if !crate::bridge::has_tauri() {
        return;
    }
    let Ok(snapshot) =
        invoke::<NetworkTrafficSnapshot>("get_network_traffic_snapshot", json!({})).await
    else {
        return;
    };
    let mut traffic = state.traffic.get_untracked();
    let previous = traffic.snapshot.clone();
    if let Some(previous) = previous {
        if snapshot.sampled_at_ms > previous.sampled_at_ms {
            let elapsed = (snapshot.sampled_at_ms - previous.sampled_at_ms) as f64 / 1000.0;
            traffic.download_bps = per_second(
                snapshot.total_received_bytes,
                previous.total_received_bytes,
                elapsed,
            );
            traffic.upload_bps = per_second(
                snapshot.total_transmitted_bytes,
                previous.total_transmitted_bytes,
                elapsed,
            );
        }
    }
    update_hourly(&mut traffic, &snapshot);
    traffic.snapshot = Some(snapshot);
    state.traffic.set(traffic);
}

fn per_second(current: u64, previous: u64, elapsed: f64) -> u64 {
    if elapsed <= 0.0 || current < previous {
        return 0;
    }
    ((current - previous) as f64 / elapsed).round() as u64
}

fn update_hourly(traffic: &mut TrafficState, snapshot: &NetworkTrafficSnapshot) {
    let today = crate::formatters::local_date_key();
    if traffic.date != today {
        traffic.date = today;
        traffic.hourly_download = [0; 24];
        traffic.hourly_upload = [0; 24];
        traffic.last_received = snapshot.total_received_bytes;
        traffic.last_transmitted = snapshot.total_transmitted_bytes;
        traffic.last_sampled_at_ms = snapshot.sampled_at_ms;
    }
    let elapsed = snapshot
        .sampled_at_ms
        .saturating_sub(traffic.last_sampled_at_ms);
    if elapsed > 0
        && elapsed <= 90_000
        && snapshot.total_received_bytes >= traffic.last_received
        && snapshot.total_transmitted_bytes >= traffic.last_transmitted
    {
        let hour = local_hour() as usize;
        if hour < 24 {
            traffic.hourly_download[hour] += snapshot.total_received_bytes - traffic.last_received;
            traffic.hourly_upload[hour] +=
                snapshot.total_transmitted_bytes - traffic.last_transmitted;
        }
    }
    traffic.last_received = snapshot.total_received_bytes;
    traffic.last_transmitted = snapshot.total_transmitted_bytes;
    traffic.last_sampled_at_ms = snapshot.sampled_at_ms;
    traffic.day_download_bytes = traffic.hourly_download.iter().sum();
    traffic.day_upload_bytes = traffic.hourly_upload.iter().sum();
}

pub fn traffic_summary(state: AppState) -> (String, String, String, String) {
    let traffic = state.traffic.get();
    (
        format_bytes(traffic.day_download_bytes),
        format_bytes(traffic.day_upload_bytes),
        format!("{}/s", format_bytes(traffic.download_bps)),
        format!("{}/s", format_bytes(traffic.upload_bps)),
    )
}
