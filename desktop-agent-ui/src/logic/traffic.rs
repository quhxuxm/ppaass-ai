use serde::{Deserialize, Serialize};

use super::formatters::local_date_key;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrafficBaseline {
    pub date: String,
    pub received: u64,
    pub transmitted: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrafficHourBucket {
    pub hour: u32,
    pub download_bytes: u64,
    pub upload_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrafficHourlyStore {
    pub date: String,
    pub last_received: u64,
    pub last_transmitted: u64,
    pub last_sampled_at_ms: u128,
    pub buckets: Vec<TrafficHourBucket>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrafficTotals {
    pub received_bytes: u64,
    pub transmitted_bytes: u64,
    pub sampled_at_ms: u128,
}

pub fn empty_traffic_buckets() -> Vec<TrafficHourBucket> {
    (0..24)
        .map(|hour| TrafficHourBucket {
            hour,
            download_bytes: 0,
            upload_bytes: 0,
        })
        .collect()
}

pub fn normalize_traffic_buckets(buckets: &[TrafficHourBucket]) -> Vec<TrafficHourBucket> {
    let mut next = empty_traffic_buckets();
    for bucket in buckets {
        if bucket.hour > 23 {
            continue;
        }
        next[bucket.hour as usize] = TrafficHourBucket {
            hour: bucket.hour,
            download_bytes: bucket.download_bytes,
            upload_bytes: bucket.upload_bytes,
        };
    }
    next
}

pub fn ensure_traffic_baseline(
    saved: Option<&TrafficBaseline>,
    snapshot: &TrafficTotals,
) -> TrafficBaseline {
    let today = local_date_key();
    if let Some(saved) = saved {
        if saved.date == today
            && saved.received <= snapshot.received_bytes
            && saved.transmitted <= snapshot.transmitted_bytes
        {
            return saved.clone();
        }
    }
    TrafficBaseline {
        date: today,
        received: snapshot.received_bytes,
        transmitted: snapshot.transmitted_bytes,
    }
}

pub fn ensure_traffic_hourly_store(
    saved: Option<&TrafficHourlyStore>,
    snapshot: &TrafficTotals,
) -> TrafficHourlyStore {
    let today = local_date_key();
    if let Some(saved) = saved {
        if saved.date == today
            && saved.last_received <= snapshot.received_bytes
            && saved.last_transmitted <= snapshot.transmitted_bytes
        {
            let mut saved = saved.clone();
            saved.buckets = normalize_traffic_buckets(&saved.buckets);
            return saved;
        }
    }
    TrafficHourlyStore {
        date: today,
        last_received: snapshot.received_bytes,
        last_transmitted: snapshot.transmitted_bytes,
        last_sampled_at_ms: snapshot.sampled_at_ms,
        buckets: empty_traffic_buckets(),
    }
}

pub fn update_hourly_traffic(
    store: &mut TrafficHourlyStore,
    snapshot: &TrafficTotals,
    current_hour: u32,
) {
    let elapsed_ms = snapshot.sampled_at_ms as i128 - store.last_sampled_at_ms as i128;
    if elapsed_ms > 0
        && elapsed_ms <= 90_000
        && snapshot.received_bytes >= store.last_received
        && snapshot.transmitted_bytes >= store.last_transmitted
        && current_hour <= 23
    {
        let bucket = &mut store.buckets[current_hour as usize];
        bucket.download_bytes += snapshot.received_bytes - store.last_received;
        bucket.upload_bytes += snapshot.transmitted_bytes - store.last_transmitted;
    }
    store.last_received = snapshot.received_bytes;
    store.last_transmitted = snapshot.transmitted_bytes;
    store.last_sampled_at_ms = snapshot.sampled_at_ms;
}

pub fn traffic_rates(previous: Option<&TrafficTotals>, snapshot: &TrafficTotals) -> (u64, u64) {
    let Some(previous) = previous else {
        return (0, 0);
    };
    if snapshot.sampled_at_ms <= previous.sampled_at_ms {
        return (0, 0);
    }
    let elapsed_seconds = (snapshot.sampled_at_ms - previous.sampled_at_ms) as f64 / 1000.0;
    (
        bytes_per_second(
            snapshot.received_bytes,
            previous.received_bytes,
            elapsed_seconds,
        ),
        bytes_per_second(
            snapshot.transmitted_bytes,
            previous.transmitted_bytes,
            elapsed_seconds,
        ),
    )
}

pub fn day_totals(store: &TrafficHourlyStore) -> (u64, u64) {
    store
        .buckets
        .iter()
        .fold((0, 0), |(download, upload), bucket| {
            (
                download.saturating_add(bucket.download_bytes),
                upload.saturating_add(bucket.upload_bytes),
            )
        })
}

fn bytes_per_second(current: u64, previous: u64, elapsed_seconds: f64) -> u64 {
    if elapsed_seconds <= 0.0 || current < previous {
        return 0;
    }
    ((current - previous) as f64 / elapsed_seconds).round() as u64
}
