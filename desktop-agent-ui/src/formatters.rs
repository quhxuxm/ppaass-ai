use crate::models::{ConnectivityCheck, DnsResolutionRecord};
use wasm_bindgen::JsValue;

pub fn short_path(path: Option<&str>) -> String {
    let Some(path) = path.filter(|value| !value.is_empty()) else {
        return "—".to_string();
    };
    let normalized = path.replace('\\', "/");
    let parts: Vec<&str> = normalized.split('/').collect();
    if parts.len() <= 2 {
        return normalized;
    }
    format!("{}/{}", parts[parts.len() - 2], parts[parts.len() - 1])
}

pub fn short_proxy_url(value: &str) -> String {
    for prefix in ["https://", "http://"] {
        if let Some(rest) = value.strip_prefix(prefix) {
            return rest.to_string();
        }
    }
    if let Some(rest) = value.strip_prefix("socks5h://") {
        return format!("socks5h {rest}");
    }
    if let Some(rest) = value.strip_prefix("tun://") {
        return format!("tun {rest}");
    }
    value.to_string()
}

pub fn connectivity_result_label(result: &ConnectivityCheck) -> String {
    if let Some(code) = result.http_code {
        return code.to_string();
    }
    if result.success {
        "通过".to_string()
    } else {
        "失败".to_string()
    }
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes == 0 {
        return "0 B".to_string();
    }
    let units = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut index = 0;
    while value >= 1024.0 && index < units.len() - 1 {
        value /= 1024.0;
        index += 1;
    }
    if value >= 10.0 || index == 0 {
        format!("{value:.0} {}", units[index])
    } else {
        format!("{value:.1} {}", units[index])
    }
}

pub fn format_rate(bytes_per_second: u64) -> String {
    format!("{}/s", format_bytes(bytes_per_second))
}

pub fn hour_label(hour: u32) -> String {
    if matches!(hour, 0 | 6 | 12 | 18 | 23) {
        format!("{hour:02}")
    } else {
        String::new()
    }
}

pub fn format_timestamp(timestamp_ms: u128) -> String {
    if timestamp_ms == 0 {
        return "—".to_string();
    }
    let date = js_sys::Date::new(&JsValue::from_f64(timestamp_ms as f64));
    format!(
        "{:02}:{:02}:{:02}",
        date.get_hours(),
        date.get_minutes(),
        date.get_seconds()
    )
}

pub fn packet_time(timestamp_ms: u64) -> String {
    format!(
        "{}.{:03}",
        format_timestamp(timestamp_ms as u128),
        timestamp_ms % 1000
    )
}

pub fn local_date_key() -> String {
    let date = js_sys::Date::new_0();
    format!(
        "{:04}-{:02}-{:02}",
        date.get_full_year(),
        date.get_month() + 1,
        date.get_date()
    )
}

pub fn local_hour() -> u32 {
    js_sys::Date::new_0().get_hours()
}

pub fn dns_answers(record: &DnsResolutionRecord) -> &[String] {
    &record.answers
}

pub fn dns_answer_label(record: &DnsResolutionRecord) -> String {
    if !record.answers.is_empty() {
        return record
            .answers
            .iter()
            .take(3)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
    }
    match record.status.as_str() {
        "NOERROR" => "无返回记录".to_string(),
        "TIMEOUT" => "解析超时".to_string(),
        _ => record.upstream.clone(),
    }
}

pub fn dns_status_label(status: &str) -> String {
    match status {
        "NOERROR" => "成功".to_string(),
        "NXDOMAIN" => "不存在".to_string(),
        "TIMEOUT" => "超时".to_string(),
        "SERVFAIL" => "失败".to_string(),
        other => other.to_string(),
    }
}

pub fn dns_record_matches_filter(record: &DnsResolutionRecord, filter: &str) -> bool {
    let terms: Vec<String> = filter
        .split_whitespace()
        .map(|term| term.to_lowercase())
        .collect();
    if terms.is_empty() {
        return true;
    }
    let status_alias = match record.status.to_uppercase().as_str() {
        "NOERROR" => "成功 success",
        "NXDOMAIN" => "不存在 not found",
        "TIMEOUT" => "超时 解析超时 timeout timed out",
        "SERVFAIL" => "失败 failure failed",
        _ => "",
    };
    let resolver_alias = match record.resolver.to_lowercase().as_str() {
        "agent-cache" => "缓存命中 cache hit",
        "agent-direct" => "直连解析 direct resolution",
        "system" => "系统 DNS system",
        _ => "",
    };
    let mut haystack = vec![
        record.query.clone(),
        record.answers.join(" "),
        record.client.clone(),
        record.upstream.clone(),
        record.resolver.clone(),
        record.record_type.clone(),
        record.status.clone(),
        status_alias.to_string(),
        resolver_alias.to_string(),
        format!("{} ms", record.duration_ms),
    ];
    haystack.push(String::new());
    let haystack = haystack.join(" ").to_lowercase();
    terms.iter().all(|term| haystack.contains(term))
}

pub fn error_message(error: &str, fallback: &str) -> String {
    if error.trim().is_empty() {
        fallback.to_string()
    } else {
        error.to_string()
    }
}
