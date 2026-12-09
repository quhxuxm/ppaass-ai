use chrono::{Local, TimeZone};

use desktop_agent_be::telemetry::DnsResolutionRecord;

pub fn short_path(path: Option<&str>) -> String {
    let Some(path) = path else {
        return "—".to_string();
    };
    if path.is_empty() {
        return "—".to_string();
    }
    let normalized = path.replace('\\', "/");
    let parts = normalized.split('/').collect::<Vec<_>>();
    if parts.len() <= 2 {
        return normalized;
    }
    let last = &parts[parts.len() - 2..];
    format!("{}/{}", last[0], last[1])
}

pub fn short_proxy_url(value: &str) -> String {
    let value = value
        .strip_prefix("http://")
        .or_else(|| value.strip_prefix("https://"))
        .unwrap_or(value);
    let value = value
        .strip_prefix("socks5h://")
        .map_or_else(|| value.to_string(), |rest| format!("socks5h {rest}"));
    value
        .strip_prefix("tun://")
        .map_or_else(|| value.clone(), |rest| format!("tun {rest}"))
}

pub fn connectivity_result_label(http_code: Option<u16>, success: bool) -> String {
    match http_code {
        Some(code) => code.to_string(),
        None if success => "通过".to_string(),
        None => "失败".to_string(),
    }
}

pub fn dns_answers(record: &DnsResolutionRecord) -> &[String] {
    &record.answers
}

pub fn dns_answer_label(record: &DnsResolutionRecord) -> String {
    let answers = dns_answers(record);
    if !answers.is_empty() {
        return answers
            .iter()
            .take(3)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
    }
    if record.status == "NOERROR" {
        return "无返回记录".to_string();
    }
    if record.status == "TIMEOUT" {
        return "解析超时".to_string();
    }
    record.upstream.clone()
}

pub fn dns_record_matches_filter(
    record: &DnsResolutionRecord,
    filter: &str,
    additional_values: &[String],
) -> bool {
    let terms = filter
        .trim()
        .to_lowercase()
        .split_whitespace()
        .map(ToOwned::to_owned)
        .collect::<Vec<_>>();
    if terms.is_empty() {
        return true;
    }

    let status = record.status.as_str();
    let resolver = record.resolver.as_str();
    let status_alias = match status.to_uppercase().as_str() {
        "NOERROR" => "成功 success",
        "NXDOMAIN" => "不存在 not found",
        "TIMEOUT" => "超时 解析超时 timeout timed out",
        "SERVFAIL" => "失败 failure failed",
        _ => "",
    };
    let resolver_alias = match resolver.to_lowercase().as_str() {
        "agent-cache" => "缓存命中 cache hit",
        "agent-direct" => "直连解析 direct resolution",
        "system" => "系统 DNS system",
        _ => "",
    };

    let mut searchable = vec![
        record.query.clone(),
        record.client.clone(),
        record.upstream.clone(),
        record.resolver.clone(),
        record.record_type.clone(),
        record.status.clone(),
        status_alias.to_string(),
        resolver_alias.to_string(),
        format!("{} ms", record.duration_ms),
    ];
    searchable.extend(record.answers.iter().cloned());
    searchable.extend(additional_values.iter().cloned());
    let searchable_text = searchable.join(" ").to_lowercase();

    terms.iter().all(|term| searchable_text.contains(term))
}

pub fn is_agent_dns_record(record: &DnsResolutionRecord) -> bool {
    record.resolver.is_empty() || record.resolver == "agent"
}

pub fn is_agent_dns_cache_record(record: &DnsResolutionRecord) -> bool {
    record.resolver == "agent-cache"
}

pub fn is_agent_direct_dns_record(record: &DnsResolutionRecord) -> bool {
    record.resolver == "agent-direct"
}

pub fn is_agent_dns_cache_miss_record(record: &DnsResolutionRecord) -> bool {
    is_agent_dns_record(record) || is_agent_direct_dns_record(record)
}

pub fn is_system_dns_record(record: &DnsResolutionRecord) -> bool {
    record.resolver == "system"
}

pub fn is_agent_or_system_dns_record(record: &DnsResolutionRecord) -> bool {
    is_agent_dns_record(record)
        || is_agent_dns_cache_record(record)
        || is_agent_direct_dns_record(record)
        || is_system_dns_record(record)
}

pub fn dns_record_timestamp(record: &DnsResolutionRecord) -> u128 {
    record.timestamp_ms
}

pub fn format_timestamp(timestamp_ms: i128) -> String {
    if timestamp_ms == 0 {
        return "—".to_string();
    }
    let Ok(timestamp_ms) = i64::try_from(timestamp_ms) else {
        return "—".to_string();
    };
    match Local.timestamp_millis_opt(timestamp_ms).single() {
        Some(time) => time.format("%H:%M:%S").to_string(),
        None => "—".to_string(),
    }
}

pub fn format_rate(bytes_per_second_value: f64) -> String {
    format!("{}/s", format_bytes(bytes_per_second_value))
}

pub fn format_bytes(bytes: f64) -> String {
    if !bytes.is_finite() || bytes <= 0.0 {
        return "0 B".to_string();
    }
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes;
    let mut index = 0;
    while value >= 1024.0 && index < UNITS.len() - 1 {
        value /= 1024.0;
        index += 1;
    }
    let number = if value >= 10.0 || index == 0 {
        format!("{value:.0}")
    } else {
        format!("{value:.1}")
    };
    format!("{} {}", number, UNITS[index])
}

pub fn hour_label(hour: u32) -> String {
    match hour {
        0 | 6 | 12 | 18 | 23 => format!("{hour:02}"),
        _ => String::new(),
    }
}

pub fn local_date_key() -> String {
    Local::now().format("%Y-%m-%d").to_string()
}

pub fn get_error_message(error: &str) -> String {
    error.to_string()
}
