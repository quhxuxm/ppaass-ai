use crate::models::AgentConfigSummary;

const FALLBACK_RAW: &str = r#"listen_addr = "0.0.0.0:10080"
transport_mode = "udp"
udp_session_pool_size = 4
connect_timeout_secs = 30
compression_mode = "none"
log_level = "info"

[yamux.udp]
sessions = 5
max_streams_per_session = 32
open_stream_timeout_secs = 10
keepalive_interval_secs = 30
connection_write_timeout_secs = 10
stream_window_size_kb = 8192

[tun]
enabled = false
name = "ppaass-tun"
ipv4 = "198.18.0.1/15"
mtu = 1500
proxy_udp = true
proxy_dns = true
quic_policy = "allow"

[tun.packet_capture]
file = "captures/ppaass-tun.pcap"

[direct_access]
mode = "proxy_all"
rules = []
"#;

#[derive(Clone, Copy)]
enum Kind {
    Str,
    Num,
    Bool,
    Array,
}

pub fn fallback_raw_config() -> String {
    FALLBACK_RAW.to_string()
}

pub fn default_runtime_threads() -> usize {
    let cores = web_sys::window()
        .map(|window| window.navigator().hardware_concurrency())
        .unwrap_or(0.0);
    if cores > 0.0 { cores as usize } else { 1 }
}

pub fn redact_managed_identity(raw: &str) -> String {
    let mut out = String::new();
    let mut current_section = String::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        let is_section = trimmed.starts_with('[') && trimmed.ends_with(']');
        if is_section {
            current_section = trimmed[1..trimmed.len() - 1].to_string();
        }
        let root = current_section.is_empty();
        let key = trimmed.split('=').next().unwrap_or("").trim();
        if root && (key == "username" || key == "private_key_path" || key == "proxy_registry_url") {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn section_value(raw: &str, section: Option<&str>, key: &str) -> Option<String> {
    let mut current: Option<String> = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            current = Some(trimmed[1..trimmed.len() - 1].to_string());
            continue;
        }
        if current.as_deref() != section {
            continue;
        }
        if let Some((left, right)) = line.split_once('=') {
            if left.trim() == key {
                return Some(right.trim().to_string());
            }
        }
    }
    None
}

fn string_value(raw: &str, section: Option<&str>, key: &str) -> Option<String> {
    let value = section_value(raw, section, key)?;
    let value = value.trim();
    if let Some(rest) = value.strip_prefix('"') {
        return rest.split('"').next().map(|item| item.to_string());
    }
    if let Some(rest) = value.strip_prefix('\'') {
        return rest.split('\'').next().map(|item| item.to_string());
    }
    None
}

fn number_value(raw: &str, section: Option<&str>, key: &str) -> Option<u64> {
    let value = section_value(raw, section, key)?;
    let digits: String = value.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u64>().ok()
}

fn bool_value(raw: &str, section: Option<&str>, key: &str) -> Option<bool> {
    match section_value(raw, section, key)?.as_str() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn string_array(raw: &str, section: Option<&str>, key: &str) -> Vec<String> {
    let Some(value) = section_value(raw, section, key) else {
        return Vec::new();
    };
    let Some(inner) = value
        .split('[')
        .nth(1)
        .and_then(|rest| rest.split(']').next())
    else {
        return Vec::new();
    };
    inner
        .split('"')
        .enumerate()
        .filter(|(index, _)| *index % 2 == 1)
        .map(|(_, item)| item.to_string())
        .collect()
}

fn text_or(value: Option<String>, default: &str) -> String {
    value
        .filter(|item| !item.trim().is_empty())
        .unwrap_or_else(|| default.to_string())
}

pub fn summarize_raw(raw: &str) -> AgentConfigSummary {
    let runtime_threads = number_value(raw, None, "runtime_threads")
        .filter(|value| *value > 0)
        .map(|value| value as usize);
    AgentConfigSummary {
        listen_addr: text_or(string_value(raw, None, "listen_addr"), "0.0.0.0:10080"),
        transport_mode: match string_value(raw, None, "transport_mode").as_deref() {
            Some("auto") => "auto".to_string(),
            Some("tcp") => "tcp".to_string(),
            _ => "udp".to_string(),
        },
        udp_session_pool_size: number_value(raw, None, "udp_session_pool_size")
            .map(|value| (value as usize).clamp(1, 8))
            .unwrap_or(4),
        connect_timeout_secs: number_value(raw, None, "connect_timeout_secs").unwrap_or(30),
        compression_mode: text_or(string_value(raw, None, "compression_mode"), "none"),
        log_level: text_or(string_value(raw, None, "log_level"), "info"),
        log_dir: string_value(raw, None, "log_dir"),
        log_file: text_or(string_value(raw, None, "log_file"), "desktop-agent.log"),
        runtime_threads,
        effective_runtime_threads: runtime_threads.unwrap_or_else(default_runtime_threads),
        udp_yamux_sessions: number_value(raw, Some("yamux.udp"), "sessions").unwrap_or(5) as usize,
        udp_yamux_max_streams_per_session: number_value(
            raw,
            Some("yamux.udp"),
            "max_streams_per_session",
        )
        .unwrap_or(32) as usize,
        udp_yamux_open_stream_timeout_secs: number_value(
            raw,
            Some("yamux.udp"),
            "open_stream_timeout_secs",
        )
        .unwrap_or(10),
        udp_yamux_keepalive_interval_secs: number_value(
            raw,
            Some("yamux.udp"),
            "keepalive_interval_secs",
        )
        .unwrap_or(30),
        udp_yamux_connection_write_timeout_secs: number_value(
            raw,
            Some("yamux.udp"),
            "connection_write_timeout_secs",
        )
        .unwrap_or(10),
        udp_yamux_stream_window_size_kb: number_value(
            raw,
            Some("yamux.udp"),
            "stream_window_size_kb",
        )
        .unwrap_or(8192) as usize,
        tun_enabled: bool_value(raw, Some("tun"), "enabled").unwrap_or(false),
        tun_name: text_or(string_value(raw, Some("tun"), "name"), "ppaass-tun"),
        tun_ipv4: text_or(string_value(raw, Some("tun"), "ipv4"), "198.18.0.1/15"),
        tun_mtu: number_value(raw, Some("tun"), "mtu").unwrap_or(1500),
        tun_proxy_udp: bool_value(raw, Some("tun"), "proxy_udp").unwrap_or(true),
        tun_proxy_dns: bool_value(raw, Some("tun"), "proxy_dns").unwrap_or(true),
        tun_quic_policy: match string_value(raw, Some("tun"), "quic_policy").as_deref() {
            Some("block") => "block".to_string(),
            _ => "allow".to_string(),
        },
        tun_packet_capture_file: text_or(
            string_value(raw, Some("tun.packet_capture"), "file"),
            "captures/ppaass-tun.pcap",
        ),
        direct_mode: text_or(
            string_value(raw, Some("direct_access"), "mode"),
            "proxy_all",
        ),
        direct_rules: string_array(raw, Some("direct_access"), "rules"),
    }
}

fn field_mapping(field: &str) -> Option<(Option<&'static str>, &'static str, Kind)> {
    Some(match field {
        "listen_addr" => (None, "listen_addr", Kind::Str),
        "transport_mode" => (None, "transport_mode", Kind::Str),
        "udp_session_pool_size" => (None, "udp_session_pool_size", Kind::Num),
        "connect_timeout_secs" => (None, "connect_timeout_secs", Kind::Num),
        "compression_mode" => (None, "compression_mode", Kind::Str),
        "log_level" => (None, "log_level", Kind::Str),
        "log_dir" => (None, "log_dir", Kind::Str),
        "log_file" => (None, "log_file", Kind::Str),
        "runtime_threads" => (None, "runtime_threads", Kind::Num),
        "udp_yamux_sessions" => (Some("yamux.udp"), "sessions", Kind::Num),
        "udp_yamux_max_streams_per_session" => {
            (Some("yamux.udp"), "max_streams_per_session", Kind::Num)
        }
        "udp_yamux_open_stream_timeout_secs" => {
            (Some("yamux.udp"), "open_stream_timeout_secs", Kind::Num)
        }
        "udp_yamux_keepalive_interval_secs" => {
            (Some("yamux.udp"), "keepalive_interval_secs", Kind::Num)
        }
        "udp_yamux_connection_write_timeout_secs" => (
            Some("yamux.udp"),
            "connection_write_timeout_secs",
            Kind::Num,
        ),
        "udp_yamux_stream_window_size_kb" => {
            (Some("yamux.udp"), "stream_window_size_kb", Kind::Num)
        }
        "tun_enabled" => (Some("tun"), "enabled", Kind::Bool),
        "tun_name" => (Some("tun"), "name", Kind::Str),
        "tun_ipv4" => (Some("tun"), "ipv4", Kind::Str),
        "tun_mtu" => (Some("tun"), "mtu", Kind::Num),
        "tun_proxy_udp" => (Some("tun"), "proxy_udp", Kind::Bool),
        "tun_proxy_dns" => (Some("tun"), "proxy_dns", Kind::Bool),
        "tun_quic_policy" => (Some("tun"), "quic_policy", Kind::Str),
        "tun_packet_capture_file" => (Some("tun.packet_capture"), "file", Kind::Str),
        "direct_mode" => (Some("direct_access"), "mode", Kind::Str),
        "direct_rules" => (Some("direct_access"), "rules", Kind::Array),
        _ => return None,
    })
}

fn format_value(value: &serde_json::Value, kind: Kind) -> String {
    match kind {
        Kind::Str => serde_json::to_string(value.as_str().unwrap_or("")).unwrap_or_default(),
        Kind::Num => value
            .as_u64()
            .map(|item| item.to_string())
            .unwrap_or_else(|| "0".to_string()),
        Kind::Bool => {
            if value.as_bool().unwrap_or(false) {
                "true".to_string()
            } else {
                "false".to_string()
            }
        }
        Kind::Array => {
            let items: Vec<String> = value
                .as_array()
                .map(|items| {
                    items
                        .iter()
                        .map(|item| {
                            serde_json::to_string(item.as_str().unwrap_or("")).unwrap_or_default()
                        })
                        .collect()
                })
                .unwrap_or_default();
            format!("[{}]", items.join(", "))
        }
    }
}

pub fn apply_field_to_toml(raw: &str, field: &str, value: &serde_json::Value) -> String {
    let Some((section, key, kind)) = field_mapping(field) else {
        return raw.to_string();
    };
    let assignment = format!("{key} = {}", format_value(value, kind));
    let mut lines: Vec<String> = raw.lines().map(|line| line.to_string()).collect();

    let header = section.map(|name| format!("[{name}]"));
    let section_start = match &header {
        Some(header) => lines.iter().position(|line| line.trim() == header),
        None => Some(0),
    };
    let Some(section_start) = section_start else {
        let mut out = raw.to_string();
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push('\n');
        out.push_str(&format!("{}\n{}\n", header.unwrap(), assignment));
        return out;
    };

    let start = if header.is_some() {
        section_start + 1
    } else {
        0
    };
    let end = if header.is_some() {
        lines
            .iter()
            .enumerate()
            .skip(section_start + 1)
            .find(|(_, line)| {
                let trimmed = line.trim();
                trimmed.starts_with('[') && trimmed.ends_with(']')
            })
            .map(|(index, _)| index)
            .unwrap_or(lines.len())
    } else {
        lines
            .iter()
            .position(|line| {
                let trimmed = line.trim();
                trimmed.starts_with('[') && trimmed.ends_with(']')
            })
            .unwrap_or(lines.len())
    };

    if let Some(index) = (start..end).find(|index| {
        lines[*index]
            .split('=')
            .next()
            .map(|left| left.trim() == key)
            .unwrap_or(false)
    }) {
        lines[index] = assignment;
    } else {
        lines.insert(end, assignment);
    }
    lines.join("\n")
}

pub fn coerce_number(field: &str, value: &str) -> Option<u64> {
    if value.trim().is_empty() {
        return None;
    }
    let parsed: u64 = value.trim().parse().ok()?;
    let minimum = match field {
        "udp_session_pool_size"
        | "udp_yamux_sessions"
        | "udp_yamux_max_streams_per_session"
        | "udp_yamux_open_stream_timeout_secs"
        | "udp_yamux_connection_write_timeout_secs"
        | "runtime_threads" => 1,
        "udp_yamux_stream_window_size_kb" => 256,
        _ => 0,
    };
    let mut normalized = parsed.max(minimum);
    if field == "udp_session_pool_size" {
        normalized = normalized.min(8);
    }
    Some(normalized)
}
