use std::sync::LazyLock;

use regex::Regex;

use super::config_toml_values::json_quote;

pub use super::config_toml_values::apply_field_to_toml;

pub const FALLBACK_RAW_CONFIG_SOURCE: &str = r#"listen_addr = "0.0.0.0:10080"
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

static REMOVED_IDENTITY_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        "(?m)^[ \t]*(?:(?:\"(?:username|private_key_path|proxy_registry_url)\")|(?:'(?:username|private_key_path|proxy_registry_url)')|(?:username|private_key_path|proxy_registry_url))[ \t]*=.*(?:\r?\n|$)",
    )
    .expect("valid managed identity regex")
});

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigFieldValue {
    Text(String),
    Number(i64),
    Bool(bool),
    Rules(Vec<String>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldInput {
    Text(String),
    Number(i64),
    Bool(bool),
    Rules(Vec<String>),
}

pub fn fallback_raw_config() -> String {
    redact_managed_identity_from_toml(FALLBACK_RAW_CONFIG_SOURCE)
}

pub fn default_field_value(field: &str) -> ConfigFieldValue {
    match field {
        "listen_addr" => ConfigFieldValue::Text("0.0.0.0:10080".into()),
        "transport_mode" => ConfigFieldValue::Text("udp".into()),
        "udp_session_pool_size" => ConfigFieldValue::Number(4),
        "connect_timeout_secs" => ConfigFieldValue::Number(30),
        "compression_mode" => ConfigFieldValue::Text("none".into()),
        "log_level" => ConfigFieldValue::Text("info".into()),
        "log_dir" => ConfigFieldValue::Text(String::new()),
        "log_file" => ConfigFieldValue::Text("desktop-agent.log".into()),
        "runtime_threads" | "effective_runtime_threads" => {
            ConfigFieldValue::Number(default_runtime_threads())
        }
        "udp_yamux_sessions" => ConfigFieldValue::Number(5),
        "udp_yamux_max_streams_per_session" => ConfigFieldValue::Number(32),
        "udp_yamux_open_stream_timeout_secs" => ConfigFieldValue::Number(10),
        "udp_yamux_keepalive_interval_secs" => ConfigFieldValue::Number(30),
        "udp_yamux_connection_write_timeout_secs" => ConfigFieldValue::Number(10),
        "udp_yamux_stream_window_size_kb" => ConfigFieldValue::Number(8192),
        "tun_enabled" => ConfigFieldValue::Bool(false),
        "tun_name" => ConfigFieldValue::Text("ppaass-tun".into()),
        "tun_ipv4" => ConfigFieldValue::Text("198.18.0.1/15".into()),
        "tun_mtu" => ConfigFieldValue::Number(1500),
        "tun_proxy_udp" => ConfigFieldValue::Bool(true),
        "tun_proxy_dns" => ConfigFieldValue::Bool(true),
        "tun_quic_policy" => ConfigFieldValue::Text("allow".into()),
        "tun_packet_capture_file" => ConfigFieldValue::Text("captures/ppaass-tun.pcap".into()),
        "direct_mode" => ConfigFieldValue::Text("proxy_all".into()),
        "direct_rules" => ConfigFieldValue::Rules(Vec::new()),
        _ => ConfigFieldValue::Text(String::new()),
    }
}

pub fn default_runtime_threads() -> i64 {
    std::thread::available_parallelism()
        .map(|value| value.get() as i64)
        .unwrap_or(1)
        .max(1)
}

pub fn normalize_quic_policy(value: &str) -> String {
    match value {
        "allow" | "block" => value.to_string(),
        _ => "allow".to_string(),
    }
}

pub fn normalize_transport_mode(value: &str) -> Result<String, String> {
    match value {
        "auto" | "udp" | "tcp" => Ok(value.to_string()),
        _ => Err(format!(
            "transport_mode 只支持 auto、udp 或 tcp，当前值为 {}",
            json_quote(value)
        )),
    }
}

pub fn coerce_field(field: &str, input: FieldInput) -> Result<ConfigFieldValue, String> {
    match input {
        FieldInput::Bool(value) => Ok(ConfigFieldValue::Bool(value)),
        FieldInput::Rules(value) => Ok(ConfigFieldValue::Rules(value)),
        FieldInput::Number(value) => Ok(if is_numeric_field(field) {
            numeric_field_value(field, Some(value))
        } else {
            ConfigFieldValue::Text(value.to_string())
        }),
        FieldInput::Text(value) => {
            if value.trim().is_empty() {
                return Ok(default_field_value(field));
            }
            if field == "tun_quic_policy" {
                return Ok(ConfigFieldValue::Text(normalize_quic_policy(&value)));
            }
            if field == "transport_mode" {
                return normalize_transport_mode(&value).map(ConfigFieldValue::Text);
            }
            if is_numeric_field(field) {
                return Ok(numeric_field_value(field, parse_int_like_js(&value)));
            }
            if field == "direct_rules" {
                return Ok(ConfigFieldValue::Rules(normalize_rules_text(&value)));
            }
            Ok(ConfigFieldValue::Text(value))
        }
    }
}

fn is_numeric_field(field: &str) -> bool {
    matches!(
        field,
        "connect_timeout_secs"
            | "udp_session_pool_size"
            | "udp_yamux_sessions"
            | "udp_yamux_max_streams_per_session"
            | "udp_yamux_open_stream_timeout_secs"
            | "udp_yamux_keepalive_interval_secs"
            | "udp_yamux_connection_write_timeout_secs"
            | "udp_yamux_stream_window_size_kb"
            | "tun_mtu"
            | "runtime_threads"
    )
}

fn numeric_field_value(field: &str, parsed: Option<i64>) -> ConfigFieldValue {
    if field == "runtime_threads" {
        return ConfigFieldValue::Number(parsed.map_or(1, |value| value.max(1)));
    }
    let minimum = minimum_number_for_field(field);
    let normalized = parsed.map_or(minimum, |value| value.max(minimum));
    if field == "udp_session_pool_size" {
        ConfigFieldValue::Number(normalized.min(8))
    } else {
        ConfigFieldValue::Number(normalized)
    }
}

fn minimum_number_for_field(field: &str) -> i64 {
    match field {
        "udp_session_pool_size"
        | "udp_yamux_sessions"
        | "udp_yamux_max_streams_per_session"
        | "udp_yamux_open_stream_timeout_secs"
        | "udp_yamux_connection_write_timeout_secs" => 1,
        "udp_yamux_stream_window_size_kb" => 256,
        _ => 0,
    }
}

pub fn parse_int_like_js(value: &str) -> Option<i64> {
    let trimmed = value.trim_start();
    let (sign, rest) = match trimmed.strip_prefix('-') {
        Some(rest) => (-1_i64, rest),
        None => (1_i64, trimmed.strip_prefix('+').unwrap_or(trimmed)),
    };
    let digits = rest
        .chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>();
    if digits.is_empty() {
        return None;
    }
    Some(
        digits
            .parse::<i64>()
            .map_or(i64::MAX, |value| value.saturating_mul(sign)),
    )
}

fn normalize_rules_text(value: &str) -> Vec<String> {
    value
        .split('\n')
        .map(|line| line.trim_end_matches('\r').trim())
        .filter(|line| !line.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

pub fn redact_managed_identity_from_toml(raw: &str) -> String {
    REMOVED_IDENTITY_LINE.replace_all(raw, "").into_owned()
}
