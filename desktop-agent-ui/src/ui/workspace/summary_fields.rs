use crate::logic::config_toml::ConfigFieldValue;
use crate::models::AgentConfigSummary;

pub(super) fn apply_summary_field(
    summary: &mut AgentConfigSummary,
    field: &str,
    value: &ConfigFieldValue,
) {
    let text = |value: &ConfigFieldValue| match value {
        ConfigFieldValue::Text(value) => value.clone(),
        ConfigFieldValue::Number(value) => value.to_string(),
        ConfigFieldValue::Bool(value) => value.to_string(),
        ConfigFieldValue::Rules(value) => value.join("\n"),
    };
    let number = |value: &ConfigFieldValue| match value {
        ConfigFieldValue::Number(value) => *value,
        ConfigFieldValue::Text(value) => value.parse().unwrap_or(0),
        _ => 0,
    };
    let boolean = matches!(value, ConfigFieldValue::Bool(true));
    match field {
        "listen_addr" => summary.listen_addr = text(value),
        "transport_mode" => summary.transport_mode = text(value),
        "udp_session_pool_size" => summary.udp_session_pool_size = number(value).max(0) as usize,
        "connect_timeout_secs" => summary.connect_timeout_secs = number(value).max(0) as u64,
        "compression_mode" => summary.compression_mode = text(value),
        "log_level" => summary.log_level = text(value),
        "log_dir" => summary.log_dir = Some(text(value)),
        "log_file" => summary.log_file = text(value),
        "runtime_threads" => summary.runtime_threads = Some(number(value).max(0) as usize),
        "udp_yamux_sessions" => summary.udp_yamux_sessions = number(value).max(0) as usize,
        "udp_yamux_max_streams_per_session" => {
            summary.udp_yamux_max_streams_per_session = number(value).max(0) as usize
        }
        "udp_yamux_open_stream_timeout_secs" => {
            summary.udp_yamux_open_stream_timeout_secs = number(value).max(0) as u64
        }
        "udp_yamux_keepalive_interval_secs" => {
            summary.udp_yamux_keepalive_interval_secs = number(value).max(0) as u64
        }
        "udp_yamux_connection_write_timeout_secs" => {
            summary.udp_yamux_connection_write_timeout_secs = number(value).max(0) as u64
        }
        "udp_yamux_stream_window_size_kb" => {
            summary.udp_yamux_stream_window_size_kb = number(value).max(0) as usize
        }
        "tun_enabled" => summary.tun_enabled = boolean,
        "tun_name" => summary.tun_name = text(value),
        "tun_ipv4" => summary.tun_ipv4 = text(value),
        "tun_mtu" => summary.tun_mtu = number(value).max(0) as u64,
        "tun_proxy_udp" => summary.tun_proxy_udp = boolean,
        "tun_proxy_dns" => summary.tun_proxy_dns = boolean,
        "tun_quic_policy" => {
            summary.tun_quic_policy = crate::logic::config_toml::normalize_quic_policy(&text(value))
        }
        "tun_packet_capture_file" => summary.tun_packet_capture_file = text(value),
        "direct_mode" => summary.direct_mode = text(value),
        "direct_rules" => {
            if let ConfigFieldValue::Rules(rules) = value {
                summary.direct_rules = rules.clone();
            }
        }
        _ => {}
    }
}
