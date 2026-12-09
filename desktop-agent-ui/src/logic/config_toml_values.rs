use std::sync::LazyLock;

use regex::Regex;

use super::config_toml::{normalize_quic_policy, ConfigFieldValue};

static SECTION_LINE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*\[[^\]]+\]\s*$").expect("valid section regex"));

#[derive(Clone, Copy)]
enum ValueKind {
    String,
    Number,
    Bool,
    Array,
}

struct FieldMapping {
    section: Option<&'static str>,
    key: &'static str,
    kind: ValueKind,
}

pub fn apply_field_to_toml(raw: &str, field: &str, value: &ConfigFieldValue) -> Option<String> {
    let mapping = field_mapping(field)?;
    if field == "tun_quic_policy" {
        let policy = normalize_quic_policy(&field_text(value));
        return Some(upsert_toml_value(
            raw,
            Some("tun"),
            "quic_policy",
            &format_toml_value(&ConfigFieldValue::Text(policy), ValueKind::String),
        ));
    }
    let formatted = format_toml_value(value, mapping.kind);
    Some(upsert_toml_value(
        raw,
        mapping.section,
        mapping.key,
        &formatted,
    ))
}

fn field_mapping(field: &str) -> Option<FieldMapping> {
    let (section, key, kind) = match field {
        "listen_addr" => (None, "listen_addr", ValueKind::String),
        "transport_mode" => (None, "transport_mode", ValueKind::String),
        "udp_session_pool_size" => (None, "udp_session_pool_size", ValueKind::Number),
        "connect_timeout_secs" => (None, "connect_timeout_secs", ValueKind::Number),
        "compression_mode" => (None, "compression_mode", ValueKind::String),
        "log_level" => (None, "log_level", ValueKind::String),
        "runtime_threads" => (None, "runtime_threads", ValueKind::Number),
        "udp_yamux_sessions" => (Some("yamux.udp"), "sessions", ValueKind::Number),
        "udp_yamux_max_streams_per_session" => (
            Some("yamux.udp"),
            "max_streams_per_session",
            ValueKind::Number,
        ),
        "udp_yamux_open_stream_timeout_secs" => (
            Some("yamux.udp"),
            "open_stream_timeout_secs",
            ValueKind::Number,
        ),
        "udp_yamux_keepalive_interval_secs" => (
            Some("yamux.udp"),
            "keepalive_interval_secs",
            ValueKind::Number,
        ),
        "udp_yamux_connection_write_timeout_secs" => (
            Some("yamux.udp"),
            "connection_write_timeout_secs",
            ValueKind::Number,
        ),
        "udp_yamux_stream_window_size_kb" => (
            Some("yamux.udp"),
            "stream_window_size_kb",
            ValueKind::Number,
        ),
        "tun_enabled" => (Some("tun"), "enabled", ValueKind::Bool),
        "tun_name" => (Some("tun"), "name", ValueKind::String),
        "tun_ipv4" => (Some("tun"), "ipv4", ValueKind::String),
        "tun_mtu" => (Some("tun"), "mtu", ValueKind::Number),
        "tun_proxy_udp" => (Some("tun"), "proxy_udp", ValueKind::Bool),
        "tun_proxy_dns" => (Some("tun"), "proxy_dns", ValueKind::Bool),
        "tun_quic_policy" => (Some("tun"), "quic_policy", ValueKind::String),
        "tun_packet_capture_file" => (Some("tun.packet_capture"), "file", ValueKind::String),
        "direct_mode" => (Some("direct_access"), "mode", ValueKind::String),
        "direct_rules" => (Some("direct_access"), "rules", ValueKind::Array),
        "log_dir" => (None, "log_dir", ValueKind::String),
        "log_file" => (None, "log_file", ValueKind::String),
        _ => return None,
    };
    Some(FieldMapping { section, key, kind })
}

fn field_text(value: &ConfigFieldValue) -> String {
    match value {
        ConfigFieldValue::Text(value) => value.clone(),
        ConfigFieldValue::Number(value) => value.to_string(),
        ConfigFieldValue::Bool(value) => value.to_string(),
        ConfigFieldValue::Rules(value) => value.join("\n"),
    }
}

fn format_toml_value(value: &ConfigFieldValue, kind: ValueKind) -> String {
    match kind {
        ValueKind::String => json_quote(&field_text(value)),
        ValueKind::Number => match value {
            ConfigFieldValue::Number(value) => value.to_string(),
            _ => field_text(value)
                .parse::<f64>()
                .map_or("0".to_string(), |value| value.to_string()),
        },
        ValueKind::Bool => {
            if matches!(value, ConfigFieldValue::Bool(true)) {
                "true".to_string()
            } else {
                "false".to_string()
            }
        }
        ValueKind::Array => {
            let items = match value {
                ConfigFieldValue::Rules(items) => items.clone(),
                _ => Vec::new(),
            };
            format!(
                "[{}]",
                items
                    .iter()
                    .map(|item| json_quote(item))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        }
    }
}

pub(crate) fn json_quote(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');
    for character in value.chars() {
        match character {
            '"' => quoted.push_str("\\\""),
            '\\' => quoted.push_str("\\\\"),
            '\u{8}' => quoted.push_str("\\b"),
            '\t' => quoted.push_str("\\t"),
            '\n' => quoted.push_str("\\n"),
            '\u{c}' => quoted.push_str("\\f"),
            '\r' => quoted.push_str("\\r"),
            control if (control as u32) < 0x20 => {
                quoted.push_str(&format!("\\u{:04x}", control as u32));
            }
            other => quoted.push(other),
        }
    }
    quoted.push('"');
    quoted
}

fn upsert_toml_value(raw: &str, section: Option<&str>, key: &str, value: &str) -> String {
    let mut lines = split_lines(raw);
    let section_start = section.and_then(|section| find_section(&lines, section));
    let assignment = format!("{key} = {value}");

    if let (Some(section), None) = (section, section_start) {
        let suffix = if raw.ends_with('\n') { "" } else { "\n" };
        return format!("{raw}{suffix}\n[{section}]\n{assignment}\n");
    }

    let (start, end) = match (section, section_start) {
        (Some(_), Some(start)) => (start + 1, find_section_end(&lines, start)),
        (Some(_), None) => unreachable!("missing section handled above"),
        (None, _) => (0, find_first_section(&lines)),
    };

    let assignment_regex =
        Regex::new(&format!("^\\s*{}\\s*=", regex::escape(key))).expect("valid assignment regex");
    for index in start..end.min(lines.len()) {
        if assignment_regex.is_match(&lines[index]) {
            let block_end = find_assignment_block_end(&lines, index);
            lines.splice(index..block_end, [assignment]);
            return lines.join("\n");
        }
    }

    lines.insert(end.min(lines.len()), assignment);
    lines.join("\n")
}

fn split_lines(raw: &str) -> Vec<String> {
    raw.split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line).to_string())
        .collect()
}

fn find_section(lines: &[String], section: &str) -> Option<usize> {
    let target = format!("[{section}]");
    lines.iter().position(|line| line.trim() == target)
}

fn find_section_end(lines: &[String], start: usize) -> usize {
    lines
        .iter()
        .enumerate()
        .position(|(index, line)| index > start && SECTION_LINE.is_match(line))
        .unwrap_or(lines.len())
}

fn find_first_section(lines: &[String]) -> usize {
    lines
        .iter()
        .position(|line| SECTION_LINE.is_match(line))
        .unwrap_or(lines.len())
}

fn find_assignment_block_end(lines: &[String], start: usize) -> usize {
    let line = &lines[start];
    if !line.contains('[') || line.contains(']') {
        return start + 1;
    }
    for (index, candidate) in lines.iter().enumerate().skip(start + 1) {
        if candidate.trim() == "]" {
            return index + 1;
        }
    }
    start + 1
}
