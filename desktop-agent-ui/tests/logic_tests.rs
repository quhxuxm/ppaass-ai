use desktop_agent_be::telemetry::DnsResolutionRecord;
use desktop_agent_ui::logic::config_toml::{
    apply_field_to_toml, coerce_field, default_field_value, fallback_raw_config,
    normalize_quic_policy, normalize_transport_mode, parse_int_like_js,
    redact_managed_identity_from_toml, ConfigFieldValue, FieldInput,
};
use desktop_agent_ui::logic::direct_rule_domains::{
    direct_rule_covers_domain, direct_rules_matching_domains_and_addresses, domain_to_direct_rule,
    domains_and_addresses_to_direct_rules, domains_to_direct_rules, is_ip_address,
    selected_domains_to_new_direct_rules,
};
use desktop_agent_ui::logic::direct_rules::{
    build_direct_rule_groups, direct_rule_presets, normalize_rules, parse_rule_input,
};
use desktop_agent_ui::logic::formatters::{
    connectivity_result_label, dns_answer_label, dns_record_matches_filter, format_bytes,
    format_rate, format_timestamp, hour_label, short_path, short_proxy_url,
};
use desktop_agent_ui::logic::highlighters::{tokenize_log_line, tokenize_toml};
use desktop_agent_ui::logic::overview_layout::{
    build_overview_cards, default_overview_card_order, normalize_overview_card_order,
};
use desktop_agent_ui::logic::traffic::{
    day_totals, empty_traffic_buckets, ensure_traffic_baseline, ensure_traffic_hourly_store,
    normalize_traffic_buckets, traffic_rates, update_hourly_traffic, TrafficBaseline,
    TrafficHourBucket, TrafficHourlyStore, TrafficTotals,
};

fn dns_record(query: &str, status: &str, resolver: &str, answers: &[&str]) -> DnsResolutionRecord {
    DnsResolutionRecord {
        timestamp_ms: 1_700_000_000_000,
        resolver: resolver.to_string(),
        client: "127.0.0.1:5000".to_string(),
        upstream: "223.5.5.5".to_string(),
        query: query.to_string(),
        record_type: "A".to_string(),
        status: status.to_string(),
        answers: answers.iter().map(|answer| answer.to_string()).collect(),
        duration_ms: 12,
    }
}

#[test]
fn overview_default_layout_fills_rows() {
    let cards = build_overview_cards(&default_overview_card_order());
    assert_eq!(cards.len(), 7);
    assert_eq!(cards[0].key, "status");
    assert_eq!(cards[0].span, 6);
    assert_eq!(cards[4].key, "dns");
    assert_eq!(cards[4].span, 12);
    let total: usize = cards.iter().map(|card| card.span).sum();
    assert_eq!(total, 48);
}

#[test]
fn overview_normalizes_unknown_and_duplicate_keys() {
    let order = vec![
        "policy".to_string(),
        "policy".to_string(),
        "unknown".to_string(),
        "status".to_string(),
    ];
    let normalized = normalize_overview_card_order(&order);
    assert_eq!(normalized[0], "policy");
    assert_eq!(normalized[1], "status");
    assert_eq!(normalized.len(), 7);
}

#[test]
fn overview_wraps_single_card_rows_to_half_width() {
    let order = vec![
        "dns".to_string(),
        "status".to_string(),
        "policy".to_string(),
    ];
    let cards = build_overview_cards(&order);
    assert_eq!(cards[0].key, "dns");
    assert_eq!(cards[0].span, 12);
    assert_eq!(cards[1].key, "status");
    assert_eq!(cards[1].span, 6);
    assert_eq!(cards[2].key, "policy");
    assert_eq!(cards[2].span, 6);
}

#[test]
fn direct_rules_normalize_and_parse() {
    let rules = vec![
        " localhost ".to_string(),
        "".to_string(),
        "LOCALHOST".to_string(),
        "*.cn".to_string(),
    ];
    assert_eq!(normalize_rules(&rules), vec!["localhost", "*.cn"]);
    assert_eq!(
        parse_rule_input("a.com, b.com，c.com;d.com；e.com\nf.com"),
        vec!["a.com", "b.com", "c.com", "d.com", "e.com", "f.com"]
    );
}

#[test]
fn direct_rules_group_by_kind() {
    let rules = vec![
        "*.example.com".to_string(),
        "10.0.0.0/8".to_string(),
        "2603:1006:2000::/48".to_string(),
        "example.com".to_string(),
        "bad rule!".to_string(),
    ];
    let groups = build_direct_rule_groups(&rules);
    assert_eq!(groups.len(), 4);
    assert_eq!(groups[0].items.len(), 1);
    assert_eq!(groups[1].items.len(), 2);
    assert_eq!(groups[1].items[1].index, 2);
    assert_eq!(groups[2].items.len(), 1);
    assert_eq!(groups[3].items.len(), 1);
    assert!(direct_rule_presets()
        .iter()
        .any(|preset| preset.label == "Teams"));
}

#[test]
fn formatters_cover_common_values() {
    assert_eq!(short_path(None), "—");
    assert_eq!(
        short_path(Some("C:\\Users\\a\\config.toml")),
        "a/config.toml"
    );
    assert_eq!(short_path(Some("agent.toml")), "agent.toml");
    assert_eq!(format_bytes(0.0), "0 B");
    assert_eq!(format_bytes(512.0), "512 B");
    assert_eq!(format_bytes(1536.0), "1.5 KB");
    assert_eq!(format_bytes(10.0 * 1024.0), "10 KB");
    assert_eq!(format_rate(2048.0), "2.0 KB/s");
    assert_eq!(hour_label(0), "00");
    assert_eq!(hour_label(7), "");
    assert_eq!(connectivity_result_label(Some(204), false), "204");
    assert_eq!(connectivity_result_label(None, true), "通过");
    assert_eq!(format_timestamp(0), "—");
    assert!(!format_timestamp(1_700_000_000_000).is_empty());
    assert_eq!(short_proxy_url("http://127.0.0.1:1080"), "127.0.0.1:1080");
    assert_eq!(short_proxy_url("socks5h://host:1"), "socks5h host:1");
    assert_eq!(short_proxy_url("tun://ppaass-tun"), "tun ppaass-tun");
}

#[test]
fn dns_formatters_and_filters() {
    let record = dns_record(
        "example.com",
        "NOERROR",
        "agent-cache",
        &["1.1.1.1", "2.2.2.2"],
    );
    assert_eq!(dns_answer_label(&record), "1.1.1.1, 2.2.2.2");
    assert!(dns_record_matches_filter(&record, "缓存 1.1.1.1", &[]));
    assert!(!dns_record_matches_filter(&record, "nginx", &[]));
    let empty = dns_record("missing.com", "NXDOMAIN", "", &[]);
    assert_eq!(dns_answer_label(&empty), "223.5.5.5");
    assert!(dns_record_matches_filter(&empty, "not found", &[]));
    let no_answer = dns_record("ok.com", "NOERROR", "system", &[]);
    assert_eq!(dns_answer_label(&no_answer), "无返回记录");
}

#[test]
fn traffic_hourly_store_tracks_deltas() {
    let today = desktop_agent_ui::logic::formatters::local_date_key();
    let saved = TrafficHourlyStore {
        date: today,
        last_received: 100,
        last_transmitted: 50,
        last_sampled_at_ms: 1_000,
        buckets: empty_traffic_buckets(),
    };
    let snapshot = TrafficTotals {
        received_bytes: 300,
        transmitted_bytes: 80,
        sampled_at_ms: 5_000,
    };
    let mut store = ensure_traffic_hourly_store(Some(&saved), &snapshot);
    update_hourly_traffic(&mut store, &snapshot, 9);
    assert_eq!(store.buckets[9].download_bytes, 200);
    assert_eq!(store.buckets[9].upload_bytes, 30);
    assert_eq!(day_totals(&store), (200, 30));

    let stale = TrafficTotals {
        received_bytes: 400,
        transmitted_bytes: 90,
        sampled_at_ms: 200_000,
    };
    update_hourly_traffic(&mut store, &stale, 10);
    assert_eq!(store.buckets[10].download_bytes, 0);
    assert_eq!(store.last_received, 400);
}

#[test]
fn traffic_baseline_and_rates() {
    let today = desktop_agent_ui::logic::formatters::local_date_key();
    let snapshot = TrafficTotals {
        received_bytes: 10,
        transmitted_bytes: 20,
        sampled_at_ms: 1_000,
    };
    let saved = TrafficBaseline {
        date: today,
        received: 5,
        transmitted: 5,
    };
    assert_eq!(ensure_traffic_baseline(Some(&saved), &snapshot).received, 5);
    let reset = TrafficBaseline {
        date: "2000-01-01".to_string(),
        received: 5,
        transmitted: 5,
    };
    assert_eq!(
        ensure_traffic_baseline(Some(&reset), &snapshot).received,
        10
    );

    let previous = TrafficTotals {
        received_bytes: 100,
        transmitted_bytes: 100,
        sampled_at_ms: 1_000,
    };
    let current = TrafficTotals {
        received_bytes: 2_100,
        transmitted_bytes: 600,
        sampled_at_ms: 3_000,
    };
    assert_eq!(traffic_rates(Some(&previous), &current), (1_000, 250));
    assert_eq!(traffic_rates(None, &current), (0, 0));

    let buckets = vec![
        TrafficHourBucket {
            hour: 3,
            download_bytes: 10,
            upload_bytes: 2,
        },
        TrafficHourBucket {
            hour: 99,
            download_bytes: 5,
            upload_bytes: 5,
        },
    ];
    let normalized = normalize_traffic_buckets(&buckets);
    assert_eq!(normalized[3].download_bytes, 10);
    assert_eq!(normalized.len(), 24);
}

#[test]
fn highlighter_tokenizes_log_lines() {
    let line = "2026-01-01T10:00:00Z INFO proxy: 127.0.0.1:8080 target.rs:1:2: key=value \"text\"";
    let highlighted = tokenize_log_line(line);
    assert_eq!(highlighted.level.as_deref(), Some("info"));
    assert!(highlighted
        .tokens
        .iter()
        .any(|token| token.kind == "timestamp"));
    assert!(highlighted
        .tokens
        .iter()
        .any(|token| token.kind == "level-info"));
    assert!(highlighted
        .tokens
        .iter()
        .any(|token| token.kind == "address"));
    assert!(highlighted.tokens.iter().any(|token| token.kind == "field"));
    assert!(highlighted
        .tokens
        .iter()
        .any(|token| token.kind == "string"));
    assert_eq!(
        highlighted
            .tokens
            .iter()
            .map(|token| token.value.clone())
            .collect::<String>(),
        line
    );
}

#[test]
fn highlighter_tokenizes_toml() {
    let lines = tokenize_toml("[tun]\n# note\nenabled = true\nname = \"ppaass\" # tail\n");
    assert_eq!(lines.len(), 5);
    assert!(lines[0].tokens.iter().any(|token| token.kind == "section"));
    assert!(lines[1].tokens[0].kind == "comment");
    assert!(lines[2].tokens.iter().any(|token| token.kind == "key"));
    assert!(lines[2].tokens.iter().any(|token| token.kind == "equals"));
    assert!(lines[2].tokens.iter().any(|token| token.kind == "boolean"));
    assert!(lines[3].tokens.iter().any(|token| token.kind == "string"));
    assert_eq!(lines[3].tokens.last().unwrap().kind, "comment");
    assert_eq!(
        lines[4].tokens,
        vec![desktop_agent_ui::logic::highlighters::TomlToken {
            value: String::new(),
            kind: "plain".to_string(),
        }]
    );
}

#[test]
fn domain_rules_respect_public_suffixes() {
    assert_eq!(domain_to_direct_rule("Example.COM."), "example.com");
    assert_eq!(domain_to_direct_rule("www.example.com"), "*.example.com");
    assert_eq!(domain_to_direct_rule("co.uk"), "co.uk");
    assert_eq!(domain_to_direct_rule("foo.github.io"), "foo.github.io");
    assert_eq!(
        domain_to_direct_rule("www.foo.github.io"),
        "*.foo.github.io"
    );
    assert_eq!(
        domains_to_direct_rules(&["a.com".into(), "b.a.com".into(), "a.com".into()]),
        vec!["a.com", "*.a.com"]
    );
    assert!(is_ip_address("10.0.0.1"));
    assert!(is_ip_address("::1"));
    assert!(!is_ip_address("300.0.0.1"));
    assert!(direct_rule_covers_domain("*.example.com", "a.example.com"));
    assert!(!direct_rule_covers_domain("*.example.com", "example.com"));
    assert_eq!(
        domains_and_addresses_to_direct_rules(&["www.example.com".into()], &["1.1.1.1".into()]),
        vec!["*.example.com", "1.1.1.1"]
    );
    let selected = selected_domains_to_new_direct_rules(
        &["a.example.com".into(), "www.other.com".into()],
        &["2.2.2.2".into()],
        &["*.example.com".into(), "www.other.com".into()],
    );
    assert_eq!(selected, vec!["2.2.2.2"]);
    assert_eq!(
        direct_rules_matching_domains_and_addresses(
            &["*.example.com".into(), "1.1.1.1".into(), "other.cn".into()],
            &["a.example.com".into()],
            &["1.1.1.1".into()]
        ),
        vec!["*.example.com", "1.1.1.1"]
    );
}
