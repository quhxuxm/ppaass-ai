use desktop_agent_ui::logic::config_toml::{
    apply_field_to_toml, coerce_field, default_field_value, fallback_raw_config,
    normalize_quic_policy, normalize_transport_mode, parse_int_like_js,
    redact_managed_identity_from_toml, ConfigFieldValue, FieldInput,
};

#[test]
fn config_defaults_and_redaction() {
    assert_eq!(
        default_field_value("tun_mtu"),
        ConfigFieldValue::Number(1500)
    );
    assert_eq!(
        fallback_raw_config(),
        redact_managed_identity_from_toml(
            desktop_agent_ui::logic::config_toml::FALLBACK_RAW_CONFIG_SOURCE
        )
    );
    let raw = "username = \"u\"\nlisten_addr = \"0.0.0.0:1\"\n\"private_key_path\" = \"k\"\n'proxy_registry_url' = \"r\"\n[tun]\nname = \"x\"\n";
    assert_eq!(
        redact_managed_identity_from_toml(raw),
        "listen_addr = \"0.0.0.0:1\"\n[tun]\nname = \"x\"\n"
    );
}

#[test]
fn config_coerce_rules() {
    assert_eq!(
        coerce_field("tun_mtu", FieldInput::Text("".into())).unwrap(),
        ConfigFieldValue::Number(1500)
    );
    assert_eq!(
        coerce_field("udp_session_pool_size", FieldInput::Text("99".into())).unwrap(),
        ConfigFieldValue::Number(8)
    );
    assert_eq!(
        coerce_field(
            "udp_yamux_stream_window_size_kb",
            FieldInput::Text("1".into())
        )
        .unwrap(),
        ConfigFieldValue::Number(256)
    );
    assert_eq!(
        coerce_field("runtime_threads", FieldInput::Text("0".into())).unwrap(),
        ConfigFieldValue::Number(1)
    );
    assert_eq!(
        coerce_field("tun_quic_policy", FieldInput::Text("weird".into())).unwrap(),
        ConfigFieldValue::Text("allow".into())
    );
    assert_eq!(
        coerce_field("direct_rules", FieldInput::Text("a\r\nb\n\n".into())).unwrap(),
        ConfigFieldValue::Rules(vec!["a".into(), "b".into()])
    );
    assert!(coerce_field("transport_mode", FieldInput::Text("quic".into())).is_err());
    assert_eq!(parse_int_like_js("12abc"), Some(12));
    assert_eq!(parse_int_like_js("abc"), None);
    assert_eq!(normalize_quic_policy("block"), "block");
    assert!(normalize_transport_mode("tcp").is_ok());
}

#[test]
fn config_apply_updates_and_appends() {
    let raw = "listen_addr = \"0.0.0.0:10080\"\n\n[tun]\nenabled = false\nname = \"ppaass-tun\"\n";
    let updated = apply_field_to_toml(
        raw,
        "listen_addr",
        &ConfigFieldValue::Text("0.0.0.0:1".into()),
    )
    .unwrap();
    assert!(updated.contains("listen_addr = \"0.0.0.0:1\""));
    let updated =
        apply_field_to_toml(&updated, "tun_enabled", &ConfigFieldValue::Bool(true)).unwrap();
    assert!(updated.contains("enabled = true"));

    let appended = apply_field_to_toml(
        "listen_addr = \"x\"",
        "direct_rules",
        &ConfigFieldValue::Rules(vec!["a.com".into(), "b.cn".into()]),
    )
    .unwrap();
    assert!(appended.contains("[direct_access]\nrules = [\"a.com\", \"b.cn\"]\n"));

    let multiline = "[direct_access]\nrules = [\n  \"a.com\",\n]\nmode = \"rules\"\n";
    let replaced = apply_field_to_toml(
        multiline,
        "direct_rules",
        &ConfigFieldValue::Rules(vec!["c.com".into()]),
    )
    .unwrap();
    assert!(replaced.contains("rules = [\"c.com\"]"));
    assert!(!replaced.contains("a.com"));
}
