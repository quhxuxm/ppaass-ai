use desktop_agent_ui::models::{
    AgentAdminKeyRequestApproval, AgentAdminKeyRequestRejection, AgentAuthAccount,
    AgentAuthAccountStatus, AgentAuthState, AgentDeviceLoginProgress, AgentKeyRotationRequest,
    AgentLoginRequest, AgentProxyEntry, AgentProxyEntrySelection, AGENT_PACKET_CAPTURE_PERMISSION,
};

#[test]
fn agent_login_request_rejects_frontend_endpoint_override() {
    let accepted = serde_json::from_value::<AgentLoginRequest>(serde_json::json!({
        "username": "alice",
        "password": "password"
    }));
    assert!(accepted.is_ok());

    let rejected = serde_json::from_value::<AgentLoginRequest>(serde_json::json!({
        "username": "alice",
        "password": "password",
        "proxyRegistryUrl": "https://attacker.example.com"
    }));
    assert!(rejected.is_err());
}

#[test]
fn key_rotation_request_accepts_an_optional_reason_only() {
    let accepted = serde_json::from_value::<AgentKeyRotationRequest>(serde_json::json!({
        "password": "password",
        "reason": "管理员更新自己的连接密钥"
    }));
    assert!(accepted.is_ok());

    let rejected = serde_json::from_value::<AgentKeyRotationRequest>(serde_json::json!({
        "password": "password",
        "username": "attacker",
        "proxyRegistryUrl": "https://attacker.example.com"
    }));
    assert!(rejected.is_err());
}

#[test]
fn admin_key_request_commands_reject_unknown_or_missing_fields() {
    let approval = serde_json::json!({
        "requestId": "kreq_1",
        "expiresAt": 4_000_000_000_i64,
        "proxyAddressIds": ["pxy_1"],
        "reason": "已核实申请用途"
    });
    assert!(serde_json::from_value::<AgentAdminKeyRequestApproval>(approval.clone()).is_ok());
    let mut unexpected = approval;
    unexpected["agentAccessToken"] = serde_json::json!("must-stay-in-rust");
    assert!(serde_json::from_value::<AgentAdminKeyRequestApproval>(unexpected).is_err());
    assert!(serde_json::from_value::<AgentAdminKeyRequestRejection>(
        serde_json::json!({"requestId": "kreq_1", "reason": "请补充说明"})
    )
    .is_ok());
    assert!(serde_json::from_value::<AgentAdminKeyRequestRejection>(
        serde_json::json!({"requestId": "kreq_1", "username": "alice"})
    )
    .is_err());
}

#[test]
fn legacy_persisted_account_gets_safe_role_and_permission_defaults() {
    let account = serde_json::from_value::<AgentAuthAccount>(serde_json::json!({
        "username": "alice",
        "key_version": 7,
        "expires_at": null
    }))
    .unwrap();

    assert_eq!(account.role, "user");
    assert_eq!(account.permissions, ["key.rotate"]);
}

#[test]
fn agent_permissions_are_fail_closed_for_users_and_implicit_for_admins() {
    let mut user = AgentAuthAccount {
        username: "alice".to_string(),
        display_name: None,
        avatar_url: None,
        role: "user".to_string(),
        permissions: Vec::new(),
        key_version: 1,
        expires_at: None,
    };
    assert!(user
        .require_permission(AGENT_PACKET_CAPTURE_PERMISSION)
        .is_err());
    user.permissions
        .push(AGENT_PACKET_CAPTURE_PERMISSION.to_string());
    assert!(user
        .require_permission(AGENT_PACKET_CAPTURE_PERMISSION)
        .is_ok());

    user.role = "admin".to_string();
    user.permissions.clear();
    assert!(user
        .require_permission(AGENT_PACKET_CAPTURE_PERMISSION)
        .is_ok());
}

#[test]
fn auth_state_does_not_serialize_control_plane_endpoint() {
    let state = AgentAuthState {
        authenticated: true,
        account: Some(AgentAuthAccount {
            username: "alice".to_string(),
            display_name: None,
            avatar_url: None,
            role: "user".to_string(),
            permissions: vec!["key.rotate".to_string()],
            key_version: 1,
            expires_at: Some(1_800_000_000),
        }),
        account_status: Some(AgentAuthAccountStatus::Active),
        permission_sync_error: None,
        config: None,
    };

    let serialized = serde_json::to_string(&state).unwrap();
    assert!(!serialized.contains("proxy_registry"));
    assert!(!serialized.contains("attacker.example.com"));
}

#[test]
fn device_login_progress_never_serializes_device_or_private_credentials() {
    let progress = AgentDeviceLoginProgress {
        status: "authorization_pending".to_string(),
        user_code: "ABCD-EFGH-JKMN".to_string(),
        expires_at: 1_800_000_000,
        retry_after_seconds: 5,
        auth_state: None,
    };

    let serialized = serde_json::to_string(&progress).unwrap();
    assert!(serialized.contains("ABCD-EFGH-JKMN"));
    for secret_field in [
        "device_code",
        "private_key",
        "proxy_registry",
        "verification_uri",
    ] {
        assert!(!serialized.contains(secret_field));
    }
}

#[test]
fn proxy_entry_selection_never_serializes_connection_addresses() {
    let selection = AgentProxyEntrySelection {
        entries: vec![AgentProxyEntry {
            proxy_entry_id: "pxy_shanghai".to_string(),
            label: "上海 · 尊享节点".to_string(),
            address: "127.0.0.1:18881".to_string(),
            description: "低延迟线路".to_string(),
            icon_key: "building".to_string(),
            outbound_source_ips: Vec::new(),
            selected_outbound_source_ip: None,
            entry_id: Some("entry_shanghai".to_string()),
            online: Some(true),
        }],
        selected_proxy_entry_ids: vec!["pxy_shanghai".to_string()],
        proxy_entry_source_ips: std::collections::BTreeMap::new(),
    };

    let serialized = serde_json::to_string(&selection).unwrap();
    assert!(serialized.contains("上海 · 尊享节点"));
    assert!(serialized.contains("building"));
    assert!(!serialized.contains("127.0.0.1"));
    assert!(!serialized.contains("address"));
}

#[test]
fn update_status_round_trips_phase_and_progress() {
    use desktop_agent_ui::models::{AgentUpdatePhase, AgentUpdateStatus};

    let status = AgentUpdateStatus {
        phase: AgentUpdatePhase::Downloading,
        current_version: "0.1.5".to_string(),
        latest_version: Some("0.2.0".to_string()),
        notes: Some("修复传输策略保存问题".to_string()),
        published_at: Some("2026-12-22T00:00:00Z".to_string()),
        downloaded_bytes: 512,
        total_bytes: Some(1024),
        error: None,
        checked_at: Some(1_800_000_000_000),
    };
    let value = serde_json::to_value(&status).unwrap();
    assert_eq!(value["phase"], "downloading");
    assert_eq!(value["downloaded_bytes"], 512);
    let decoded: AgentUpdateStatus = serde_json::from_value(value).unwrap();
    assert_eq!(decoded, status);

    let failed: AgentUpdateStatus =
        serde_json::from_value(serde_json::json!({"phase": "failed", "error": "离线"})).unwrap();
    assert_eq!(failed.phase, AgentUpdatePhase::Failed);
    assert_eq!(failed.current_version, "");
    assert_eq!(failed.latest_version, None);
}
