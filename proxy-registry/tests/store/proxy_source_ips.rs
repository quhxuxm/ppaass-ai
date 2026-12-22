use super::*;
use std::collections::BTreeMap;

#[tokio::test]
async fn source_pool_selection_is_scoped_to_account_and_entry() {
    let (_directory, store) = test_store().await;
    store
        .register_proxy_entry(ProxyEntryRegistration {
            entry_id: "entry-edge".to_string(),
            version: "1.0.0".to_string(),
            advertised_address: "edge.example:443".to_string(),
            outbound_source_ips: vec!["203.0.113.10".to_string(), "203.0.113.11".to_string()],
            received_at: 100,
        })
        .await
        .unwrap();
    let entry = ProxyAddressRepository::list_proxy_addresses(&store)
        .await
        .unwrap()
        .into_iter()
        .find(|address| address.entry_id.as_deref() == Some("entry-edge"))
        .unwrap();
    store
        .create_managed_user(managed_user(
            "acc-edge",
            "edge",
            "edge",
            AccountRole::Admin,
            None,
        ))
        .await
        .unwrap();
    store
        .update_managed_user(
            "acc-edge",
            ManagedUserUpdate {
                proxy_address_ids: Some(vec![entry.proxy_address_id.clone()]),
                ..ManagedUserUpdate::default()
            },
        )
        .await
        .unwrap();

    let managed = store.get_managed_user("acc-edge").await.unwrap().unwrap();
    assert_eq!(
        managed.proxy_entry_source_ips[&entry.proxy_address_id],
        ["203.0.113.10", "203.0.113.11"]
    );
    assert!(managed.selected_proxy_entry_source_ips.is_empty());

    let invalid = store
        .select_proxy_addresses(
            "acc-edge",
            std::slice::from_ref(&entry.proxy_address_id),
            &BTreeMap::from([(entry.proxy_address_id.clone(), "192.0.2.10".to_string())]),
            "agent.proxy_entry.select",
        )
        .await
        .unwrap_err();
    assert!(matches!(
        invalid,
        UserRepositoryError::ProxyEntrySourceIpNotAllowed { .. }
    ));

    let selected = store
        .select_proxy_addresses(
            "acc-edge",
            std::slice::from_ref(&entry.proxy_address_id),
            &BTreeMap::from([(entry.proxy_address_id.clone(), "203.0.113.11".to_string())]),
            "agent.proxy_entry.select",
        )
        .await
        .unwrap();
    assert_eq!(
        selected.selected_proxy_entry_source_ips[&entry.proxy_address_id],
        "203.0.113.11"
    );

    let snapshot = store
        .read_authorization_snapshot_page(UserAuthorizationSnapshotQuery {
            entry_id: "entry-edge".to_string(),
            after_username: None,
            expected_revision: None,
            limit: 10,
        })
        .await
        .unwrap();
    assert_eq!(
        snapshot.outbound_source_ips.get("edge").cloned().flatten(),
        Some("203.0.113.11".to_string())
    );

    store
        .register_proxy_entry(ProxyEntryRegistration {
            entry_id: "entry-edge".to_string(),
            version: "1.0.1".to_string(),
            advertised_address: "edge.example:443".to_string(),
            outbound_source_ips: vec!["203.0.113.11".to_string(), "203.0.113.10".to_string()],
            received_at: 200,
        })
        .await
        .unwrap();
    let managed = store.get_managed_user("acc-edge").await.unwrap().unwrap();
    assert_eq!(
        managed.selected_proxy_entry_source_ips[&entry.proxy_address_id],
        "203.0.113.11"
    );

    store
        .register_proxy_entry(ProxyEntryRegistration {
            entry_id: "entry-edge".to_string(),
            version: "1.0.2".to_string(),
            advertised_address: "edge.example:443".to_string(),
            outbound_source_ips: vec!["203.0.113.10".to_string()],
            received_at: 300,
        })
        .await
        .unwrap();
    let managed = store.get_managed_user("acc-edge").await.unwrap().unwrap();
    assert!(managed.selected_proxy_entry_source_ips.is_empty());
    let snapshot = store
        .read_authorization_snapshot_page(UserAuthorizationSnapshotQuery {
            entry_id: "entry-edge".to_string(),
            after_username: None,
            expected_revision: None,
            limit: 10,
        })
        .await
        .unwrap();
    assert_eq!(
        snapshot.outbound_source_ips.get("edge").cloned().flatten(),
        Some("203.0.113.10".to_string())
    );
}
