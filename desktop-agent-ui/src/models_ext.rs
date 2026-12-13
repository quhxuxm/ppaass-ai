use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProxyEntry {
    #[serde(default)]
    pub proxy_entry_id: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub icon_key: String,
    #[serde(default)]
    pub outbound_source_ips: Vec<String>,
    #[serde(default)]
    pub selected_outbound_source_ip: Option<String>,
    #[serde(default)]
    pub entry_id: Option<String>,
    #[serde(default)]
    pub online: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProxyEntrySelection {
    #[serde(default)]
    pub entries: Vec<ProxyEntry>,
    #[serde(default)]
    pub selected_proxy_entry_ids: Vec<String>,
    #[serde(default)]
    pub proxy_entry_source_ips: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProxyEntrySpeedResult {
    #[serde(default)]
    pub latency_ms: u64,
    #[serde(default)]
    pub download_bytes: u64,
    #[serde(default)]
    pub download_millis: u64,
    #[serde(default)]
    pub bytes_per_second: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AdminKeyRequest {
    #[serde(default)]
    pub request_id: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub avatar_url: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub request_message: Option<String>,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub requested_at: i64,
    #[serde(default)]
    pub proxy_address_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AdminProxyAddress {
    #[serde(default)]
    pub proxy_address_id: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub address: String,
    #[serde(default)]
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AdminKeyRequestInbox {
    #[serde(default)]
    pub requests: Vec<AdminKeyRequest>,
    #[serde(default)]
    pub proxy_addresses: Vec<AdminProxyAddress>,
}
