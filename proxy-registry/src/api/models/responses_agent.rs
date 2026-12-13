use super::super::*;

#[derive(Debug, Serialize)]
pub(crate) struct AgentProxyEntryResponse {
    pub(crate) proxy_entry_id: String,
    pub(crate) label: String,
    pub(crate) address: String,
    pub(crate) description: String,
    pub(crate) icon_key: String,
    pub(crate) outbound_source_ips: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) selected_outbound_source_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) entry_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) online: Option<bool>,
}
