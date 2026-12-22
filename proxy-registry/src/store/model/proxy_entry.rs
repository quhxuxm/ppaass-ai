#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyEntryRegistration {
    pub entry_id: String,
    pub version: String,
    pub advertised_address: String,
    pub outbound_source_ips: Vec<String>,
    pub received_at: i64,
}
