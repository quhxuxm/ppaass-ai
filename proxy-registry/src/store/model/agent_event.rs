use std::collections::BTreeMap;

use super::UserRecord;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentEventRecord {
    pub revision: u64,
    pub kind: String,
    pub account_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserAuthorizationSnapshotQuery {
    pub entry_id: String,
    pub after_username: Option<String>,
    pub expected_revision: Option<u64>,
    pub limit: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserAuthorizationSnapshotPage {
    pub revision: u64,
    pub users: Vec<UserRecord>,
    pub outbound_source_ips: BTreeMap<String, Option<String>>,
    pub next_cursor: Option<String>,
}
