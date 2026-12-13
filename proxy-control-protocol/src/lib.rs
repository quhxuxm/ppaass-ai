//! Proxy Entry 与 Proxy Registry 之间的版本化控制面协议。
//!
//! 这个 crate 只包含不依赖存储实现的 DTO 和协议常量。Entry 不应通过它
//! 获得任何账号密码、私钥信封或 Agent 访问令牌。

use serde::{Deserialize, Serialize};

pub const CONTROL_PROTOCOL_VERSION: u16 = 5;
pub const CONTROL_HEALTH_PATH: &str = "/control/v1/health";
pub const ENTRY_REGISTRATION_PATH: &str = "/control/v1/entries/register";
pub const AUTHORIZATION_SNAPSHOT_PATH: &str = "/control/v1/authorizations/snapshot";
pub const AUTHORIZATION_EVENTS_PATH: &str = "/control/v1/events";
pub const ACCESS_BATCHES_PATH: &str = "/control/v1/access-batches";

pub const MAX_ENTRY_ID_BYTES: usize = 128;
pub const MAX_ENTRY_VERSION_BYTES: usize = 64;
pub const MAX_ADVERTISED_ADDRESS_BYTES: usize = 512;
pub const MAX_OUTBOUND_SOURCE_IPS: usize = 16;
pub const MAX_OUTBOUND_SOURCE_IP_BYTES: usize = 64;
pub const MAX_BATCH_ID_BYTES: usize = 128;
pub const MAX_ACCESS_EVENTS_PER_BATCH: usize = 200;
pub const DEFAULT_AUTHORIZATION_SNAPSHOT_LIMIT: u16 = 256;
pub const MAX_AUTHORIZATION_SNAPSHOT_LIMIT: u16 = 256;
pub const MAX_AUTHORIZATION_SNAPSHOT_ENTRIES: usize = 100_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlHealthResponse {
    pub status: String,
    pub protocol_version: u16,
    pub registry_instance_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryRegistrationRequest {
    pub entry_id: String,
    pub version: String,
    pub protocol_version: u16,
    pub advertised_address: String,
    pub outbound_source_ips: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryRegistrationResponse {
    pub registry_instance_id: String,
    pub protocol_version: u16,
    pub received_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationSnapshot {
    pub username: String,
    pub public_key_pem: String,
    pub permissions: Vec<String>,
    pub enabled: bool,
    pub key_version: i64,
    pub expires_at: Option<i64>,
    pub outbound_source_ip: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationSnapshotQuery {
    /// 当前 Entry 的稳定标识；Registry 按该 Entry 返回用户选择的出站源 IP。
    pub entry_id: String,
    /// 首页面省略；后续页面使用上一页返回的最后一个用户名。
    pub after_username: Option<String>,
    /// 首页面省略；后续页面必须携带首页面返回的同一个 revision。
    pub revision: Option<u64>,
    pub limit: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationSnapshotResponse {
    pub authorizations: Vec<AuthorizationSnapshot>,
    pub revision: u64,
    /// 有下一页时等于本页最后一个用户名；服务端必须填满请求的 limit。
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationEvent {
    pub revision: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccessProtocol {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessEvent {
    pub username: String,
    pub protocol: AccessProtocol,
    pub target_host: String,
    pub target_port: u16,
    pub accessed_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessBatchRequest {
    pub entry_id: String,
    pub batch_id: String,
    pub events: Vec<AccessEvent>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessBatchResponse {
    pub accepted: bool,
}
