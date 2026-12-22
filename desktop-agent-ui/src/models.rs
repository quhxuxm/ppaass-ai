use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TabKey {
    Overview,
    AdminRequests,
    Forwarding,
    Egress,
    Routing,
    Capture,
    Diagnostics,
    Logs,
    Toml,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuthPhase {
    #[default]
    Checking,
    Anonymous,
    Authenticated,
    LoggingOut,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct AgentAuthAccount {
    pub username: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub avatar_url: Option<String>,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub key_version: i64,
    #[serde(default)]
    pub expires_at: Option<i64>,
}

impl AgentAuthAccount {
    pub fn is_admin(&self) -> bool {
        self.role == "admin"
    }

    pub fn has_permission(&self, permission: &str) -> bool {
        self.is_admin() || self.permissions.iter().any(|item| item == permission)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AccountStatus {
    #[default]
    Active,
    Expired,
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AgentUpdatePhase {
    #[default]
    Idle,
    Checking,
    UpToDate,
    Available,
    Downloading,
    Installing,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct AgentUpdateStatus {
    #[serde(default)]
    pub phase: AgentUpdatePhase,
    #[serde(default)]
    pub current_version: String,
    #[serde(default)]
    pub latest_version: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub published_at: Option<String>,
    #[serde(default)]
    pub downloaded_bytes: u64,
    #[serde(default)]
    pub total_bytes: Option<u64>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub checked_at: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct LoadedAgentConfig {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub raw: String,
    #[serde(default)]
    pub summary: AgentConfigSummary,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct AgentAuthState {
    #[serde(default)]
    pub authenticated: bool,
    #[serde(default)]
    pub account: Option<AgentAuthAccount>,
    #[serde(default)]
    pub account_status: Option<AccountStatus>,
    #[serde(default)]
    pub permission_sync_error: Option<String>,
    #[serde(default)]
    pub config: Option<LoadedAgentConfig>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct AgentConfigSummary {
    #[serde(default)]
    pub listen_addr: String,
    #[serde(default)]
    pub transport_mode: String,
    #[serde(default)]
    pub udp_session_pool_size: usize,
    #[serde(default)]
    pub connect_timeout_secs: u64,
    #[serde(default)]
    pub compression_mode: String,
    #[serde(default)]
    pub log_level: String,
    #[serde(default)]
    pub log_dir: Option<String>,
    #[serde(default)]
    pub log_file: String,
    #[serde(default)]
    pub runtime_threads: Option<usize>,
    #[serde(default)]
    pub effective_runtime_threads: usize,
    #[serde(default)]
    pub udp_yamux_sessions: usize,
    #[serde(default)]
    pub udp_yamux_max_streams_per_session: usize,
    #[serde(default)]
    pub udp_yamux_open_stream_timeout_secs: u64,
    #[serde(default)]
    pub udp_yamux_keepalive_interval_secs: u64,
    #[serde(default)]
    pub udp_yamux_connection_write_timeout_secs: u64,
    #[serde(default)]
    pub udp_yamux_stream_window_size_kb: usize,
    #[serde(default)]
    pub tun_enabled: bool,
    #[serde(default)]
    pub tun_name: String,
    #[serde(default)]
    pub tun_ipv4: String,
    #[serde(default)]
    pub tun_mtu: u64,
    #[serde(default)]
    pub tun_proxy_udp: bool,
    #[serde(default)]
    pub tun_proxy_dns: bool,
    #[serde(default)]
    pub tun_quic_policy: String,
    #[serde(default)]
    pub tun_packet_capture_file: String,
    #[serde(default)]
    pub direct_mode: String,
    #[serde(default)]
    pub direct_rules: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AgentState {
    #[serde(default)]
    pub running: bool,
    #[serde(default)]
    pub managed: bool,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub config_path: Option<String>,
    #[serde(default)]
    pub binary_path: Option<String>,
    #[serde(default)]
    pub logs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PacketCaptureRuntimeStatus {
    #[serde(default)]
    pub available: bool,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub file: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ConnectivityReport {
    #[serde(default)]
    pub listen_addr: String,
    #[serde(default)]
    pub tun_enabled: bool,
    #[serde(default)]
    pub tun_name: String,
    #[serde(default)]
    pub tun_ready: bool,
    #[serde(default)]
    pub tun_status: String,
    #[serde(default)]
    pub agent_reachable: bool,
    #[serde(default)]
    pub generated_at_ms: u128,
    #[serde(default)]
    pub results: Vec<ConnectivityCheck>,
    #[serde(default)]
    pub tun_results: Vec<ConnectivityCheck>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ConnectivityCheck {
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub proxy_url: String,
    #[serde(default)]
    pub success: bool,
    #[serde(default)]
    pub http_code: Option<u16>,
    #[serde(default)]
    pub duration_ms: u128,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NetworkTrafficSnapshot {
    #[serde(default)]
    pub sampled_at_ms: u128,
    #[serde(default)]
    pub total_received_bytes: u64,
    #[serde(default)]
    pub total_transmitted_bytes: u64,
    #[serde(default)]
    pub interfaces: Vec<NetworkInterfaceTraffic>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NetworkInterfaceTraffic {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub received_bytes: u64,
    #[serde(default)]
    pub transmitted_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DnsResolutionRecord {
    #[serde(default)]
    pub timestamp_ms: u128,
    #[serde(default)]
    pub resolver: String,
    #[serde(default)]
    pub client: String,
    #[serde(default)]
    pub upstream: String,
    #[serde(default)]
    pub query: String,
    #[serde(default)]
    pub record_type: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub answers: Vec<String>,
    #[serde(default)]
    pub duration_ms: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PacketCaptureReport {
    #[serde(default)]
    pub file: String,
    #[serde(default)]
    pub exists: bool,
    #[serde(default)]
    pub file_size: u64,
    #[serde(default)]
    pub modified_at_ms: Option<u128>,
    #[serde(default)]
    pub total_packets: usize,
    #[serde(default)]
    pub returned_packets: usize,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub upload_packets: usize,
    #[serde(default)]
    pub upload_bytes: u64,
    #[serde(default)]
    pub download_packets: usize,
    #[serde(default)]
    pub download_bytes: u64,
    #[serde(default)]
    pub packets: Vec<CapturedPacket>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CapturedPacket {
    #[serde(default)]
    pub number: usize,
    #[serde(default)]
    pub timestamp_ms: u64,
    #[serde(default)]
    pub direction: String,
    #[serde(default)]
    pub ip_version: u8,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub sub_protocol: Option<String>,
    #[serde(default)]
    pub proxy_protocol: Option<String>,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub source_port: Option<u16>,
    #[serde(default)]
    pub destination: String,
    #[serde(default)]
    pub destination_port: Option<u16>,
    #[serde(default)]
    pub length: usize,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub payload_length: usize,
    #[serde(default)]
    pub payload_hex: String,
    #[serde(default)]
    pub payload_text: String,
    #[serde(default)]
    pub protocol_layers: Vec<ProtocolLayer>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ProtocolLayer {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub fields: Vec<ProtocolField>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ProtocolField {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub value: String,
}

pub use crate::models_ext::*;
