pub mod client_connection;
pub mod direct_tcp;
pub mod dns;
pub mod error;
pub mod quic;
pub mod task_guard;
pub mod tcp_keepalive;
pub mod tcp_listener;
pub mod tls_client_hello;
pub mod transport;
pub mod tun_control;
pub mod yamux_settings;

pub use client_connection::{
    AuthenticatedConnection, AuthenticationFailure, BindInterface, ClientConnectionConfig,
    ClientStream, ProxyEndpointAffinity, UdpClientConnection, UdpClientStream, UdpSessionSlot,
    VerifiedProxyAuthStatus, YAMUX_OPEN_STREAM_TIMEOUT_MESSAGE,
    YAMUX_SESSION_STREAM_CAPACITY_EXHAUSTED_MESSAGE, YAMUX_TARGET_CONNECT_RESPONSE_TIMEOUT_MESSAGE,
    YamuxClientConnection, YamuxClientStream, auth_failure_code, bind_socket_to_interface,
    subscribe_verified_proxy_auth_statuses,
};
pub use direct_tcp::connect_tcp_happy_eyeballs;
pub use error::{CommonError, Result};
pub use quic::{QuicPolicy, QuicUdpStats, QuicUdpStatsSnapshot};
pub use task_guard::{install_known_smoltcp_panic_hook, panic_payload_message, spawn_guarded};
pub use tcp_keepalive::{
    PROXY_TCP_KEEPALIVE_INTERVAL, PROXY_TCP_KEEPALIVE_RETRIES, PROXY_TCP_KEEPALIVE_TIME,
    PROXY_TCP_USER_TIMEOUT, configure_proxy_tcp_socket, configure_proxy_tcp_stream,
};
pub use tcp_listener::{DEFAULT_TCP_LISTEN_BACKLOG, bind_tcp_listener_with_backlog};
pub use tls_client_hello::tls_client_hello_server_name;
pub use transport::TransportMode;
pub use yamux_settings::{YamuxConfig, YamuxServerConfig, YamuxSettings, YamuxTransportConfig};

/// TCP relay copy buffer for HTTP CONNECT, SOCKS, and TUN data paths.
///
/// Tokio's default bidirectional copy buffer is 8KB. HLS/video segment downloads
/// move megabytes through each tunnel, so a 256KB buffer lowers wakeups and small
/// writes without creating large per-connection memory spikes on small proxies.
/// Each relay allocates two of these (one per direction).
pub const TCP_RELAY_COPY_BUFFER_SIZE: usize = 256 * 1024;

use std::time::{SystemTime, UNIX_EPOCH};
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, fmt};

pub fn current_timestamp() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

pub fn generate_id() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);

    let timestamp = current_timestamp();
    let counter = COUNTER.fetch_add(1, Ordering::SeqCst);
    format!("{}-{}", timestamp, counter)
}

/// 初始化全局 tracing。
///
/// 若 `log_dir` 不为空，日志只会按天滚动写入该目录下的文件，不再同时输出到控制台。
/// 开启文件日志时，返回的 guard 必须在程序整个生命周期内保持存活。
pub fn init_tracing(log_dir: Option<&str>, log_file: &str, log_level: &str) -> Option<WorkerGuard> {
    let filter = EnvFilter::new(log_level);

    if let Some(log_dir) = log_dir {
        let file_appender = tracing_appender::rolling::daily(log_dir, log_file);
        let (non_blocking, guard) = tracing_appender::non_blocking(file_appender);
        let file_layer = fmt::layer()
            .with_writer(non_blocking)
            .with_target(true)
            .with_thread_ids(true)
            .with_line_number(true)
            .with_ansi(false);
        tracing_subscriber::registry()
            .with(filter)
            .with(file_layer)
            .init();
        Some(guard)
    } else {
        let stdout_layer = fmt::layer()
            .with_target(true)
            .with_thread_ids(true)
            .with_line_number(true)
            .with_ansi(true);
        tracing_subscriber::registry()
            .with(filter)
            .with(stdout_layer)
            .init();
        None
    }
}
