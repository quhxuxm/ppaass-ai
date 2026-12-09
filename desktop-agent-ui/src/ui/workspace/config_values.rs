use super::WorkspaceView;
use crate::models::AgentConfigSummary;

pub(super) const TEXT_FIELDS: [&str; 19] = [
    "listen_addr",
    "transport_mode",
    "udp_session_pool_size",
    "connect_timeout_secs",
    "compression_mode",
    "log_level",
    "log_dir",
    "log_file",
    "runtime_threads",
    "udp_yamux_sessions",
    "udp_yamux_max_streams_per_session",
    "udp_yamux_open_stream_timeout_secs",
    "udp_yamux_keepalive_interval_secs",
    "udp_yamux_connection_write_timeout_secs",
    "udp_yamux_stream_window_size_kb",
    "tun_name",
    "tun_ipv4",
    "tun_mtu",
    "tun_packet_capture_file",
];

pub(super) fn text_values(summary: &AgentConfigSummary) -> Vec<(&'static str, String)> {
    vec![
        ("listen_addr", summary.listen_addr.clone()),
        ("transport_mode", summary.transport_mode.clone()),
        (
            "udp_session_pool_size",
            summary.udp_session_pool_size.to_string(),
        ),
        (
            "connect_timeout_secs",
            summary.connect_timeout_secs.to_string(),
        ),
        ("compression_mode", summary.compression_mode.clone()),
        ("log_level", summary.log_level.clone()),
        ("log_dir", summary.log_dir.clone().unwrap_or_default()),
        ("log_file", summary.log_file.clone()),
        (
            "runtime_threads",
            summary.effective_runtime_threads.to_string(),
        ),
        ("udp_yamux_sessions", summary.udp_yamux_sessions.to_string()),
        (
            "udp_yamux_max_streams_per_session",
            summary.udp_yamux_max_streams_per_session.to_string(),
        ),
        (
            "udp_yamux_open_stream_timeout_secs",
            summary.udp_yamux_open_stream_timeout_secs.to_string(),
        ),
        (
            "udp_yamux_keepalive_interval_secs",
            summary.udp_yamux_keepalive_interval_secs.to_string(),
        ),
        (
            "udp_yamux_connection_write_timeout_secs",
            summary.udp_yamux_connection_write_timeout_secs.to_string(),
        ),
        (
            "udp_yamux_stream_window_size_kb",
            summary.udp_yamux_stream_window_size_kb.to_string(),
        ),
        ("tun_name", summary.tun_name.clone()),
        ("tun_ipv4", summary.tun_ipv4.clone()),
        ("tun_mtu", summary.tun_mtu.to_string()),
        (
            "tun_packet_capture_file",
            summary.tun_packet_capture_file.clone(),
        ),
    ]
}

impl WorkspaceView {
    pub(super) fn sync_config_inputs(&self, cx: &mut gpui::App) {
        let Some(config) = self.config.as_ref() else {
            return;
        };
        for (field, value) in text_values(&config.summary) {
            let Some(input) = self.config_inputs.get(field) else {
                continue;
            };
            if input.read(cx).content() != value {
                input.update(cx, |input, cx| input.set_content_silent(value.clone(), cx));
            }
        }
    }

    pub(super) fn config_input(
        &self,
        field: &'static str,
        _cx: &gpui::App,
    ) -> Option<gpui::Entity<gpuikit::input::InputState>> {
        self.config_inputs.get(field).cloned()
    }
}
