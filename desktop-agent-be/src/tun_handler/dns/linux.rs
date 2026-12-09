use super::{SystemDnsServer, normalize_dns_servers};
use std::fs;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub mod routing;

pub(super) fn system_dns_servers() -> Vec<SystemDnsServer> {
    let resolv_conf = fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    let resolved = fs::read_to_string("/run/systemd/resolve/resolv.conf").ok();
    let network_manager = fs::read_to_string("/run/NetworkManager/no-stub-resolv.conf").ok();
    dns_servers_from_resolver_files(
        &resolv_conf,
        resolved.as_deref(),
        network_manager.as_deref(),
    )
}

/// Local resolver stubs cannot be captured by ordinary TUN host routes. Use
/// their upstream snapshot when resolv.conf contains no routable DNS servers.
/// Never merge a stale daemon snapshot into an explicit resolv.conf setup.
pub fn dns_servers_from_resolver_files(
    resolv_conf: &str,
    resolved: Option<&str>,
    network_manager: Option<&str>,
) -> Vec<SystemDnsServer> {
    for content in [Some(resolv_conf), resolved, network_manager]
        .into_iter()
        .flatten()
    {
        let mut servers = content
            .lines()
            .filter_map(|line| {
                let mut fields = line.split_whitespace();
                if fields.next()? != "nameserver" {
                    return None;
                }
                Some(SystemDnsServer {
                    ip: fields.next()?.parse().ok()?,
                    interface_name: None,
                })
            })
            .collect();
        normalize_dns_servers(&mut servers);
        if !servers.is_empty() {
            return servers;
        }
    }
    Vec::new()
}

pub(super) fn flush_system_dns_cache() {
    // A cached answer never produces a DNS packet for the TUN to observe.
    // This is best effort, bounded, and does not change resolver configuration.
    let Ok(mut child) = Command::new("resolvectl")
        .args(["--no-ask-password", "flush-caches"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return;
    };
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return;
            }
        }
    }
}
