use super::super::SystemDnsServer;
use crate::error::{AgentError, Result};
use std::fs;
use std::net::{IpAddr, Ipv4Addr};

mod command;

use command::run_nft;

/// A route-type output hook forces a new lookup after resolved's per-interface
/// socket lookup. The existing DNS host routes then deliver packets to the TUN.
/// Scope it to resolved's UID, DNS upstreams, and TCP/UDP 53. Agent sockets and
/// other services retain their marks and interface bindings.
pub fn dns_route_rules(owner_uid: u32, resolver_uid: u32, servers: &[IpAddr]) -> String {
    let table = table_name(owner_uid);
    let mut rules = format!(
        "add table inet {table}\n\
         add chain inet {table} output {{ type route hook output priority mangle; policy accept; }}\n"
    );
    for ip in servers {
        if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
            continue;
        }
        let family = if ip.is_ipv4() { "ip" } else { "ip6" };
        for protocol in ["udp", "tcp"] {
            rules.push_str(&format!(
                "add rule inet {table} output meta skuid {resolver_uid} {family} daddr {ip} \
                 {protocol} dport 53 counter meta mark set meta mark | 0x40000000\n"
            ));
        }
    }
    rules
}

pub fn resolved_uid_from_passwd(passwd: &str) -> Option<u32> {
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        if fields.next()? != "systemd-resolve" {
            return None;
        }
        fields.next()?;
        fields.next()?.parse().ok()
    })
}

pub fn uses_resolved_stub(resolv_conf: &str) -> bool {
    resolv_conf.lines().any(|line| {
        let mut fields = line.split_whitespace();
        fields.next() == Some("nameserver")
            && fields.next().is_some_and(|address| {
                matches!(address.parse::<Ipv4Addr>(), Ok(ip) if ip == Ipv4Addr::new(127, 0, 0, 53)
                    || ip == Ipv4Addr::new(127, 0, 0, 54))
            })
    })
}

fn table_name(uid: u32) -> String {
    format!("ppaass_agent_dns_{uid}")
}

pub(crate) struct LinuxDnsRouteGuard {
    table: String,
    active: bool,
}

impl LinuxDnsRouteGuard {
    pub(crate) fn install(servers: &[SystemDnsServer]) -> Result<Option<Self>> {
        let resolv_conf = fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
        if !uses_resolved_stub(&resolv_conf) {
            return Ok(None);
        }
        let passwd = fs::read_to_string("/etc/passwd")
            .map_err(|error| AgentError::Connection(format!("读取 DNS 服务账号失败：{error}")))?;
        let resolver_uid = resolved_uid_from_passwd(&passwd).ok_or_else(|| {
            AgentError::Connection("无法确定 systemd-resolve 服务账号，不能接管系统 DNS".into())
        })?;
        if servers.is_empty() {
            return Err(AgentError::Connection(
                "未发现 systemd-resolved 的真实 DNS 上游，不能接管系统 DNS".into(),
            ));
        }
        let owner_uid = unsafe { libc::geteuid() };
        let mut guard = Self {
            table: table_name(owner_uid),
            active: true,
        };
        // A previous crash may leave our table. It only requests another route
        // lookup, so it cannot blackhole DNS after the TUN routes disappear.
        guard.cleanup()?;
        let ips = servers.iter().map(|server| server.ip).collect::<Vec<_>>();
        run_nft(&dns_route_rules(owner_uid, resolver_uid, &ips))?;
        guard.active = true;
        Ok(Some(guard))
    }

    pub(crate) fn cleanup(&mut self) -> Result<()> {
        if self.active {
            if let Err(error) = run_nft(&format!("delete table inet {}\n", self.table)) {
                if !error.to_string().contains("No such file or directory") {
                    return Err(error);
                }
            }
            self.active = false;
        }
        Ok(())
    }
}

impl Drop for LinuxDnsRouteGuard {
    fn drop(&mut self) {
        if let Err(error) = self.cleanup() {
            tracing::warn!("清理 Linux DNS 捕获规则失败：{error}");
        }
    }
}
