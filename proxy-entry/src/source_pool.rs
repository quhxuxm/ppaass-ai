//! 出站源 IP 池：支持静态配置和按网卡运行期自动发现。

use arc_swap::ArcSwap;
use if_addrs::{IfAddr, Interface, get_if_addrs};
use std::collections::BTreeSet;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use crate::config::ProxyConfig;

const MAX_POOL_ADDRESSES: usize = proxy_control_protocol::MAX_OUTBOUND_SOURCE_IPS;

#[derive(Debug)]
pub struct SourceIpPool {
    interface: Option<String>,
    auto_discover: bool,
    addresses: ArcSwap<Vec<IpAddr>>,
}

impl SourceIpPool {
    /// 从 Entry 配置创建源 IP 池。
    ///
    /// 自动发现模式要求明确的非 `auto` 网卡名，并在启动时先扫描一次；
    /// 静态模式保留配置顺序，后续不会变化。
    pub fn from_config(config: &ProxyConfig) -> io::Result<Arc<Self>> {
        let has_explicit_pool = config
            .outbound_source_ips
            .iter()
            .any(|source_ip| !source_ip.trim().is_empty());
        if !config.outbound_source_ips_auto {
            return Self::from_strings(&config.outbound_source_ips);
        }
        if has_explicit_pool {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "outbound_source_ips_auto 不能与 outbound_source_ips 同时配置",
            ));
        }
        let interface = config
            .outbound_interface
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "配置 outbound_source_ips_auto 时必须指定明确的 outbound_interface",
                )
            })?;
        if interface.eq_ignore_ascii_case("auto") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "配置 outbound_source_ips_auto 时不支持 outbound_interface = \"auto\"",
            ));
        }

        let pool = Arc::new(Self {
            interface: Some(interface.to_string()),
            auto_discover: true,
            addresses: ArcSwap::from_pointee(Vec::new()),
        });
        pool.refresh()?;
        Ok(pool)
    }

    /// 从静态配置字符串创建源 IP 池，保留顺序并去重。
    pub fn from_strings(source_ips: &[String]) -> io::Result<Arc<Self>> {
        let mut addresses = Vec::new();
        for raw in source_ips
            .iter()
            .map(|source_ip| source_ip.trim())
            .filter(|source_ip| !source_ip.is_empty())
        {
            let address = raw.parse::<IpAddr>().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("出站源 IP 不是合法地址：{raw}"),
                )
            })?;
            if addresses.contains(&address) {
                continue;
            }
            if addresses.len() >= MAX_POOL_ADDRESSES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("出站源 IP 池不能超过 {MAX_POOL_ADDRESSES} 个地址"),
                ));
            }
            addresses.push(address);
        }
        Ok(Arc::new(Self {
            interface: None,
            auto_discover: false,
            addresses: ArcSwap::from_pointee(addresses),
        }))
    }

    pub fn is_auto(&self) -> bool {
        self.auto_discover
    }

    pub fn interface(&self) -> Option<&str> {
        self.interface.as_deref()
    }

    pub fn contains(&self, address: IpAddr) -> bool {
        self.addresses.load().contains(&address)
    }

    pub fn addresses(&self) -> Arc<Vec<IpAddr>> {
        self.addresses.load_full()
    }

    pub fn registration_addresses(&self) -> Vec<String> {
        self.addresses
            .load()
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// 自动模式下重新扫描网卡。返回是否发生变化；静态池始终返回 false。
    pub fn refresh(&self) -> io::Result<bool> {
        if !self.auto_discover {
            return Ok(false);
        }
        let interface = self
            .interface
            .as_deref()
            .ok_or_else(|| io::Error::other("自动源 IP 池缺少网卡名"))?;
        let discovered = discover_interface_addresses(interface)?;
        let current = self.addresses.load_full();
        let mut next = current
            .iter()
            .copied()
            .filter(|address| discovered.contains(address))
            .collect::<Vec<_>>();
        for address in discovered {
            if next.len() >= MAX_POOL_ADDRESSES {
                break;
            }
            if !next.contains(&address) {
                next.push(address);
            }
        }
        if current.as_slice() == next.as_slice() {
            return Ok(false);
        }
        self.addresses.store(Arc::new(next));
        Ok(true)
    }
}

/// 读取指定网卡的可用地址，过滤回环、组播、未指定和链路本地地址。
pub fn discover_interface_addresses(interface: &str) -> io::Result<Vec<IpAddr>> {
    let mut interface_exists = false;
    let mut addresses = BTreeSet::new();
    for iface in get_if_addrs()? {
        if !interface_owns_address(interface, &iface) {
            continue;
        }
        interface_exists = true;
        let address = match iface.addr {
            IfAddr::V4(address) => IpAddr::V4(address.ip),
            IfAddr::V6(address) => IpAddr::V6(address.ip),
        };
        if is_usable_source_ip(address) {
            addresses.insert(address);
        }
    }
    if !interface_exists {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("出站网络设备不存在：{interface}"),
        ));
    }
    Ok(addresses.into_iter().collect())
}

pub(crate) fn interface_owns_address(interface: &str, address: &Interface) -> bool {
    // Linux getifaddrs 返回 IPv4 地址标签（如 eth0:1），实际设备仍是 eth0。
    address.name == interface
        || (cfg!(target_os = "linux")
            && matches!(address.addr, IfAddr::V4(_))
            && address
                .name
                .split_once(':')
                .is_some_and(|(device, label)| device == interface && !label.is_empty()))
}

pub fn is_usable_source_ip(address: IpAddr) -> bool {
    if address.is_unspecified() || address.is_loopback() || address.is_multicast() {
        return false;
    }
    match address {
        IpAddr::V4(address) => !address.is_link_local() && !address.is_broadcast(),
        IpAddr::V6(address) => !address.is_unicast_link_local(),
    }
}
