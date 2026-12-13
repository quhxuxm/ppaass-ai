//! proxy 访问目标服务器的出站连接层。
//!
//! 默认情况下直接使用系统路由；配置 `outbound_interface` 后，会先选择出站设备和本地源地址，
//! 再把 TCP/UDP socket 绑定到指定接口。`auto` 模式会根据路由表选择原始默认出口，
//! 用于避免 proxy 与 TUN/agent 同机运行时，proxy 的目标流量又被路由回 TUN。

mod auto;
mod bind;
mod dns_resolver;
mod retry;
mod route_guard;
mod source;
mod stream;
mod udp_socket;

use crate::source_pool::SourceIpPool;
use auto::AutoInterfaceSelector;
pub use auto::{default_route, should_refresh_routes};
use bind::bind_socket_to_interface;
pub use dns_resolver::{ExplicitDnsResolver, parse_response, parse_upstream};
use retry::{connect_tcp_default_resolved_with_retry, connect_tcp_default_with_retry};
use route_guard::TargetRouteGuard;
use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, Type};
use source::{BoundSource, interface_bind_addrs};
use std::borrow::Cow;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
pub use stream::EgressTcpStream;
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
pub use udp_socket::split_domain_target;
use udp_socket::{
    connect_context_error, connect_udp_addr, connect_udp_default, connect_udp_default_addr,
    connect_udp_default_resolved,
};

// proxy 到目标站点的出站 TCP 缓冲。
// 视频分片下载通常是目标站点到 proxy 的大流量下行，默认系统缓冲在高 RTT 或蜂窝网络下
// 容易过早限制 TCP 窗口；1MB 与 Android agent 侧保持一致，能给 HLS burst 留出余量。
const PROXY_EGRESS_TCP_BUFFER_SIZE: usize = 1024 * 1024;
const PROXY_EGRESS_UDP_BUFFER_SIZE: usize = 1024 * 1024;
pub struct EgressState {
    // None 表示完全交给系统默认路由；Some 表示需要做接口/源地址绑定。
    interface: Option<InterfaceSelection>,
    // 配置 dns_upstream_addr 后，普通域名目标也通过该上游显式解析。
    dns_resolver: Option<ExplicitDnsResolver>,
    // Entry 的出站源 IP 池；静态配置或运行期自动发现。
    source_pool: Arc<SourceIpPool>,
}

enum InterfaceSelection {
    // 显式指定的网卡名，例如 en0、eth0、Ethernet。
    Named(String),
    // 逻辑值 auto：按目标地址和路由表动态选择出口网卡。
    Auto(AutoInterfaceSelector),
}

impl EgressState {
    pub fn new(interface: Option<&str>, dns_upstream_addr: Option<&str>) -> io::Result<Self> {
        Self::with_source_ips(interface, dns_upstream_addr, &[])
    }

    pub fn with_source_ips(
        interface: Option<&str>,
        dns_upstream_addr: Option<&str>,
        source_ips: &[String],
    ) -> io::Result<Self> {
        let source_pool = SourceIpPool::from_strings(source_ips)?;
        Self::with_source_pool(interface, dns_upstream_addr, source_pool)
    }

    pub fn with_source_pool(
        interface: Option<&str>,
        dns_upstream_addr: Option<&str>,
        source_pool: Arc<SourceIpPool>,
    ) -> io::Result<Self> {
        // 启动阶段解析出站设备配置；auto 模式会读取初始路由表并在失效时刷新。
        let interface = match normalize_interface(interface) {
            Some(interface) if auto::is_auto_interface(interface) => {
                Some(InterfaceSelection::Auto(AutoInterfaceSelector::new()?))
            }
            Some(interface) => Some(InterfaceSelection::Named(interface.to_string())),
            None => None,
        };
        let dns_resolver = ExplicitDnsResolver::from_config(dns_upstream_addr)?;
        Ok(Self {
            interface,
            dns_resolver,
            source_pool,
        })
    }

    fn validate_preferred_source(
        &self,
        preferred_source: Option<IpAddr>,
    ) -> io::Result<Option<IpAddr>> {
        let Some(ip) = preferred_source else {
            return Ok(None);
        };
        if self.source_pool.contains(ip) {
            Ok(Some(ip))
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("选定的出站源 IP {ip} 不在 Entry 的出站源 IP 池中"),
            ))
        }
    }

    pub async fn connect_tcp(&self, target_addr: &str) -> io::Result<EgressTcpStream> {
        self.connect_tcp_from(target_addr, None).await
    }

    pub async fn connect_tcp_from(
        &self,
        target_addr: &str,
        preferred_source: Option<IpAddr>,
    ) -> io::Result<EgressTcpStream> {
        let preferred_source = self.validate_preferred_source(preferred_source)?;
        // 两项都未配置时保持原有系统 resolver + 默认路由行为。
        if self.interface.is_none() && self.dns_resolver.is_none() {
            if preferred_source.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "配置出站源 IP 时必须指定 outbound_interface",
                ));
            }
            let stream = connect_tcp_default_with_retry(target_addr).await?;
            tune_egress_tcp_stream(&stream, "默认出站 TCP 连接");
            return Ok(EgressTcpStream::new(stream, None));
        }

        let destinations = self.resolve_target(target_addr).await?;
        if self.interface.is_none() {
            if preferred_source.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "配置出站源 IP 时必须指定 outbound_interface",
                ));
            }
            let stream = connect_tcp_default_resolved_with_retry(&destinations).await?;
            tune_egress_tcp_stream(&stream, "显式解析出站 TCP 连接");
            return Ok(EgressTcpStream::new(stream, None));
        }

        // 指定设备或 auto 模式需要按目标地址族选择可用源地址后再连接。
        connect_tcp_with_interface(&destinations, self, preferred_source).await
    }

    pub async fn connect_udp(&self, target_addr: &str) -> io::Result<UdpSocket> {
        self.connect_udp_from(target_addr, None).await
    }

    pub async fn connect_udp_from(
        &self,
        target_addr: &str,
        preferred_source: Option<IpAddr>,
    ) -> io::Result<UdpSocket> {
        let preferred_source = self.validate_preferred_source(preferred_source)?;
        // 两项都未配置时保留原来的系统 resolver 路径。
        if self.interface.is_none() && self.dns_resolver.is_none() {
            if preferred_source.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "配置出站源 IP 时必须指定 outbound_interface",
                ));
            }
            return connect_udp_default(target_addr).await;
        }

        let destinations = self.resolve_target(target_addr).await?;
        if self.interface.is_none() {
            if preferred_source.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "配置出站源 IP 时必须指定 outbound_interface",
                ));
            }
            return connect_udp_default_resolved(&destinations).await;
        }

        // 指定设备或 auto 模式复用同一套出站设备选择逻辑。
        connect_udp_with_interface(&destinations, self, preferred_source).await
    }

    fn interface_for_dst(&self, dst: SocketAddr) -> io::Result<Cow<'_, str>> {
        // Named 直接使用配置值；auto 则从可刷新的路由表快照中选择出口设备。
        match &self.interface {
            Some(InterfaceSelection::Named(interface)) => Ok(Cow::Borrowed(interface.as_str())),
            Some(InterfaceSelection::Auto(selector)) => {
                selector.interface_for_dst(dst).map(Cow::Owned)
            }
            None => Err(io::Error::other("未配置出站网络设备")),
        }
    }

    pub async fn resolve_target(&self, target_addr: &str) -> io::Result<Vec<SocketAddr>> {
        // 数字地址始终直通，配置显式 DNS 后也不能为它发出查询。
        if let Ok(address) = target_addr.parse::<SocketAddr>() {
            return Ok(vec![address]);
        }

        let addresses = if let Some(resolver) = &self.dns_resolver {
            let (host, port) = split_domain_target(target_addr)?;
            if let Ok(ip) = host.parse::<IpAddr>() {
                vec![SocketAddr::new(ip, port)]
            } else {
                resolver.resolve(self, host, port).await?
            }
        } else {
            tokio::net::lookup_host(target_addr).await?.collect()
        };

        if addresses.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("未解析到目标地址：{target_addr}"),
            ));
        }
        Ok(addresses)
    }

    pub(super) async fn connect_udp_resolved_addr(&self, dst: SocketAddr) -> io::Result<UdpSocket> {
        self.connect_udp_resolved_addr_from(dst, None).await
    }

    async fn connect_udp_resolved_addr_from(
        &self,
        dst: SocketAddr,
        preferred_source: Option<IpAddr>,
    ) -> io::Result<UdpSocket> {
        let preferred_source = self.validate_preferred_source(preferred_source)?;
        if self.interface.is_none() {
            if preferred_source.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "配置出站源 IP 时必须指定 outbound_interface",
                ));
            }
            return connect_udp_default_addr(dst).await;
        }

        let interface = self.interface_for_dst(dst)?;
        let sources = interface_bind_addrs(&interface, dst, preferred_source)?;
        let mut last_error = None;
        for source in sources {
            match connect_udp_addr(dst, &interface, source).await {
                Ok(socket) => return Ok(socket),
                Err(err) => {
                    last_error = Some(connect_context_error(&interface, source.addr, dst, err));
                }
            }
        }

        Err(last_error.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("出站设备 {interface} 没有可用于 {dst} 的源地址"),
            )
        }))
    }
}

async fn connect_tcp_with_interface(
    destinations: &[SocketAddr],
    egress_state: &EgressState,
    preferred_source: Option<IpAddr>,
) -> io::Result<EgressTcpStream> {
    if egress_state.interface.is_none() {
        if preferred_source.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "配置出站源 IP 时必须指定 outbound_interface",
            ));
        }
        let stream = connect_tcp_default_resolved_with_retry(destinations).await?;
        tune_egress_tcp_stream(&stream, "默认出站 TCP 连接");
        return Ok(EgressTcpStream::new(stream, None));
    }

    let mut last_error = None;
    for &dst in destinations {
        // 一个域名可能解析出多个 IPv4/IPv6 地址；逐个尝试能提升可达性。
        // 对每个解析出的目标地址，先确定要绑定的出站设备。
        let interface = match egress_state.interface_for_dst(dst) {
            Ok(interface) => interface,
            Err(err) => {
                last_error = Some(err);
                continue;
            }
        };
        // 再从该设备上挑选与目标地址族匹配的本地源地址。
        let sources = match interface_bind_addrs(&interface, dst, preferred_source) {
            Ok(sources) => sources,
            Err(err) => {
                last_error = Some(err);
                continue;
            }
        };

        for source in sources {
            // 尝试按候选源地址连接，失败则继续尝试下一个候选。
            match connect_tcp_addr(dst, &interface, source).await {
                Ok(stream) => return Ok(stream),
                Err(err) => {
                    last_error = Some(connect_context_error(&interface, source.addr, dst, err));
                }
            }
        }
    }

    Err(last_error.unwrap_or_else(|| io::Error::other("所有目标地址连接失败")))
}

async fn connect_udp_with_interface(
    destinations: &[SocketAddr],
    egress_state: &EgressState,
    preferred_source: Option<IpAddr>,
) -> io::Result<UdpSocket> {
    if egress_state.interface.is_none() {
        if preferred_source.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "配置出站源 IP 时必须指定 outbound_interface",
            ));
        }
        return connect_udp_default_resolved(destinations).await;
    }

    let mut last_error = None;
    for &dst in destinations {
        // UDP 也遍历所有解析结果；只有成功 bind + connect 的 socket 才会返回给 relay。
        // UDP 与 TCP 使用相同的出口设备选择，确保两种协议路径一致。
        match egress_state
            .connect_udp_resolved_addr_from(dst, preferred_source)
            .await
        {
            Ok(socket) => return Ok(socket),
            Err(err) => {
                last_error = Some(err);
            }
        }
    }

    Err(last_error.unwrap_or_else(|| io::Error::other("所有目标地址连接失败")))
}

fn normalize_interface(interface: Option<&str>) -> Option<&str> {
    interface.map(str::trim).filter(|name| !name.is_empty())
}

async fn connect_tcp_addr(
    dst: SocketAddr,
    interface: &str,
    source: BoundSource,
) -> io::Result<EgressTcpStream> {
    let socket = Socket::new(Domain::for_address(dst), Type::STREAM, Some(Protocol::TCP))?;
    // 先绑定到指定网卡，再按需安装目标旁路路由，避免流量回到 TUN。
    bind_socket_to_interface(&socket, interface, source.interface_index, dst)?;
    let route_guard = TargetRouteGuard::install(interface, source.interface_index, dst)?;
    // 最后绑定本地源地址并交给 Tokio 执行异步 connect。
    socket.bind(&SockAddr::from(source.addr))?;
    socket.set_nonblocking(true)?;

    let stream = TcpSocket::from_std_stream(socket.into())
        .connect(dst)
        .await?;
    tune_egress_tcp_stream(&stream, "绑定出站 TCP 连接");
    Ok(EgressTcpStream::new(stream, route_guard))
}

pub fn source_ip_matches_target_family(source: IpAddr, target: IpAddr) -> bool {
    source.is_ipv4() == target.is_ipv4()
}

fn tune_egress_tcp_stream(stream: &TcpStream, context: &str) {
    if let Err(err) = stream.set_nodelay(true) {
        tracing::warn!("设置 {context} TCP_NODELAY 失败，将继续使用默认 TCP 行为: {err}");
    }

    // 缓冲调优是 best-effort：部分系统会按内核上限截断或拒绝设置。
    // 设置失败不能影响连接建立，否则一个内核参数差异就会变成用户可见的请求失败。
    let sock_ref = SockRef::from(stream);
    if let Err(err) = sock_ref.set_recv_buffer_size(PROXY_EGRESS_TCP_BUFFER_SIZE) {
        tracing::warn!("设置 {context} 接收缓冲失败，将继续使用系统默认值: {err}");
    }
    if let Err(err) = sock_ref.set_send_buffer_size(PROXY_EGRESS_TCP_BUFFER_SIZE) {
        tracing::warn!("设置 {context} 发送缓冲失败，将继续使用系统默认值: {err}");
    }
}
