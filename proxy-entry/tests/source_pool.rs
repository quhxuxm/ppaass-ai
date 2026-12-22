use if_addrs::get_if_addrs;
use proxy_entry::config::ProxyConfig;
use proxy_entry::source_pool::{SourceIpPool, is_usable_source_ip};
use std::net::IpAddr;

fn parse_config(extra: &str) -> ProxyConfig {
    toml::from_str(&format!(
        r#"
listen_addr = "127.0.0.1:0"
entry_id = "entry-test"
advertised_address = "proxy.example.com:443"
registry_url = "http://127.0.0.1:8797"
registry_control_token_path = "control-token"
authorization_database_path = "authorization.sqlite3"
{extra}
"#
    ))
    .unwrap()
}

fn pool_error(config: &ProxyConfig) -> std::io::Error {
    match SourceIpPool::from_config(config) {
        Ok(_) => panic!("源 IP 池应当初始化失败"),
        Err(error) => error,
    }
}

#[test]
fn static_pool_preserves_order_and_deduplicates() {
    let pool = SourceIpPool::from_strings(&[
        "203.0.113.10".to_string(),
        "2001:db8::10".to_string(),
        "203.0.113.10".to_string(),
        "  ".to_string(),
    ])
    .unwrap();

    assert!(!pool.is_auto());
    assert_eq!(
        pool.registration_addresses(),
        vec!["203.0.113.10".to_string(), "2001:db8::10".to_string()]
    );
    assert!(pool.contains("2001:db8::10".parse().unwrap()));
    assert!(!pool.contains("192.0.2.10".parse().unwrap()));
}

#[test]
fn static_pool_rejects_invalid_addresses() {
    let error = match SourceIpPool::from_strings(&["not-an-ip".to_string()]) {
        Ok(_) => panic!("非法源 IP 应当初始化失败"),
        Err(error) => error,
    };
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
}

#[test]
fn static_pool_rejects_more_than_the_protocol_limit() {
    let source_ips = (1..=17)
        .map(|octet| format!("192.0.2.{octet}"))
        .collect::<Vec<_>>();
    let error = match SourceIpPool::from_strings(&source_ips) {
        Ok(_) => panic!("超过协议上限的源 IP 池应当初始化失败"),
        Err(error) => error,
    };
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
}

#[test]
fn auto_pool_requires_explicit_interface() {
    let config = parse_config("outbound_source_ips_auto = true");
    let error = pool_error(&config);
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert!(error.to_string().contains("outbound_interface"));
}

#[test]
fn auto_pool_rejects_auto_interface_sentinel() {
    let config = parse_config("outbound_interface = \"auto\"\noutbound_source_ips_auto = true");
    let error = pool_error(&config);
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert!(error.to_string().contains("outbound_interface"));
}

#[test]
fn auto_pool_rejects_static_pool() {
    let config = parse_config(
        "outbound_interface = \"eth0\"\n\
         outbound_source_ips_auto = true\n\
         outbound_source_ips = [\"203.0.113.10\"]",
    );
    let error = pool_error(&config);
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
}

#[test]
fn auto_pool_rejects_missing_interface() {
    let config = parse_config(
        "outbound_interface = \"ppaass-interface-that-does-not-exist\"\n\
         outbound_source_ips_auto = true",
    );
    let error = pool_error(&config);
    assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
}

#[test]
fn auto_pool_filters_loopback_and_link_local_addresses() {
    let loopback_interface = get_if_addrs()
        .unwrap()
        .into_iter()
        .find(|iface| match &iface.addr {
            if_addrs::IfAddr::V4(addr) => addr.ip.is_loopback(),
            if_addrs::IfAddr::V6(addr) => addr.ip.is_loopback(),
        });
    let Some(interface) = loopback_interface else {
        return;
    };
    let config = parse_config(&format!(
        "outbound_interface = \"{}\"\noutbound_source_ips_auto = true",
        interface.name
    ));
    let pool = SourceIpPool::from_config(&config).unwrap();
    assert!(pool.is_auto());
    assert_eq!(pool.interface(), Some(interface.name.as_str()));
    for address in pool.addresses().iter() {
        assert!(is_usable_source_ip(*address));
        assert!(!is_loopback_or_link_local(*address));
    }
    assert!(pool.refresh().is_ok());
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn auto_pool_includes_labeled_ipv4_addresses() {
    use proxy_entry::connection::EgressState;
    use std::net::SocketAddr;

    let interfaces = get_if_addrs().unwrap();
    for address in &interfaces {
        let if_addrs::IfAddr::V4(ipv4) = &address.addr else {
            continue;
        };
        let Some((device, _)) = address.name.split_once(':') else {
            continue;
        };
        let ip = IpAddr::V4(ipv4.ip);
        if !is_usable_source_ip(ip) {
            continue;
        }

        let config = parse_config(&format!(
            "outbound_interface = \"{device}\"\noutbound_source_ips_auto = true"
        ));
        let pool = SourceIpPool::from_config(&config).unwrap();
        assert!(pool.contains(ip), "{ip} under {} is missing", address.name);
        let egress = EgressState::with_source_pool(Some(device), None, pool).unwrap();
        let target = SocketAddr::new(ip, 9).to_string();
        let socket = egress.connect_udp_from(&target, Some(ip)).await.unwrap();
        assert_eq!(socket.local_addr().unwrap().ip(), ip);
        println!(
            "verified discovery and UDP source binding for {} ({ip})",
            address.name
        );
    }
}

fn is_loopback_or_link_local(address: IpAddr) -> bool {
    address.is_loopback()
        || match address {
            IpAddr::V4(address) => address.is_link_local(),
            IpAddr::V6(address) => address.is_unicast_link_local(),
        }
}
