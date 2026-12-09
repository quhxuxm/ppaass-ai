#![cfg(target_os = "linux")]

use desktop_agent_be::tun_handler::dns::SystemDnsServer;
use desktop_agent_be::tun_handler::dns::linux::dns_servers_from_resolver_files;
use desktop_agent_be::tun_handler::dns::linux::routing::{
    dns_route_rules, resolved_uid_from_passwd, uses_resolved_stub,
};
use std::net::IpAddr;

fn addresses(servers: Vec<SystemDnsServer>) -> Vec<IpAddr> {
    servers.into_iter().map(|server| server.ip).collect()
}

#[test]
fn resolved_stub_discovers_the_real_gateway_dns() {
    let servers = dns_servers_from_resolver_files(
        "# systemd-resolved stub\nnameserver 127.0.0.53\noptions edns0 trust-ad\n",
        Some("# upstream snapshot\nnameserver 192.168.64.1\nsearch .\n"),
        None,
    );
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0].ip, "192.168.64.1".parse::<IpAddr>().unwrap());
    assert_eq!(servers[0].interface_name, None);
}

#[test]
fn explicit_dns_configuration_does_not_capture_stale_daemon_upstreams() {
    let servers = dns_servers_from_resolver_files(
        "nameserver 9.9.9.9\nnameserver 127.0.0.53\n",
        Some("nameserver 192.168.64.1\n"),
        Some("nameserver 192.168.1.1\n"),
    );
    assert_eq!(
        addresses(servers),
        vec!["9.9.9.9".parse::<IpAddr>().unwrap()]
    );
}

#[test]
fn network_manager_upstreams_are_used_without_a_usable_resolved_snapshot() {
    let servers = dns_servers_from_resolver_files(
        "nameserver 127.0.1.1\nnameserver ::1\n",
        Some("nameserver 127.0.0.53\n"),
        Some("nameserver 192.168.1.1\n"),
    );
    assert_eq!(
        addresses(servers),
        vec!["192.168.1.1".parse::<IpAddr>().unwrap()]
    );
}

#[test]
fn upstreams_are_deduplicated_and_invalid_or_local_addresses_are_ignored() {
    let servers = dns_servers_from_resolver_files(
        "nameserver 127.0.0.54\n",
        Some(
            "nameserver 0.0.0.0\nnameserver ::\nnameserver ::1\n\
             nameserver 224.0.0.1\nnameserver ff02::1\nnameserver invalid\n\
             # nameserver 9.9.9.9\nnameserver-other 9.9.9.9\n\
             nameserver 2001:db8::53\nnameserver 192.0.2.53 # DHCP\n\
             nameserver 192.0.2.53\n",
        ),
        None,
    );
    assert_eq!(
        addresses(servers),
        vec![
            "192.0.2.53".parse::<IpAddr>().unwrap(),
            "2001:db8::53".parse::<IpAddr>().unwrap(),
        ]
    );
}

#[test]
fn missing_or_empty_resolver_files_are_supported() {
    assert!(dns_servers_from_resolver_files("", None, None).is_empty());
    assert!(dns_servers_from_resolver_files("nameserver 127.0.0.53\n", None, None).is_empty());
}

#[test]
fn identifies_resolved_stubs_without_matching_comments_or_other_local_resolvers() {
    assert!(uses_resolved_stub("nameserver 127.0.0.53\n"));
    assert!(uses_resolved_stub(" nameserver 127.0.0.54 # proxy stub\n"));
    assert!(!uses_resolved_stub("# nameserver 127.0.0.53\n"));
    assert!(!uses_resolved_stub("nameserver-other 127.0.0.53\n"));
    assert!(!uses_resolved_stub("nameserver 127.0.0.1\n"));
    assert!(!uses_resolved_stub("nameserver 9.9.9.9\n"));
}

#[test]
fn resolves_only_the_resolver_service_account_uid() {
    let passwd = "root:x:0:0:root:/root:/bin/sh\n\
        systemd-resolve:x:989:989:resolver:/:/usr/sbin/nologin\n";
    assert_eq!(resolved_uid_from_passwd(passwd), Some(989));
    assert_eq!(
        resolved_uid_from_passwd("systemd-resolved:x:988:988\n"),
        None
    );
    assert_eq!(
        resolved_uid_from_passwd("systemd-resolve:x:invalid:989\n"),
        None
    );
    assert_eq!(resolved_uid_from_passwd("root:x:0:0\n"), None);
}

#[test]
fn dns_route_hooks_are_scoped_to_service_uid_upstream_addresses_and_dns_ports() {
    let rules = dns_route_rules(
        1000,
        989,
        &[
            "192.168.64.1".parse().unwrap(),
            "2001:db8::53".parse().unwrap(),
        ],
    );
    assert!(rules.contains("add table inet ppaass_agent_dns_1000\n"));
    assert!(rules.contains("type route hook output priority mangle; policy accept;"));
    for protocol in ["udp", "tcp"] {
        assert!(rules.contains(&format!(
            "meta skuid 989 ip daddr 192.168.64.1 {protocol} dport 53"
        )));
        assert!(rules.contains(&format!(
            "meta skuid 989 ip6 daddr 2001:db8::53 {protocol} dport 53"
        )));
    }
    assert_eq!(
        rules
            .matches("meta mark set meta mark | 0x40000000")
            .count(),
        4
    );
    assert!(!rules.contains("dnat"));
    assert!(!rules.contains("flush ruleset"));
    assert!(!rules.contains("redirect"));
}

#[test]
fn local_and_invalid_upstreams_cannot_add_output_hooks() {
    let ips = ["127.0.0.53", "::1", "0.0.0.0", "224.0.0.1"].map(|ip| ip.parse().unwrap());
    assert!(!dns_route_rules(1000, 989, &ips).contains("add rule"));
}
