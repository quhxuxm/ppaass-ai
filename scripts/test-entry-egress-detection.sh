#!/bin/bash
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck disable=SC1091
. "$repo_root/deploy/proxy-entry/detect-egress.sh"

address_mode="multi"
route_mode="default"
ipv6_mode="none"

ip() {
    case "$*" in
        "-o -4 route show default")
            [ "$route_mode" = "default" ] || return 0
            printf 'default via 192.0.2.1 dev eth0 proto dhcp metric 100\n'
            ;;
        "-o -4 addr show dev eth0 scope global")
            case "$address_mode" in
                multi)
                    printf '2: eth0    inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0\n'
                    printf '2: eth0    inet 192.0.2.11/24 brd 192.0.2.255 scope global secondary eth0\n'
                    ;;
                single)
                    printf '2: eth0    inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0\n'
                    ;;
                ipv6-only) ;;
                *) return 1 ;;
            esac
            ;;
        "-o -6 addr show dev eth0 scope global")
            if [ "$ipv6_mode" = "global" ]; then
                printf '2: eth0    inet6 2001:db8::10/64 scope global\n'
            fi
            ;;
        "-o addr show dev eth0")
            case "$address_mode" in
                ipv6-only)
                    printf '2: eth0    inet6 2001:db8::10/64 scope global\n'
                    ;;
                *)
                    printf '2: eth0    inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0\n'
                    printf '2: eth0    inet 192.0.2.11/24 brd 192.0.2.255 scope global secondary eth0\n'
                    printf '2: eth0    inet6 2001:db8::10/64 scope global\n'
                    ;;
            esac
            ;;
        "link show dev eth0") return 0 ;;
        "link show dev missing0") return 1 ;;
        *)
            echo "unexpected ip invocation: $*" >&2
            return 1
            ;;
    esac
}

fail() {
    echo "$*" >&2
    exit 1
}

assert_resolved() {
    local expected_interface="$1"
    local expected_count="$2"
    [ "$RESOLVED_OUTBOUND_INTERFACE" = "$expected_interface" ] || \
        fail "expected interface '$expected_interface', got '$RESOLVED_OUTBOUND_INTERFACE'"
    [ "${#RESOLVED_OUTBOUND_SOURCE_IPS[@]}" -eq "$expected_count" ] || \
        fail "expected $expected_count source IPs, got ${#RESOLVED_OUTBOUND_SOURCE_IPS[@]}"
}

expect_failure() {
    if resolve_outbound_settings "$@" >/dev/null 2>&1; then
        fail "expected outbound settings to fail for: $*"
    fi
}

address_mode="multi"
route_mode="default"
ipv6_mode="none"
resolve_outbound_settings "" ""
assert_resolved "eth0" 2
[ "${RESOLVED_OUTBOUND_SOURCE_IPS[0]}" = "192.0.2.10" ] || fail "unexpected first auto IPv4"
[ "${RESOLVED_OUTBOUND_SOURCE_IPS[1]}" = "192.0.2.11" ] || fail "unexpected second auto IPv4"

address_mode="single"
resolve_outbound_settings "" ""
assert_resolved "" 0

address_mode="multi"
ipv6_mode="global"
resolve_outbound_settings "" ""
assert_resolved "" 0
ipv6_mode="none"

route_mode="empty"
address_mode="multi"
resolve_outbound_settings "" ""
assert_resolved "" 0

address_mode="multi"
resolve_outbound_settings "eth0" ""
assert_resolved "eth0" 2

address_mode="single"
resolve_outbound_settings "eth0" ""
assert_resolved "eth0" 0

address_mode="ipv6-only"
resolve_outbound_settings "eth0" ""
assert_resolved "eth0" 0

address_mode="multi"
ipv6_mode="global"
resolve_outbound_settings "eth0" ""
assert_resolved "eth0" 0
ipv6_mode="none"

address_mode="multi"
resolve_outbound_settings "eth0" "192.0.2.10, 192.0.2.11"
assert_resolved "eth0" 2

resolve_outbound_settings "eth0" "2001:db8::10"
assert_resolved "eth0" 1
[ "${RESOLVED_OUTBOUND_SOURCE_IPS[0]}" = "2001:db8::10" ] || fail "unexpected IPv6 source"

resolve_outbound_settings "auto" ""
assert_resolved "auto" 0

expect_failure "auto" "192.0.2.10"
expect_failure "" "192.0.2.10"
expect_failure "missing0" ""
expect_failure "eth0;rm" ""
expect_failure "eth0" "192.0.2.99"
expect_failure "eth0" "192.0.2.10,192.0.2.10"
expect_failure "eth0" "127.0.0.1"
expect_failure "eth0" "fe80::1"

echo "Proxy Entry egress detection checks passed"
