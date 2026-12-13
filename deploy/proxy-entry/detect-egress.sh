#!/bin/bash

# 解析 Proxy Entry 宿主机上的出站配置。部署脚本以 root 运行，直接读取目标机路由表，
# 避免把某个 VPS 的网卡名或公网地址硬编码进仓库。

detect_default_ipv4_interface() {
    ip -o -4 route show default 2>/dev/null | awk '
        {
            for (field = 1; field <= NF; field += 1) {
                if ($field == "dev") {
                    print $(field + 1)
                    exit
                }
            }
        }
    '
}

interface_exists() {
    local interface="${1:?interface is required}"
    ip link show dev "$interface" >/dev/null 2>&1
}

validate_interface_name() {
    local interface="${1:-}"
    if [[ ! "$interface" =~ ^[0-9A-Za-z_.:-]{1,32}$ ]]; then
        echo "Invalid outbound interface name: $interface" >&2
        return 2
    fi
}

list_global_ipv4_addresses() {
    local interface="${1:?interface is required}"
    ip -o -4 addr show dev "$interface" scope global 2>/dev/null | awk '
        {
            for (field = 1; field <= NF; field += 1) {
                if ($field == "inet") {
                    split($(field + 1), address, "/")
                    print address[1]
                }
            }
        }
    '
}

list_global_ipv6_addresses() {
    local interface="${1:?interface is required}"
    ip -o -6 addr show dev "$interface" scope global 2>/dev/null | awk '
        {
            for (field = 1; field <= NF; field += 1) {
                if ($field == "inet6") {
                    split($(field + 1), address, "/")
                    print address[1]
                }
            }
        }
    '
}

interface_has_address() {
    local interface="${1:?interface is required}"
    local address="${2:?address is required}"
    local assigned
    local candidate
    assigned="$(ip -o addr show dev "$interface" 2>/dev/null | awk '
        {
            for (field = 1; field <= NF; field += 1) {
                if ($field == "inet" || $field == "inet6") {
                    split($(field + 1), candidate, "/")
                    print candidate[1]
                }
            }
        }
    ')"
    while IFS= read -r candidate; do
        [ "$candidate" = "$address" ] && return 0
    done <<<"$assigned"
    return 1
}

validate_source_address() {
    local address="${1:-}"
    case "$address" in
        ''|*[!0-9A-Fa-f:.]*)
            echo "Invalid outbound source IP: $address" >&2
            return 2
            ;;
    esac
    if [[ "$address" == *:* ]]; then
        case "$address" in
            ::1|fe8*|fe9*|fea*|feb*)
                echo "Refusing loopback or link-local outbound source IP: $address" >&2
                return 2
                ;;
        esac
        return 0
    fi
    if [[ ! "$address" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
        echo "Invalid outbound source IPv4: $address" >&2
        return 2
    fi
    case "$address" in
        0.*|127.*|169.254.*|22[4-9].*|23[0-9].*|24[0-9].*|25[0-5].*)
            echo "Refusing unusable outbound source IPv4: $address" >&2
            return 2
            ;;
    esac
    local octet
    local IFS=.
    for octet in $address; do
        if ((10#$octet > 255)); then
            echo "Invalid outbound source IPv4: $address" >&2
            return 2
        fi
    done
}

# 成功时写入两个全局变量：
#   RESOLVED_OUTBOUND_INTERFACE
#   RESOLVED_OUTBOUND_SOURCE_IPS
#
# 规则：
#   - 空接口 + 空源 IP：探测默认 IPv4 出口；仅当该网卡至少有两个全局 IPv4 且没有
#     全局 IPv6 时启用池，避免默认选中 IPv4 后破坏 IPv6 目标连接。
#   - 接口 auto + 空源 IP：只写 outbound_interface = "auto"，不启用源 IP 池。
#   - 指定接口 + 空源 IP：仅当该网卡至少有两个全局 IPv4 且没有全局 IPv6 时组成池；
#     其他情况只写接口，保留系统默认源地址选择。
#   - 指定接口 + 指定源 IP：逐个校验源 IP 确实位于该网卡上。
resolve_outbound_settings() {
    local requested_interface="${1:-}"
    local requested_sources="${2:-}"
    RESOLVED_OUTBOUND_INTERFACE=""
    RESOLVED_OUTBOUND_SOURCE_IPS=()

    if [ "$requested_interface" = "auto" ]; then
        if [ -n "$requested_sources" ]; then
            echo "outbound_interface=auto cannot be combined with outbound_source_ips" >&2
            return 2
        fi
        RESOLVED_OUTBOUND_INTERFACE="auto"
        return 0
    fi

    local interface="$requested_interface"
    local -a source_ips=()
    if [ -n "$requested_sources" ]; then
        if [ -z "$interface" ]; then
            echo "outbound_source_ips requires an explicit outbound_interface" >&2
            return 2
        fi
        validate_interface_name "$interface" || return 2
        if ! interface_exists "$interface"; then
            echo "Outbound interface does not exist on this Entry host: $interface" >&2
            return 2
        fi
        local normalized="${requested_sources//,/ }"
        read -r -a source_ips <<<"$normalized"
        if [ "${#source_ips[@]}" -eq 0 ]; then
            echo "outbound_source_ips must not be empty" >&2
            return 2
        fi
        local address
        local seen=" "
        for address in "${source_ips[@]}"; do
            validate_source_address "$address" || return 2
            case "$seen" in
                *" $address "*)
                    echo "Duplicate outbound source IP: $address" >&2
                    return 2
                    ;;
            esac
            seen="$seen$address "
            if ! interface_has_address "$interface" "$address"; then
                echo "Outbound source IP $address is not assigned to $interface" >&2
                return 2
            fi
        done
        RESOLVED_OUTBOUND_INTERFACE="$interface"
        RESOLVED_OUTBOUND_SOURCE_IPS=("${source_ips[@]}")
        return 0
    fi

    if [ -z "$interface" ]; then
        interface="$(detect_default_ipv4_interface)"
        if [ -z "$interface" ]; then
            echo "No default IPv4 route found; leaving outbound settings unset." >&2
            return 0
        fi
        local global_ipv6
        global_ipv6="$(list_global_ipv6_addresses "$interface")"
        if [ -n "$global_ipv6" ]; then
            echo "Default egress $interface has a global IPv6 address; leaving outbound settings unset to keep IPv6 targets working." >&2
            return 0
        fi
        source_ips=()
        while IFS= read -r address; do
            [ -n "$address" ] && source_ips+=("$address")
        done < <(list_global_ipv4_addresses "$interface")
        if [ "${#source_ips[@]}" -lt 2 ]; then
            echo "Default egress $interface has fewer than two global IPv4 addresses; leaving outbound settings unset." >&2
            return 0
        fi
    else
        validate_interface_name "$interface" || return 2
        if ! interface_exists "$interface"; then
            echo "Outbound interface does not exist on this Entry host: $interface" >&2
            return 2
        fi
        local global_ipv6
        global_ipv6="$(list_global_ipv6_addresses "$interface")"
        source_ips=()
        while IFS= read -r address; do
            [ -n "$address" ] && source_ips+=("$address")
        done < <(list_global_ipv4_addresses "$interface")
        if [ "${#source_ips[@]}" -lt 2 ] || [ -n "$global_ipv6" ]; then
            RESOLVED_OUTBOUND_INTERFACE="$interface"
            return 0
        fi
    fi

    RESOLVED_OUTBOUND_INTERFACE="$interface"
    RESOLVED_OUTBOUND_SOURCE_IPS=("${source_ips[@]}")
}
