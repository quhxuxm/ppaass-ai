package com.ppaass.ai.agent;

import com.google.common.net.InetAddresses;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;

final class ManagedProxySourceIps {
    static final int MAX_SOURCE_IPS = 16;
    private static final int MAX_SOURCE_IP_LENGTH = 64;

    private ManagedProxySourceIps() {
    }

    static List<String> normalize(List<String> values)
            throws AgentAuthClient.AuthException {
        if (values == null) {
            return Collections.emptyList();
        }
        if (values.size() > MAX_SOURCE_IPS) {
            throw invalidResponse();
        }
        ArrayList<String> normalized = new ArrayList<>(values.size());
        LinkedHashSet<String> unique = new LinkedHashSet<>();
        for (String value : values) {
            String sourceIp = normalizeSourceIp(value);
            if (!unique.add(sourceIp)) {
                throw invalidResponse();
            }
            normalized.add(sourceIp);
        }
        return Collections.unmodifiableList(normalized);
    }

    static String selected(List<String> pool, String selected)
            throws AgentAuthClient.AuthException {
        if (selected == null || selected.isEmpty()) {
            return effective(pool, null);
        }
        String sourceIp = normalizeSourceIp(selected);
        if (!pool.contains(sourceIp)) {
            throw invalidResponse();
        }
        return sourceIp;
    }

    static String effective(List<String> pool, String selected) {
        if (selected != null && pool.contains(selected)) {
            return selected;
        }
        return pool.isEmpty() ? "" : pool.get(0);
    }

    private static String normalizeSourceIp(String value)
            throws AgentAuthClient.AuthException {
        if (value == null
                || value.isEmpty()
                || value.length() > MAX_SOURCE_IP_LENGTH
                || !value.equals(value.trim())
                || !InetAddresses.isInetAddress(value)) {
            throw invalidResponse();
        }
        InetAddress address = InetAddresses.forString(value);
        if (address.isAnyLocalAddress()
                || address.isLoopbackAddress()
                || address.isMulticastAddress()) {
            throw invalidResponse();
        }
        return value;
    }

    private static AgentAuthClient.AuthException invalidResponse() {
        return new AgentAuthClient.AuthException(
                "Proxy Registry 返回了无效的出口 IP");
    }
}
