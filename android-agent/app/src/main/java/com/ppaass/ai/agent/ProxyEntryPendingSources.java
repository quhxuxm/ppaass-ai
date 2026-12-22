package com.ppaass.ai.agent;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

final class ProxyEntryPendingSources {
    private final Map<String, String> current = new HashMap<>();
    private final Map<String, String> pending = new HashMap<>();

    ProxyEntryPendingSources(List<ManagedProxyEntries.Entry> entries) {
        for (ManagedProxyEntries.Entry entry : entries) {
            current.put(entry.id, entry.selectedSourceIp);
            pending.put(entry.id, entry.selectedSourceIp);
        }
    }

    String pendingSource(String entryId) {
        return pending.getOrDefault(entryId, "");
    }

    void select(String entryId, String sourceIp) {
        if (!sourceIp.isEmpty()) {
            pending.put(entryId, sourceIp);
        }
    }

    boolean changed(String entryId) {
        return !Objects.equals(current.get(entryId), pending.get(entryId));
    }

    boolean hasChanges(Set<String> entryIds) {
        for (String entryId : entryIds) {
            if (changed(entryId)) {
                return true;
            }
        }
        return false;
    }

    ManagedProxyEntries.Entry applied(ManagedProxyEntries.Entry entry) {
        String sourceIp = pendingSource(entry.id);
        return sourceIp.isEmpty() ? entry : entry.withSelectedSourceIp(sourceIp);
    }
}
