package com.ppaass.ai.agent;

import android.content.Context;
import android.content.SharedPreferences;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

final class ManagedProxyEntries {
    static final String PREF_ENTRIES = "managed_selectable_proxy_entries";
    static final String PREF_SELECTED_IDS = "managed_selected_proxy_entry_ids";
    static final String LEGACY_PREF_SELECTED_ID =
            "managed_selected_proxy_entry_id";
    private static final int MAX_ENTRIES = 10_000;

    private ManagedProxyEntries() {
    }

    static Selection require(
            List<AgentAuthDtos.ProxyEntry> values,
            List<String> selectedIds,
            boolean allowed) throws AgentAuthClient.AuthException {
        if (!allowed) {
            if (values != null || selectedIds != null) {
                throw invalidResponse();
            }
            return Selection.empty();
        }
        if (values == null || selectedIds == null || values.size() > MAX_ENTRIES) {
            throw invalidResponse();
        }
        ArrayList<Entry> entries = new ArrayList<>(values.size());
        Set<String> ids = new HashSet<>();
        for (AgentAuthDtos.ProxyEntry value : values) {
            if (value == null) {
                throw invalidResponse();
            }
            String id = requiredText(value.proxy_entry_id, 128);
            String name = requiredText(value.label, 128);
            String description = requiredText(value.description, 256);
            String iconKey = requiredText(value.icon_key, 128);
            String address = ManagedProxyAddresses.normalize(
                    List.of(value.address)).get(0);
            List<String> sourceIps =
                    ManagedProxySourceIps.normalize(value.outbound_source_ips);
            String selectedSourceIp = ManagedProxySourceIps.selected(
                    sourceIps,
                    value.selected_outbound_source_ip);
            if (!ids.add(id)) {
                throw invalidResponse();
            }
            entries.add(new Entry(
                    id,
                    name,
                    description,
                    iconKey,
                    address,
                    Boolean.TRUE.equals(value.online),
                    sourceIps,
                    selectedSourceIp));
        }
        ArrayList<String> normalizedSelectedIds = new ArrayList<>(selectedIds.size());
        Set<String> uniqueSelectedIds = new HashSet<>();
        for (String selectedId : selectedIds) {
            selectedId = requiredText(selectedId, 128);
            if (!ids.contains(selectedId) || !uniqueSelectedIds.add(selectedId)) {
                throw invalidResponse();
            }
            normalizedSelectedIds.add(selectedId);
        }
        if (!entries.isEmpty() && normalizedSelectedIds.isEmpty()) {
            throw invalidResponse();
        }
        return new Selection(entries, normalizedSelectedIds);
    }

    static String serialize(List<Entry> entries) {
        JSONArray array = new JSONArray();
        for (Entry entry : entries) {
            try {
                array.put(new JSONObject()
                        .put("id", entry.id)
                        .put("name", entry.name)
                        .put("description", entry.description)
                        .put("icon_key", entry.iconKey)
                        .put("address", entry.address)
                        .put("online", entry.online)
                        .put("source_ips", new JSONArray(entry.sourceIps))
                        .put("selected_source_ip", entry.selectedSourceIp));
            } catch (JSONException impossible) {
                return "[]";
            }
        }
        return array.toString();
    }

    static Selection load(Context context) {
        SharedPreferences preferences = preferences(context);
        try {
            String encoded = preferences.getString(PREF_ENTRIES, "");
            String encodedSelectedIds = preferences.getString(PREF_SELECTED_IDS, null);
            if (encoded == null || encoded.isEmpty()) {
                return Selection.empty();
            }
            JSONArray array = new JSONArray(encoded);
            ArrayList<Entry> entries = new ArrayList<>(array.length());
            for (int index = 0; index < array.length(); index++) {
                JSONObject value = array.getJSONObject(index);
                List<String> sourceIps = ManagedProxySourceIps.normalize(
                        strings(value.optJSONArray("source_ips")));
                entries.add(new Entry(
                        value.getString("id"),
                        value.getString("name"),
                        value.getString("description"),
                        value.getString("icon_key"),
                        value.getString("address"),
                        value.optBoolean("online", false),
                        sourceIps,
                        ManagedProxySourceIps.effective(
                                sourceIps,
                                value.optString("selected_source_ip", ""))));
            }
            List<String> selectedIds = encodedSelectedIds == null
                    ? legacySelectedIds(preferences)
                    : parseSelectedIds(encodedSelectedIds);
            return new Selection(entries, selectedIds);
        } catch (ClassCastException | JSONException | AgentAuthClient.AuthException error) {
            return Selection.empty();
        }
    }

    private static List<String> strings(JSONArray values) throws JSONException {
        if (values == null) {
            return null;
        }
        ArrayList<String> strings = new ArrayList<>(values.length());
        for (int index = 0; index < values.length(); index++) {
            strings.add(values.getString(index));
        }
        return strings;
    }

    static String serializeSelectedIds(List<String> selectedIds) {
        return new JSONArray(selectedIds).toString();
    }

    private static List<String> parseSelectedIds(String encoded) throws JSONException {
        JSONArray values = new JSONArray(encoded);
        ArrayList<String> selectedIds = new ArrayList<>(values.length());
        for (int index = 0; index < values.length(); index++) {
            selectedIds.add(values.getString(index));
        }
        return selectedIds;
    }

    private static List<String> legacySelectedIds(SharedPreferences preferences) {
        String selectedId = preferences.getString(LEGACY_PREF_SELECTED_ID, "");
        return selectedId == null || selectedId.isEmpty()
                ? Collections.emptyList()
                : Collections.singletonList(selectedId);
    }

    private static String requiredText(String value, int maximum)
            throws AgentAuthClient.AuthException {
        if (value == null || value.isEmpty() || value.length() > maximum
                || value.chars().anyMatch(Character::isISOControl)) {
            throw invalidResponse();
        }
        return value;
    }

    private static SharedPreferences preferences(Context context) {
        return context.getSharedPreferences(
                ManagedCredentials.PREFERENCES_NAME,
                Context.MODE_PRIVATE);
    }

    private static AgentAuthClient.AuthException invalidResponse() {
        return new AgentAuthClient.AuthException(
                "Proxy Registry 返回的 Proxy Entry 列表无效");
    }

    static final class Selection {
        final List<Entry> entries;
        final List<String> selectedIds;

        Selection(List<Entry> entries, List<String> selectedIds) {
            this.entries = Collections.unmodifiableList(new ArrayList<>(entries));
            this.selectedIds = Collections.unmodifiableList(
                    new ArrayList<>(selectedIds));
        }

        static Selection empty() {
            return new Selection(Collections.emptyList(), Collections.emptyList());
        }
    }

    static final class Entry {
        final String id;
        final String name;
        final String description;
        final String iconKey;
        final String address;
        final boolean online;
        final List<String> sourceIps;
        final String selectedSourceIp;

        Entry(
                String id,
                String name,
                String description,
                String iconKey,
                String address,
                boolean online,
                List<String> sourceIps,
                String selectedSourceIp) {
            this.id = id;
            this.name = name;
            this.description = description;
            this.iconKey = iconKey;
            this.address = address;
            this.online = online;
            this.sourceIps = sourceIps;
            this.selectedSourceIp = selectedSourceIp;
        }

        Entry withSelectedSourceIp(String sourceIp) {
            return new Entry(
                    id,
                    name,
                    description,
                    iconKey,
                    address,
                    online,
                    sourceIps,
                    sourceIp);
        }
    }
}
