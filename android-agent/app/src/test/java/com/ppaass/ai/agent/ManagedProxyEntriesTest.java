package com.ppaass.ai.agent;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.List;

public final class ManagedProxyEntriesTest {
    @Test
    public void permittedCatalogKeepsPresentationMetadataSeparateFromAddress() throws Exception {
        AgentAuthDtos.ProxyEntry value = entry("pxy_singapore", "Singapore Edge");
        value.address = "proxy-sg.example:443";
        AgentAuthDtos.ProxyEntry backup = entry("pxy_tokyo", "Tokyo Edge");
        backup.address = "proxy-jp.example:80";

        ManagedProxyEntries.Selection selection = ManagedProxyEntries.require(
                List.of(value, backup),
                List.of("pxy_singapore", "pxy_tokyo"),
                true);

        assertEquals(List.of("pxy_singapore", "pxy_tokyo"), selection.selectedIds);
        assertEquals("Singapore Edge", selection.entries.get(0).name);
        assertEquals("entry-sg · v1.2.3", selection.entries.get(0).description);
        assertTrue(selection.entries.get(0).online);
    }

    @Test
    public void entryExposesPoolAndServerSelectedSourceIp() throws Exception {
        AgentAuthDtos.ProxyEntry value = entry("pxy_vultr", "Vultr Edge");
        value.outbound_source_ips = List.of("140.82.30.214", "144.202.40.10");
        value.selected_outbound_source_ip = "144.202.40.10";

        ManagedProxyEntries.Selection selection = ManagedProxyEntries.require(
                List.of(value),
                List.of("pxy_vultr"),
                true);

        assertEquals(
                List.of("140.82.30.214", "144.202.40.10"),
                selection.entries.get(0).sourceIps);
        assertEquals("144.202.40.10", selection.entries.get(0).selectedSourceIp);
    }

    @Test
    public void entryFallsBackToFirstSourceIpWhenServerHasNoSelection() throws Exception {
        AgentAuthDtos.ProxyEntry value = entry("pxy_vultr", "Vultr Edge");
        value.outbound_source_ips = List.of("140.82.30.214", "144.202.40.10");

        ManagedProxyEntries.Selection selection = ManagedProxyEntries.require(
                List.of(value),
                List.of("pxy_vultr"),
                true);

        assertEquals("140.82.30.214", selection.entries.get(0).selectedSourceIp);
    }

    @Test(expected = AgentAuthClient.AuthException.class)
    public void duplicateSourceIpIsRejected() throws Exception {
        AgentAuthDtos.ProxyEntry value = entry("pxy_vultr", "Vultr Edge");
        value.outbound_source_ips = List.of("140.82.30.214", "140.82.30.214");

        ManagedProxyEntries.require(List.of(value), List.of("pxy_vultr"), true);
    }

    @Test(expected = AgentAuthClient.AuthException.class)
    public void selectedSourceIpOutsidePoolIsRejected() throws Exception {
        AgentAuthDtos.ProxyEntry value = entry("pxy_vultr", "Vultr Edge");
        value.outbound_source_ips = List.of("140.82.30.214");
        value.selected_outbound_source_ip = "144.202.40.10";

        ManagedProxyEntries.require(List.of(value), List.of("pxy_vultr"), true);
    }

    @Test(expected = AgentAuthClient.AuthException.class)
    public void loopbackSourceIpIsRejected() throws Exception {
        AgentAuthDtos.ProxyEntry value = entry("pxy_vultr", "Vultr Edge");
        value.outbound_source_ips = List.of("127.0.0.1");

        ManagedProxyEntries.require(List.of(value), List.of("pxy_vultr"), true);
    }

    @Test(expected = AgentAuthClient.AuthException.class)
    public void catalogIsRejectedWhenPermissionIsMissing() throws Exception {
        ManagedProxyEntries.require(List.of(), null, false);
    }

    private static AgentAuthDtos.ProxyEntry entry(String id, String name) {
        AgentAuthDtos.ProxyEntry value = new AgentAuthDtos.ProxyEntry();
        value.proxy_entry_id = id;
        value.label = name;
        value.description = "entry-sg · v1.2.3";
        value.icon_key = "entry-sg";
        value.address = "proxy-sg.example:443";
        value.online = true;
        return value;
    }
}
