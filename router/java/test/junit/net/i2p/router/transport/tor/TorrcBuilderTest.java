package net.i2p.router.transport.tor;

import org.junit.Test;

import static org.junit.Assert.*;

public class TorrcBuilderTest {

    @Test
    public void bridgesConfiguration() {
        String torrc = new TorrcBuilder()
            .dataDirectory("/var/lib/i2p/tor/data")
            .socksPort(43210)
            .ownerPid(4242)
            .plugin("/usr/bin/lyrebird", "webtunnel")
            .plugin("/usr/bin/lyrebird", "obfs4")
            .plugin("/usr/bin/snowflake-client", "snowflake")
            .bridge(BridgeLine.parse(TorTransport.SNOWFLAKE.getBuiltinBridges().get(0)))
            .bridge(BridgeLine.parse(TorTransport.SNOWFLAKE.getBuiltinBridges().get(0)))
            .custom("ExitNodes {de}")
            .build();
        assertTrue(torrc, torrc.contains("\nDataDirectory \"/var/lib/i2p/tor/data\"\n"));
        assertTrue("loopback only, isolation by SOCKS credentials",
                   torrc.contains("\nSocksPort 127.0.0.1:43210 IsolateSOCKSAuth\n"));
        assertTrue(torrc.contains("\nClientOnly 1\n"));
        assertTrue(torrc.contains("\nSafeLogging 1\n"));
        assertTrue(torrc.contains("\nLog notice stdout\n"));
        assertTrue("exits if the router dies", torrc.contains("\n__OwningControllerProcess 4242\n"));
        assertTrue(torrc.contains("\nUseBridges 1\n"));
        assertTrue("one plugin line per executable",
                   torrc.contains("\nClientTransportPlugin webtunnel,obfs4 exec /usr/bin/lyrebird\n"));
        assertTrue(torrc.contains("\nClientTransportPlugin snowflake exec /usr/bin/snowflake-client\n"));
        assertEquals("duplicate bridge written once", 1, count(torrc, "\nBridge snowflake 192.0.2.3:80 "));
        assertTrue("custom options last", torrc.endsWith("# From torrc-custom\nExitNodes {de}\n"));
        assertFalse(torrc.contains("ControlPort"));
    }

    @Test
    public void directTorHasNoBridgeOptions() {
        String torrc = new TorrcBuilder().dataDirectory("d").socksPort(9999).build();
        assertFalse(torrc.contains("UseBridges"));
        assertFalse(torrc.contains("ClientTransportPlugin"));
        assertFalse("pid unknown", torrc.contains("__OwningControllerProcess"));
    }

    @Test
    public void pathsAreQuoted() {
        assertEquals("\"C:\\\\Users\\\\A B\\\\tor\\\\data\"", TorrcBuilder.quote("C:\\Users\\A B\\tor\\data"));
        assertEquals("\"a\\\"b\"", TorrcBuilder.quote("a\"b"));
        assertEquals("\"line\\nbreak\"", TorrcBuilder.quote("line\nbreak"));
        try {
            TorrcBuilder.quote("bell\u0007");
            fail();
        } catch (IllegalArgumentException expected) {}
    }

    @Test
    public void pluginPathsCannotContainSpaces() {
        // Tor splits ClientTransportPlugin on spaces, and a newline would add an option
        String[] bad = { "/opt/Tor Browser/lyrebird", "/usr/bin/lyrebird\nSocksPort 0.0.0.0:1", "/x\t/y" };
        for (String p : bad) {
            try {
                new TorrcBuilder().plugin(p, "obfs4");
                fail(p);
            } catch (IllegalArgumentException expected) {}
        }
        try {
            new TorrcBuilder().plugin("/usr/bin/lyrebird", "obfs4 exec /bin/sh");
            fail();
        } catch (IllegalArgumentException expected) {}
    }

    @Test
    public void requiresDataDirectoryAndPort() {
        try {
            new TorrcBuilder().socksPort(1).build();
            fail();
        } catch (IllegalStateException expected) {}
        try {
            new TorrcBuilder().socksPort(0);
            fail();
        } catch (IllegalArgumentException expected) {}
    }

    private static int count(String s, String sub) {
        int n = 0;
        for (int i = s.indexOf(sub); i >= 0; i = s.indexOf(sub, i + 1))
            n++;
        return n;
    }
}
