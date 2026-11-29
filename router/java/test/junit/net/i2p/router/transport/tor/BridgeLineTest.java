package net.i2p.router.transport.tor;

import org.junit.Test;

import static org.junit.Assert.*;

public class BridgeLineTest {

    @Test
    public void builtinBridgesAreValid() {
        for (TorTransport t : TorTransport.values()) {
            for (String s : t.getBuiltinBridges()) {
                BridgeLine b = BridgeLine.parse(s);
                assertEquals(t.getTorName(), b.getTransport());
                assertEquals(s, b.getLine());
            }
        }
        assertEquals(2, TorTransport.SNOWFLAKE.getBuiltinBridges().size());
        assertTrue(TorTransport.WEBTUNNEL.getBuiltinBridges().isEmpty());
        assertTrue(TorTransport.OBFS4.getBuiltinBridges().isEmpty());
    }

    @Test
    public void acceptsLinesFromBridgesTorprojectOrg() {
        BridgeLine obfs4 = BridgeLine.parse("Bridge obfs4 198.51.100.7:443 " +
                                            "0123456789ABCDEF0123456789ABCDEF01234567 " +
                                            "cert=AbCd+/xyz= iat-mode=0");
        assertEquals("obfs4", obfs4.getTransport());
        assertTrue(obfs4.getLine().startsWith("obfs4 198.51.100.7:443 "));
        BridgeLine webtunnel = BridgeLine.parse("  webtunnel [2001:db8::5]:443 " +
                                                "0123456789abcdef0123456789abcdef01234567 " +
                                                "url=https://example.com/path ver=0.0.1  ");
        assertEquals("webtunnel", webtunnel.getTransport());
        assertEquals("webtunnel [2001:db8::5]:443 0123456789abcdef0123456789abcdef01234567 " +
                     "url=https://example.com/path ver=0.0.1", webtunnel.getLine());
        // no fingerprint
        BridgeLine meek = BridgeLine.parse("meek_lite 192.0.2.20:80 url=https://cdn.example front=www.example.org");
        assertEquals("meek_lite", meek.getTransport());
        // transport name is normalized to lower case
        assertEquals("snowflake", BridgeLine.parse("SNOWFLAKE 192.0.2.3:80").getTransport());
    }

    @Test
    public void rejectsTorrcInjection() {
        String[] bad = {
            "snowflake 192.0.2.3:80\nSocksPort 0.0.0.0:9050",
            "snowflake 192.0.2.3:80\rExitNodes x",
            "snowflake 192.0.2.3:80 url=https://éxample.com/",
            "snowflake 192.0.2.3:80 \u0000",
        };
        for (String s : bad) {
            try {
                BridgeLine.parse(s);
                fail("accepted " + s);
            } catch (IllegalArgumentException expected) {
                assertFalse("message must not repeat the line", expected.getMessage().contains("192.0.2.3"));
            }
        }
    }

    @Test
    public void rejectsMalformedLines() {
        String[] bad = {
            "",
            "Bridge",
            "snowflake",
            "192.0.2.3:80 0123456789ABCDEF0123456789ABCDEF01234567",   // plain bridge
            "snow-flake 192.0.2.3:80",
            "9snowflake 192.0.2.3:80",
            "snowflake example.com:80",
            "snowflake 192.0.2.3",
            "snowflake 192.0.2.3:0",
            "snowflake 192.0.2.3:65536",
            "snowflake 2001:db8::1:443",
            "snowflake [192.0.2.3]:443",
            "snowflake 192.0.2.3:80 0123",
            "snowflake 192.0.2.3:80 FP=",
            "snowflake 192.0.2.3:80 =x",
            "snowflake 192.0.2.3:80 0123456789ABCDEF0123456789ABCDEF01234567 extra",
        };
        for (String s : bad) {
            try {
                BridgeLine.parse(s);
                fail("accepted \"" + s + '"');
            } catch (IllegalArgumentException expected) {}
        }
        StringBuilder huge = new StringBuilder("snowflake 192.0.2.3:80 u=");
        while (huge.length() <= BridgeLine.MAX_LENGTH)
            huge.append('x');
        try {
            BridgeLine.parse(huge.toString());
            fail("accepted an over-long line");
        } catch (IllegalArgumentException expected) {}
    }

    @Test
    public void keywordsMapToTorNames() {
        assertSame(TorTransport.SNOWFLAKE, TorTransport.forKeyword(" Snowflake "));
        assertSame(TorTransport.MEEK, TorTransport.forKeyword("meek"));
        assertSame(TorTransport.MEEK, TorTransport.forTorName("meek_lite"));
        assertSame(TorTransport.DIRECT, TorTransport.forKeyword("tor"));
        assertNull(TorTransport.forKeyword("socks5://127.0.0.1:9050"));
        assertNull(TorTransport.forTorName("tor"));
        assertFalse(TorTransport.DIRECT.usesBridges());
    }
}
