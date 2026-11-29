package net.i2p.router.transport.ntcp;

import java.net.InetSocketAddress;

import org.junit.Test;

import static org.junit.Assert.*;

/** Parsing of i2np.ntcp.proxy. */
public class OutboundProxyTest {

    @Test
    public void socks5WithoutCredentials() throws Exception {
        OutboundProxy p = OutboundProxy.parse("socks5://127.0.0.1:9050");
        assertEquals(OutboundProxy.Type.SOCKS5, p.getType());
        assertEquals("127.0.0.1", p.getHost());
        assertEquals(9050, p.getPort());
        assertNull(p.getUser());
        assertNull(p.getPassword());
        assertTrue(p.newHandshake(new byte[] { 8, 8, 8, 8 }, 1234) instanceof ProxyHandshake.SOCKS5);
    }

    @Test
    public void socksAliasesAndCaseAndWhitespace() {
        for (String s : new String[] { "socks://127.0.0.1:1080", "socks5h://127.0.0.1:1080",
                                       "SOCKS5://127.0.0.1:1080", "  socks5://127.0.0.1:1080/  " }) {
            OutboundProxy p = OutboundProxy.parse(s);
            assertEquals(s, OutboundProxy.Type.SOCKS5, p.getType());
            assertEquals(1080, p.getPort());
        }
    }

    @Test
    public void httpWithCredentials() {
        OutboundProxy p = OutboundProxy.parse("http://alice:s3cret@10.0.0.1:3128");
        assertEquals(OutboundProxy.Type.HTTP, p.getType());
        assertEquals("alice", p.getUser());
        assertEquals("s3cret", p.getPassword());
        assertTrue(p.newHandshake(new byte[] { 8, 8, 8, 8 }, 1234) instanceof ProxyHandshake.HTTPConnect);
    }

    @Test
    public void percentEncodedCredentialsAreDecoded() {
        OutboundProxy p = OutboundProxy.parse("socks5://a%40b:p%3Ass%20w@127.0.0.1:1080");
        assertEquals("a@b", p.getUser());
        assertEquals("p:ss w", p.getPassword());
    }

    @Test
    public void ipv6LiteralHost() throws Exception {
        OutboundProxy p = OutboundProxy.parse("socks5://[::1]:9050");
        assertEquals("::1", p.getHost());
        InetSocketAddress a = p.resolve();
        assertTrue(a.getAddress().isLoopbackAddress());
        assertEquals(16, a.getAddress().getAddress().length);
        assertTrue(p.toString().contains("[::1]:9050"));
    }

    @Test
    public void literalsAndLocalhostResolveWithoutDNS() throws Exception {
        assertArrayEquals(new byte[] { 127, 0, 0, 1 },
                          OutboundProxy.parse("socks5://localhost:9050").resolve().getAddress().getAddress());
        assertArrayEquals(new byte[] { (byte) 192, (byte) 168, 1, 2 },
                          OutboundProxy.parse("http://192.168.1.2:8080").resolve().getAddress().getAddress());
    }

    @Test
    public void invalidSpecificationsAreRejected() {
        String[] bad = {
            "", "   ", "127.0.0.1:9050", "socks5://127.0.0.1", "socks5://127.0.0.1:0",
            "socks5://127.0.0.1:65536", "https://127.0.0.1:443", "socks4://127.0.0.1:1080",
            "ftp://127.0.0.1:21", "socks5://:9050", "socks5://127.0.0.1:9050/path",
            "socks5://127.0.0.1:9050?x=1", "socks5://127.0.0.1:9050#frag",
            "socks5://user@127.0.0.1:9050", "socks5://:pass@127.0.0.1:9050",
            "socks5://user:@127.0.0.1:9050", "socks5://bad host:9050"
        };
        for (String s : bad) {
            try {
                OutboundProxy.parse(s);
                fail("accepted " + s);
            } catch (IllegalArgumentException expected) {}
        }
    }

    @Test
    public void overlongCredentialsAreRejected() {
        StringBuilder user = new StringBuilder();
        for (int i = 0; i < 256; i++)
            user.append('u');
        try {
            OutboundProxy.parse("socks5://" + user + ":p@127.0.0.1:1080");
            fail();
        } catch (IllegalArgumentException expected) {}
        // 255 is the RFC 1929 maximum
        OutboundProxy.parse("socks5://" + user.substring(1) + ":p@127.0.0.1:1080");
    }

    @Test
    public void credentialsNeverAppearInDescriptionsOrErrors() {
        OutboundProxy p = OutboundProxy.parse("socks5://alice:topsecret@127.0.0.1:1080");
        assertFalse(p.toString().contains("topsecret"));
        assertFalse(p.toString().contains("alice"));
        assertTrue(p.toString().contains("authentication"));
        for (String s : new String[] { "socks5://alice:topsecret@127.0.0.1",
                                       "https://alice:topsecret@127.0.0.1:1080",
                                       "socks5://alice:topsecret@127.0.0.1:1080/x" }) {
            try {
                OutboundProxy.parse(s);
                fail();
            } catch (IllegalArgumentException iae) {
                assertFalse(iae.getMessage(), iae.getMessage().contains("topsecret"));
            }
        }
    }
}
