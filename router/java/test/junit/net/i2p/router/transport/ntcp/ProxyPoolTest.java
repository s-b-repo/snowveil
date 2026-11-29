package net.i2p.router.transport.ntcp;

import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Random;
import java.util.Set;

import org.junit.Test;

import net.i2p.data.Hash;
import net.i2p.router.transport.tor.ManagedTor;
import net.i2p.router.transport.tor.TorTransport;

import static org.junit.Assert.*;
import static org.mockito.Mockito.*;

public class ProxyPoolTest {

    private static ProxyPool pool(String spec) throws Exception {
        return ProxyPool.parse(spec, 8, null, new Random(7));
    }

    @Test
    public void parsesAListOfProxies() throws Exception {
        ProxyPool p = pool("tor://127.0.0.1:9150, socks5://alice:s3cret@127.0.0.1:1080\thttp://[::1]:3128");
        List<ProxyPool.Endpoint> e = p.getEndpoints();
        assertEquals(3, e.size());
        assertTrue(e.get(0).isTor());
        assertFalse(e.get(0).isHTTP());
        assertFalse(e.get(0).isManaged());
        assertEquals("Tor at 127.0.0.1:9150", e.get(0).getDescription());
        assertEquals(9150, e.get(0).getAddress().getPort());
        assertFalse(e.get(1).isTor());
        assertEquals("alice", e.get(1).getUser());
        assertFalse("descriptions never include passwords", p.toString().contains("s3cret"));
        assertTrue(e.get(2).isHTTP());
        assertEquals("::1", e.get(2).getHost());
        assertEquals(8, p.getCircuits());
    }

    @Test
    public void duplicatesAreUsedOnce() throws Exception {
        assertEquals(1, pool("socks5://127.0.0.1:1080 socks5://localhost:1080").getEndpoints().size());
        assertEquals("different protocols on one port are kept apart",
                     2, pool("socks5://127.0.0.1:1080, http://127.0.0.1:1080").getEndpoints().size());
    }

    @Test
    public void rejectsInvalidSettingsWithoutRevealingCredentials() throws Exception {
        String[] bad = { "", " , ", "nonsense", "user:s3cret@127.0.0.1:1080", "ftp://127.0.0.1:21",
                         "tor://127.0.0.1", "socks5://u:s3cret@127.0.0.1", "snowflake" };
        for (String s : bad) {
            try {
                pool(s);
                fail("accepted \"" + s + '"');
            } catch (IllegalArgumentException expected) {
                assertFalse(expected.getMessage(), expected.getMessage().contains("s3cret"));
            }
        }
    }

    @Test
    public void keywordsShareTheRouterManagedTor() throws Exception {
        assertEquals(EnumSet.of(TorTransport.SNOWFLAKE, TorTransport.MEEK),
                     ProxyPool.keywords("Snowflake, tor://127.0.0.1:9050 meek socks5://h:1"));
        assertTrue(ProxyPool.keywords(null).isEmpty());
        assertTrue(ProxyPool.keywords("socks5://127.0.0.1:1080").isEmpty());
        ManagedTor tor = managedTor(true);
        ProxyPool p = ProxyPool.parse("snowflake webtunnel, tor://127.0.0.1:9050", 8, tor, new Random(1));
        List<ProxyPool.Endpoint> e = p.getEndpoints();
        assertEquals("one endpoint for all keywords", 2, e.size());
        assertTrue(e.get(0).isManaged());
        assertTrue(e.get(0).isTor());
        assertSame(tor, e.get(0).getManagedTor());
        assertEquals("127.0.0.1", e.get(0).getHost());
        assertEquals(43210, e.get(0).getPort());
        assertEquals(tor.getSocksAddress(), e.get(0).getAddress());
    }

    @Test
    public void routerManagedTorIsUsedOnlyOnceBootstrapped() throws Exception {
        ManagedTor tor = managedTor(false);
        ProxyPool only = ProxyPool.parse("snowflake", 8, tor, new Random(1));
        assertFalse(only.isUsable());
        assertNull(only.select());
        when(tor.isReady()).thenReturn(true);
        assertTrue(only.isUsable());
        assertTrue(only.select().isManaged());

        when(tor.isReady()).thenReturn(false);
        ProxyPool mixed = ProxyPool.parse("snowflake, socks5://127.0.0.1:1080", 8, tor, new Random(1));
        assertTrue(mixed.isUsable());
        for (int i = 0; i < 50; i++)
            assertFalse(mixed.select().isManaged());
    }

    @Test
    public void fasterProxiesCarryMoreConnections() throws Exception {
        ProxyPool p = pool("socks5://127.0.0.1:1, socks5://127.0.0.1:2");
        ProxyPool.Endpoint fast = p.getEndpoints().get(0);
        ProxyPool.Endpoint slow = p.getEndpoints().get(1);
        fast.connected(100);
        slow.connected(1000);
        int fastCount = 0;
        for (int i = 0; i < 10000; i++) {
            if (p.select(0) == fast)
                fastCount++;
        }
        // weights 1/100 : 1/1000, about 91%
        assertTrue("fast chosen " + fastCount, fastCount > 8800 && fastCount < 9400);
        assertEquals(100, fast.getLatency());
        slow.connected(200);
        assertEquals("moving average", 800, slow.getLatency());
    }

    @Test
    public void unmeasuredProxiesAreTried() throws Exception {
        ProxyPool p = pool("socks5://127.0.0.1:1, socks5://127.0.0.1:2");
        p.getEndpoints().get(0).connected(100);
        int fresh = 0;
        for (int i = 0; i < 1000; i++) {
            if (p.select(0) == p.getEndpoints().get(1))
                fresh++;
        }
        assertTrue("weighted like the best measured proxy: " + fresh, fresh > 400 && fresh < 600);
    }

    @Test
    public void failingProxiesBackOffWhileOthersWork() throws Exception {
        ProxyPool p = pool("socks5://127.0.0.1:1, socks5://127.0.0.1:2");
        ProxyPool.Endpoint a = p.getEndpoints().get(0);
        ProxyPool.Endpoint b = p.getEndpoints().get(1);
        long now = 1000000;
        a.failed(now);
        assertFalse(a.isHealthy(now));
        assertEquals(now + ProxyPool.MIN_BACKOFF, a.retryAfter());
        for (int i = 0; i < 100; i++)
            assertSame(b, p.select(now));
        assertTrue(a.getStatus(now), a.getStatus(now).startsWith("failing, next try in "));
        a.failed(now);
        assertEquals("exponential", now + 2 * ProxyPool.MIN_BACKOFF, a.retryAfter());
        for (int i = 0; i < 20; i++)
            a.failed(now);
        assertEquals("capped", now + ProxyPool.MAX_BACKOFF, a.retryAfter());

        // all failing: the one due soonest, never nothing
        b.failed(now);
        assertSame(b, p.select(now));
        // a proxy that answers works, even if the peer did not
        a.responded();
        assertTrue(a.isHealthy(now));
        a.failed(now);
        assertEquals("backoff restarts after a success", now + ProxyPool.MIN_BACKOFF, a.retryAfter());
        assertTrue(a.isHealthy(now + ProxyPool.MIN_BACKOFF));
    }

    @Test
    public void peersAreSpreadOverIsolatedTorCircuits() throws Exception {
        ProxyPool p = pool("tor://127.0.0.1:9050");
        ProxyPool.Endpoint tor = p.getEndpoints().get(0);
        Random r = new Random(3);
        Set<String> users = new HashSet<String>();
        for (int i = 0; i < 400; i++) {
            Hash peer = randomHash(r);
            String[] creds = p.isolation(tor, peer);
            assertNotNull(creds);
            assertArrayEquals("stable per peer", creds, p.isolation(tor, peer));
            assertEquals(creds[0], creds[1]);
            assertTrue(creds[0].matches("[0-9a-f]{20}"));
            users.add(creds[0]);
        }
        assertEquals("exactly the configured number of circuits", 8, users.size());

        String[] reseed = p.isolation(tor, "reseed");
        assertFalse(users.contains(reseed[0]));
        assertArrayEquals(reseed, p.isolation(tor, "reseed"));
        assertFalse(reseed[0].equals(p.isolation(tor, "site:example.com")[0]));

        // credentials derive from a secret chosen at startup
        ProxyPool other = ProxyPool.parse("tor://127.0.0.1:9050", 8, null, new Random(99));
        Set<String> otherUsers = new HashSet<String>();
        for (int i = 0; i < 400; i++)
            otherUsers.add(other.isolation(other.getEndpoints().get(0), randomHash(r))[0]);
        otherUsers.retainAll(users);
        assertTrue("another run uses other credentials", otherUsers.isEmpty());
    }

    @Test
    public void noIsolationWhereItDoesNotApply() throws Exception {
        Hash peer = randomHash(new Random(1));
        ProxyPool p = pool("socks5://127.0.0.1:1080, tor://bob:pw@127.0.0.1:9050");
        assertNull("not Tor", p.isolation(p.getEndpoints().get(0), peer));
        assertNull("configured credentials win", p.isolation(p.getEndpoints().get(1), peer));
        ProxyPool off = ProxyPool.parse("tor://127.0.0.1:9050", 0, null, new Random(1));
        assertNull("disabled", off.isolation(off.getEndpoints().get(0), peer));
        assertNotNull("per-site and reseed isolation stay on",
                      off.isolation(off.getEndpoints().get(0), "site:example.com"));
        assertNull(p.isolation(p.getEndpoints().get(0), "reseed"));
        assertEquals(ProxyPool.MAX_CIRCUITS,
                     ProxyPool.parse("tor://127.0.0.1:9050", 100000, null, new Random(1)).getCircuits());
    }

    @Test
    public void torHandshakeCarriesIsolationCredentials() throws Exception {
        ProxyPool p = pool("tor://127.0.0.1:9050, socks5://127.0.0.1:1080");
        ProxyPool.Endpoint tor = p.getEndpoints().get(0);
        Hash peer = randomHash(new Random(1));
        byte[] ip = { 8, 8, 8, 8 };
        ProxyHandshake h = tor.newHandshake(ip, 1234, p.isolation(tor, peer));
        assertArrayEquals("offers user name and password only", new byte[] { 5, 1, 2 }, h.takeOutput());
        ProxyPool.Endpoint plain = p.getEndpoints().get(1);
        ProxyHandshake h2 = plain.newHandshake(ip, 1234, p.isolation(plain, peer));
        assertArrayEquals(new byte[] { 5, 1, 0 }, h2.takeOutput());
    }

    @Test
    public void preferredProxySkipsAFailedRouterManagedTor() throws Exception {
        ManagedTor tor = managedTor(false);
        ProxyPool p = ProxyPool.parse("snowflake, socks5://127.0.0.1:1080", 8, tor, new Random(1));
        assertTrue("first listed", p.getPreferred().isManaged());
        when(tor.getState()).thenReturn(ManagedTor.State.FAILED);
        assertFalse(p.getPreferred().isManaged());
    }

    @Test
    public void statusForTheConsole() throws Exception {
        ManagedTor tor = managedTor(false);
        when(tor.getStatus()).thenReturn("connecting (45%)");
        ProxyPool p = ProxyPool.parse("snowflake, socks5://127.0.0.1:1080", 8, tor, new Random(1));
        assertEquals("Tor connecting (45%)", p.getEndpoints().get(0).getStatus(0));
        ProxyPool.Endpoint s = p.getEndpoints().get(1);
        assertEquals("not used yet", s.getStatus(0));
        s.connected(850);
        assertEquals("working, connects in about 850 ms (1 connected)", s.getStatus(0));
    }

    private static ManagedTor managedTor(boolean ready) throws Exception {
        ManagedTor tor = mock(ManagedTor.class);
        when(tor.isReady()).thenReturn(ready);
        when(tor.getSocksPort()).thenReturn(43210);
        when(tor.getSocksAddress()).thenReturn(new java.net.InetSocketAddress(
            java.net.InetAddress.getByAddress(new byte[] { 127, 0, 0, 1 }), 43210));
        when(tor.getState()).thenReturn(ready ? ManagedTor.State.READY : ManagedTor.State.BOOTSTRAPPING);
        when(tor.getDescription()).thenReturn("Tor with Snowflake, started by I2P");
        return tor;
    }

    private static Hash randomHash(Random r) {
        byte[] b = new byte[32];
        r.nextBytes(b);
        return new Hash(b);
    }
}
