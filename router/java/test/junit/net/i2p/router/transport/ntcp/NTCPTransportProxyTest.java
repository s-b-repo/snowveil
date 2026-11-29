package net.i2p.router.transport.ntcp;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.Set;

import org.junit.Before;
import org.junit.Test;

import net.i2p.data.Base64;
import net.i2p.data.router.RouterAddress;
import net.i2p.data.router.RouterInfo;
import net.i2p.router.CommSystemFacade.Status;
import net.i2p.router.RouterContext;
import net.i2p.router.transport.Transport;
import net.i2p.router.transport.TransportImpl;
import net.i2p.router.transport.TransportManager;
import net.i2p.router.transport.TransportUtil;
import net.i2p.util.Log;
import net.i2p.util.OrderedProperties;

import static org.junit.Assert.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/** NTCPTransport policy when i2np.ntcp.proxy is set: outbound only, fail closed. */
public class NTCPTransportProxyTest {
    private NTCPTransport transport;
    private RouterContext context;

    @Before
    public void setUp() throws Exception {
        transport = mock(NTCPTransport.class, CALLS_REAL_METHODS);
        context = mock(RouterContext.class, RETURNS_DEEP_STUBS);
        set(NTCPTransport.class, "_log", mock(Log.class));
        set(TransportImpl.class, "_context", context);
        set(NTCPTransport.class, "_proxyRequired", true);
        set(NTCPTransport.class, "_proxyPool", ProxyPool.parse("socks5://127.0.0.1:9050", 8, null, new java.util.Random(1)));
        doReturn(TransportUtil.IPv6Config.IPV6_ENABLED).when(transport).getIPv6Config();
    }

    @Test
    public void proxyModeConnectsToPublicIPv4Peers() throws Exception {
        RouterAddress v6 = address("2001:4860:4860::8888");
        RouterAddress v4 = address("8.8.8.8");
        assertSame("IPv6 skipped even when listed first", v4, select(v6, v4));
        assertNull("only IPv6", select(v6));
        assertNull("not publicly routable", select(address("192.168.1.10"), address("10.0.0.1")));
    }

    @Test
    public void proxyModeUsesIPv6OnlyWhenConfiguredToRequireIt() throws Exception {
        RouterAddress v6 = address("2001:4860:4860::8888");
        RouterAddress v4 = address("8.8.8.8");
        doReturn(TransportUtil.IPv6Config.IPV6_ONLY).when(transport).getIPv6Config();
        assertSame(v6, select(v4, v6));
        doReturn(TransportUtil.IPv6Config.IPV6_FORCE_ON).when(transport).getIPv6Config();
        assertSame(v6, select(v6, v4));
    }

    @Test
    public void invalidProxySettingFailsClosed() throws Exception {
        set(NTCPTransport.class, "_proxyPool", null);
        doReturn(true).when(transport).isAlive();
        assertNull("no bid, so no direct connection", transport.bid(mock(RouterInfo.class), 100));
    }

    @Test
    public void noBidWhileTheRouterManagedTorBootstraps() throws Exception {
        net.i2p.router.transport.tor.ManagedTor tor = mock(net.i2p.router.transport.tor.ManagedTor.class);
        set(NTCPTransport.class, "_proxyPool", ProxyPool.parse("snowflake", 8, tor, new java.util.Random(1)));
        doReturn(true).when(transport).isAlive();
        assertNull("Tor not ready: no bid", transport.bid(mock(RouterInfo.class), 100));
    }

    @Test
    public void proxyModeIsFirewalledFromStartup() {
        doReturn(true).when(transport).isAlive();
        doReturn(false).when(transport).isIPv4Firewalled();
        doReturn(false).when(transport).isIPv6Firewalled();
        assertEquals(Status.REJECT_UNSOLICITED, transport.getReachabilityStatus());
    }

    @Test
    public void proxyModeNeverLearnsOrPublishesAnAddress() throws Exception {
        byte[] ip = { 8, 8, 4, 4 };
        for (Transport.AddressSource source : Transport.AddressSource.values()) {
            transport.externalAddressReceived(source, ip, 12345);
            transport.externalAddressReceived(source, new byte[16], 0);
            transport.externalAddressRemoved(source, false);
            transport.externalAddressRemoved(source, true);
        }
        // publishing or binding an address would use the context
        Field have6 = NTCPTransport.class.getDeclaredField("_haveIPv6Address");
        have6.setAccessible(true);
        assertFalse(have6.getBoolean(transport));
        verifyNoInteractions(context);
    }

    @Test
    public void proxiedConnectionsGetALongerEstablishmentDeadline() throws Exception {
        Set<NTCPConnection> establishing = new net.i2p.util.ConcurrentHashSet<NTCPConnection>();
        set(NTCPTransport.class, "_establishing", establishing);
        when(context.clock().now()).thenReturn(1000000L);
        NTCPConnection direct = connection(false, 1000000L - 20 * 1000);
        NTCPConnection proxied = connection(true, 1000000L - 20 * 1000);
        NTCPConnection slowProxied = connection(true, 1000000L - 31 * 1000);
        establishing.addAll(Arrays.asList(direct, proxied, slowProxied));
        transport.expireTimedOut();
        verify(direct).close();
        verify(proxied, never()).close();
        verify(slowProxied).close();
        assertEquals(1, establishing.size());
        assertTrue(establishing.contains(proxied));
    }

    @Test
    public void udpIsDisabledWhenAProxyIsConfigured() {
        RouterContext ctx = mock(RouterContext.class);
        when(ctx.getBooleanPropertyDefaultTrue(TransportManager.PROP_ENABLE_UDP)).thenReturn(true);
        assertTrue(TransportManager.isUDPEnabled(ctx));
        when(ctx.getProperty(NTCPTransport.PROP_PROXY)).thenReturn("   ");
        assertTrue(TransportManager.isUDPEnabled(ctx));
        when(ctx.getProperty(NTCPTransport.PROP_PROXY)).thenReturn("socks5://127.0.0.1:9050");
        assertFalse(TransportManager.isUDPEnabled(ctx));
        // even an unparseable setting disables UDP: fail closed
        when(ctx.getProperty(NTCPTransport.PROP_PROXY)).thenReturn("nonsense");
        assertFalse(TransportManager.isUDPEnabled(ctx));
        assertTrue(NTCPTransport.isProxyConfigured(ctx));
    }

    // ---- helpers ----

    private NTCPConnection connection(boolean proxied, long created) {
        NTCPConnection con = mock(NTCPConnection.class);
        when(con.isProxied()).thenReturn(proxied);
        when(con.getTimeSinceCreated(anyLong())).thenAnswer(inv -> (Long) inv.getArgument(0) - created);
        return con;
    }

    private RouterAddress select(RouterAddress... addrs) throws Exception {
        RouterInfo target = mock(RouterInfo.class);
        doReturn(Arrays.asList(addrs)).when(transport).getTargetAddresses(target);
        Method m = NTCPTransport.class.getDeclaredMethod("getTargetAddress", RouterInfo.class);
        m.setAccessible(true);
        return (RouterAddress) m.invoke(transport, target);
    }

    private static RouterAddress address(String host) {
        OrderedProperties props = new OrderedProperties();
        props.setProperty("host", host);
        props.setProperty("port", "12345");
        props.setProperty("v", "2");
        byte[] key = new byte[32];
        key[0] = 9;
        props.setProperty("s", Base64.encode(key));
        byte[] iv = new byte[16];
        iv[0] = 1;
        props.setProperty("i", Base64.encode(iv));
        return new RouterAddress("NTCP2", props, 10);
    }

    private void set(Class<?> cls, String name, Object value) throws Exception {
        Field f = cls.getDeclaredField(name);
        f.setAccessible(true);
        f.set(transport, value);
    }
}
