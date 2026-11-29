package net.i2p.router.transport.ntcp;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.Collections;

import org.junit.Before;
import org.junit.Test;

import net.i2p.data.Hash;
import net.i2p.data.router.RouterAddress;
import net.i2p.data.router.RouterIdentity;
import net.i2p.data.router.RouterInfo;
import net.i2p.router.CommSystemFacade.Status;
import net.i2p.router.RouterContext;
import net.i2p.router.transport.Transport;
import net.i2p.router.transport.TransportBid;
import net.i2p.router.transport.TransportImpl;
import net.i2p.router.transport.TransportManager;
import net.i2p.util.Log;
import net.i2p.util.OrderedProperties;

import static org.junit.Assert.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/** NTCPTransport policy for I2P bridge clients and unlisted bridges. */
public class NTCPTransportBridgeTest {
    private NTCPTransport transport;
    private RouterContext context;
    private I2PBridges bridges;
    private TransportBid transientFail;
    private final Hash bridgeHash = Hash.create(filled(1));
    private final Hash otherHash = Hash.create(filled(2));
    private RouterAddress bridgeAddress;

    @Before
    public void setUp() throws Exception {
        transport = mock(NTCPTransport.class, CALLS_REAL_METHODS);
        context = mock(RouterContext.class, RETURNS_DEEP_STUBS);
        bridges = mock(I2PBridges.class);
        set("_log", mock(Log.class));
        setIn(TransportImpl.class, "_context", context);
        set("_bridges", bridges);
        Constructor<?> c = Class.forName("net.i2p.router.transport.ntcp.NTCPTransport$SharedBid")
                                .getDeclaredConstructor(NTCPTransport.class, int.class);
        c.setAccessible(true);
        transientFail = (TransportBid) c.newInstance(transport, TransportBid.TRANSIENT_FAIL);
        set("_transientFail", transientFail);
        OrderedProperties p = new OrderedProperties();
        p.setProperty("host", "203.0.113.9");
        p.setProperty("port", "23456");
        bridgeAddress = new RouterAddress("NTCP2", p, 10);
        when(bridges.isBridge(bridgeHash)).thenReturn(true);
        when(bridges.getAddress(bridgeHash)).thenReturn(bridgeAddress);
    }

    @Test
    public void clientNeverBidsForOtherPeersButDoesNotGetThemBanned() throws Exception {
        set("_bridgeClient", true);
        doReturn(true).when(transport).isAlive();
        TransportBid bid = transport.bid(info(otherHash), 100);
        assertSame("transient failure, so GetBidsJob does not ban the peer", transientFail, bid);
        verify(transport, never()).markUnreachable(any(Hash.class));
    }

    @Test
    public void clientUsesTheBridgeLineAddressAndNothingElse() throws Exception {
        set("_bridgeClient", true);
        // the bridge's published RouterInfo has no address; the line's is used
        assertSame(bridgeAddress, select(info(bridgeHash)));
        assertNull(select(info(otherHash)));
    }

    @Test
    public void clientWithNoValidBridgesFailsClosed() throws Exception {
        set("_bridgeClient", true);
        // as I2PBridges behaves when every configured line was invalid
        when(bridges.isBridge(any(Hash.class))).thenReturn(false);
        when(bridges.getAddress(any(Hash.class))).thenReturn(null);
        doReturn(true).when(transport).isAlive();
        assertSame(transientFail, transport.bid(info(bridgeHash), 100));
        assertNull(select(info(bridgeHash)));
    }

    @Test
    public void bothRolesPublishNothingAndAreFirewalledFromStartup() throws Exception {
        doReturn(true).when(transport).isAlive();
        doReturn(false).when(transport).isIPv4Firewalled();
        doReturn(false).when(transport).isIPv6Firewalled();
        for (String role : new String[] { "_bridgeClient", "_bridgeServer" }) {
            set("_bridgeClient", false);
            set("_bridgeServer", false);
            set(role, true);
            assertEquals(role, Status.REJECT_UNSOLICITED, transport.getReachabilityStatus());
            for (Transport.AddressSource source : Transport.AddressSource.values()) {
                transport.externalAddressReceived(source, new byte[] { 8, 8, 4, 4 }, 12345);
                transport.externalAddressRemoved(source, false);
            }
        }
        // publishing or binding an address would use the context
        verifyNoInteractions(context);
    }

    @Test
    public void udpIsDisabledForBothRoles() {
        RouterContext ctx = mock(RouterContext.class);
        when(ctx.getBooleanPropertyDefaultTrue(TransportManager.PROP_ENABLE_UDP)).thenReturn(true);
        assertTrue(TransportManager.isUDPEnabled(ctx));
        when(ctx.getBooleanProperty(I2PBridges.PROP_BRIDGE)).thenReturn(true);
        assertFalse(TransportManager.isUDPEnabled(ctx));
        when(ctx.getBooleanProperty(I2PBridges.PROP_BRIDGE)).thenReturn(false);
        when(ctx.getProperty(I2PBridges.PROP_BRIDGES)).thenReturn("i2pbridge:anything");
        assertFalse("even an invalid line fails closed", TransportManager.isUDPEnabled(ctx));
        assertTrue(I2PBridges.isBridgeClient(ctx));
        when(ctx.getProperty(I2PBridges.PROP_BRIDGES)).thenReturn("  ");
        assertFalse(I2PBridges.isBridgeClient(ctx));
    }

    // ---- helpers ----

    private RouterInfo info(Hash h) {
        RouterInfo ri = mock(RouterInfo.class);
        RouterIdentity id = mock(RouterIdentity.class);
        when(id.calculateHash()).thenReturn(h);
        when(ri.getIdentity()).thenReturn(id);
        when(ri.getHash()).thenReturn(h);
        when(ri.getAddresses()).thenReturn(Collections.<RouterAddress>emptyList());
        return ri;
    }

    private RouterAddress select(RouterInfo target) throws Exception {
        Method m = NTCPTransport.class.getDeclaredMethod("getTargetAddress", RouterInfo.class);
        m.setAccessible(true);
        return (RouterAddress) m.invoke(transport, target);
    }

    private void set(String name, Object value) throws Exception {
        setIn(NTCPTransport.class, name, value);
    }

    private void setIn(Class<?> cls, String name, Object value) throws Exception {
        Field f = cls.getDeclaredField(name);
        f.setAccessible(true);
        f.set(transport, value);
    }

    private static byte[] filled(int b) {
        byte[] rv = new byte[32];
        java.util.Arrays.fill(rv, (byte) b);
        return rv;
    }
}
