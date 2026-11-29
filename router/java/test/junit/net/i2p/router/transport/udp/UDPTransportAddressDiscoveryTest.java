package net.i2p.router.transport.udp;

import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.concurrent.ScheduledThreadPoolExecutor;

import org.junit.Test;
import org.mockito.invocation.Invocation;

import net.i2p.data.Hash;
import net.i2p.data.router.RouterAddress;
import net.i2p.router.Router;
import net.i2p.router.RouterContext;
import net.i2p.router.transport.TransportImpl;
import net.i2p.util.Log;
import net.i2p.util.OrderedProperties;
import net.i2p.util.SimpleTimer2;

import static org.junit.Assert.*;
import static org.mockito.Mockito.*;

public class UDPTransportAddressDiscoveryTest {
    @Test
    public void hiddenRouterUpdatesStoredPortWithoutLoggingTheEndpointOrPublishedKeys() throws Exception {
        RouterContext context = mock(RouterContext.class, RETURNS_DEEP_STUBS);
        when(context.clock().now()).thenReturn(1000000L);
        SimpleTimer2 timer = mock(SimpleTimer2.class);
        set(timer, SimpleTimer2.class, "_executor", mock(ScheduledThreadPoolExecutor.class));
        when(context.simpleTimer2()).thenReturn(timer);
        when(context.router()).thenReturn(mock(Router.class, RETURNS_DEEP_STUBS));
        when(context.getProperty(UDPTransport.PROP_SOURCES, UDPTransport.DEFAULT_SOURCES)).thenReturn("ssu");
        when(context.getProperty("i2np.udp.fixedPort")).thenReturn("false");
        when(context.getProperty("i2np.udp.mtu")).thenReturn("1500");
        when(context.router().isHidden()).thenReturn(true);

        Log log = mock(Log.class);
        when(log.shouldDebug()).thenReturn(true);
        when(log.shouldInfo()).thenReturn(true);
        when(log.shouldWarn()).thenReturn(true);
        when(log.shouldLog(anyInt())).thenReturn(true);
        UDPTransport transport = mock(UDPTransport.class, CALLS_REAL_METHODS);
        set(transport, TransportImpl.class, "_context", context);
        set(transport, TransportImpl.class, "_log", log);
        set(transport, TransportImpl.class, "_currentAddresses", new ArrayList<RouterAddress>());
        set(transport, UDPTransport.class, "_log", log);
        set(transport, UDPTransport.class, "_ipv4Reports", new UDPTransport.AddressReports());
        set(transport, UDPTransport.class, "_rebuildLock", new Object());
        doReturn(64).when(transport).getMaxConnections();
        EstablishmentManager manager = new EstablishmentManager(context, transport);
        set(transport, UDPTransport.class, "_establisher", manager);
        RemoteHostId peer4 = new RemoteHostId(new byte[] { 8, 8, 4, 4 }, 32001);
        RemoteHostId peer6 = new RemoteHostId(new byte[16], 32002);
        manager.addOutboundToken(peer4, 42, 1050000);
        manager.addOutboundToken(peer6, 43, 1050000);
        set(transport, UDPTransport.class, "_testEvent", mock(PeerTestEvent.class));
        set(transport, UDPTransport.class, "_ssu2B64StaticIntroKey", "fixture-intro-key");
        set(transport, UDPTransport.class, "_ssu2B64StaticPubKey", "fixture-public-key");
        OrderedProperties options = new OrderedProperties();
        options.setProperty("host", "8.6.4.2");
        options.setProperty("port", "15000");
        set(transport, UDPTransport.class, "_currentOurV4Address", new RouterAddress("SSU2", options, 5));

        int[] ports =    { 25000, 26000, 25000, 26000, 25000, 26000, 25000, 26000, 26000 };
        int[] expected = { 15000, 15000, 25000, 25000, 25000, 25000, 25000, 25000, 26000 };
        for (int i = 0; i < ports.length; i++) {
            byte[] identity = new byte[Hash.HASH_LENGTH];
            identity[0] = (byte) (i + 1);
            transport.externalAddressReceived(Hash.create(identity), new byte[] { 10, (byte) i, 1, 2 },
                                              new byte[] { 8, 6, 4, 2 }, ports[i]);
            assertEquals(expected[i], transport.getCurrentExternalAddress(false).getPort());
        }
        assertEquals(0, manager.getOutboundToken(peer4));
        assertEquals(43, manager.getOutboundToken(peer6));
        assertNull(transport.getCurrentAddress(false).getHost());
        assertEquals(0, transport.getCurrentAddress(false).getPort());
        for (Invocation call : mockingDetails(log).getInvocations()) {
            for (Object argument : call.getArguments()) {
                if (argument instanceof String) {
                    String message = (String) argument;
                    for (String sensitive : new String[] { "8.6.4.2", "15000", "25000", "26000", "fixture-intro-key", "fixture-public-key" })
                        assertFalse("Transport diagnostic exposed " + sensitive, message.contains(sensitive));
                }
            }
        }
    }

    private static void set(Object target, Class<?> owner, String name, Object value) throws Exception {
        Field field = owner.getDeclaredField(name);
        field.setAccessible(true);
        field.set(target, value);
    }
}
