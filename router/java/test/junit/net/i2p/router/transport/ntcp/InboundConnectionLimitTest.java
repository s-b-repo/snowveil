package net.i2p.router.transport.ntcp;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.channels.ServerSocketChannel;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import net.i2p.router.RouterContext;

import static org.junit.Assert.*;
import static org.mockito.Mockito.*;

public class InboundConnectionLimitTest {
    private final BlockingQueue<NTCPConnection> admissions = new LinkedBlockingQueue<NTCPConnection>();
    private RouterContext context;
    private NTCPTransport transport;
    private EventPumper pumper;
    private ServerSocketChannel listener;

    @Before
    public void setUp() {
        context = mock(RouterContext.class, RETURNS_DEEP_STUBS);
        transport = mock(NTCPTransport.class);
        when(transport.haveCapacity(95)).thenReturn(true);
        Reader reader = mock(Reader.class);
        Writer writer = mock(Writer.class);
        when(transport.getReader()).thenReturn(reader);
        when(transport.getWriter()).thenReturn(writer);
        doAnswer(call -> {
            admissions.add(call.getArgument(0));
            return null;
        }).when(transport).establishing(any(NTCPConnection.class));
    }

    @After
    public void tearDown() throws IOException {
        if (pumper != null)
            pumper.stopPumping();
        if (listener != null)
            listener.close();
    }

    @Test
    public void groupsIPv6ByPrefixAndIPv4ByAddress() throws Exception {
        assertEquals(EventPumper.inboundSource(ip("2001:db8:1234:5678::1")),
                     EventPumper.inboundSource(ip("2001:db8:1234:5678:ffff::2")));
        assertNotEquals(EventPumper.inboundSource(ip("2001:db8:1234:5678::1")),
                        EventPumper.inboundSource(ip("2001:db8:1234:5679::1")));
        assertNotEquals(EventPumper.inboundSource(ip("192.0.2.1")),
                        EventPumper.inboundSource(ip("192.0.2.2")));
        assertEquals(EventPumper.inboundSource(ip("192.0.2.1")),
                     EventPumper.inboundSource(ip("::ffff:192.0.2.1")));
    }

    @Test
    public void pendingHandshakeConsumesSlotUntilClose() throws Exception {
        startListening(1);
        try (Socket first = connect()) {
            NTCPConnection connection = awaitAdmission();
            assertFalse(connection.isEstablished());
            assertRefused();
            verify(context.statManager()).addRateData("ntcp.dropInboundPerIP", 1);

            connection.closeOnTimeout("end test handshake", null);
            try (Socket next = connect()) {
                assertNotSame(connection, awaitAdmission());
                connection.close();
                assertRefused();
            }
        }
    }

    @Test
    public void slotIsReturnedWhenConnectionSetupFails() throws Exception {
        doThrow(new IllegalStateException("test setup failure")).doAnswer(call -> {
            admissions.add(call.getArgument(0));
            return null;
        }).when(transport).establishing(any(NTCPConnection.class));
        startListening(1);
        assertRefused();
        try (Socket retry = connect()) {
            awaitAdmission();
        }
    }

    @Test
    public void zeroDisablesSourceLimit() throws Exception {
        startListening(0);
        assertPairAdmitted();
    }

    @Test
    public void incomingExemptionBypassesSourceLimit() throws Exception {
        when(context.commSystem().isExemptIncoming("127.0.0.1")).thenReturn(true);
        startListening(1);
        assertPairAdmitted();
    }

    private void startListening(int limit) throws IOException {
        when(context.getProperty(eq(EventPumper.PROP_MAX_INBOUND_PER_IP), anyInt())).thenReturn(limit);
        pumper = new EventPumper(context, transport);
        when(transport.getPumper()).thenReturn(pumper);
        listener = ServerSocketChannel.open();
        listener.configureBlocking(false);
        listener.bind(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0));
        pumper.startPumping();
        pumper.register(listener);
    }

    private static byte[] ip(String literal) throws IOException {
        return InetAddress.getByName(literal).getAddress();
    }

    private Socket connect() throws IOException {
        InetSocketAddress address = (InetSocketAddress) listener.getLocalAddress();
        Socket client = new Socket(address.getAddress(), address.getPort());
        client.setSoTimeout(5000);
        return client;
    }

    private NTCPConnection awaitAdmission() throws InterruptedException {
        NTCPConnection connection = admissions.poll(5, TimeUnit.SECONDS);
        assertNotNull("inbound socket was admitted", connection);
        return connection;
    }

    private void assertRefused() throws IOException {
        try (Socket client = connect()) {
            assertEquals("server closed the rejected socket", -1, client.getInputStream().read());
        }
    }

    private void assertPairAdmitted() throws Exception {
        try (Socket first = connect(); Socket second = connect()) {
            awaitAdmission();
            awaitAdmission();
        }
    }
}
