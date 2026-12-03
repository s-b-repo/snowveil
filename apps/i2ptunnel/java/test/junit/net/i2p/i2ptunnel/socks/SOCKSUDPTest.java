package net.i2p.i2ptunnel.socks;

import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.net.SocketException;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

import net.i2p.I2PAppContext;
import net.i2p.client.streaming.I2PSocketAddress;
import net.i2p.data.Destination;
import net.i2p.i2ptunnel.udp.Sink;
import net.i2p.util.Addresses;

import org.junit.Test;
import org.mockito.MockedConstruction;
import org.mockito.MockedStatic;

import static org.junit.Assert.*;
import static org.mockito.Mockito.*;

public class SOCKSUDPTest {
    @Test
    public void decodesBothLiteralAddressFamilies() throws Exception {
        assertLiteralAddress(1, InetAddress.getByName("192.0.2.1").getAddress());
        assertLiteralAddress(4, InetAddress.getByName("2001:db8::1").getAddress());
    }

    @Test
    public void replyUsesTheHeaderSavedForTheRemotePort() throws Exception {
        I2PAppContext ctx = mock(I2PAppContext.class, RETURNS_DEEP_STUBS);
        Destination dest = new Destination();
        dest.fromByteArray(new byte[387]);
        when(ctx.namingService().lookup(dest.toBase32())).thenReturn(dest);
        Map<I2PSocketAddress, SOCKSHeader> headers = new HashMap<>();
        SOCKSUDPUnwrapper unwrap = new SOCKSUDPUnwrapper(headers);
        SOCKSUDPWrapper wrap = new SOCKSUDPWrapper(headers);

        byte[] header = new SOCKSHeader(dest, 8080).getBytes();
        byte[] packet = Arrays.copyOf(header, header.length + 1);
        packet[header.length] = 42;
        unwrap.setSink((peer, localPort, remotePort, data) -> {
            assertSame(dest, peer);
            assertEquals(8080, remotePort);
            assertArrayEquals(new byte[] { 42 }, data);
            wrap.send(peer, remotePort, localPort, data);
        });
        Sink client = mock(Sink.class);
        wrap.setSink(client);

        try (MockedStatic<I2PAppContext> contexts = mockStatic(I2PAppContext.class)) {
            contexts.when(I2PAppContext::getGlobalContext).thenReturn(ctx);
            unwrap.send(null, 12345, 0, packet);
        }
        verify(client).send(dest, 8080, 12345, packet);
    }

    @Test
    public void relayBindsToTheListenerAddressAndConnectsToTheClient() throws Exception {
        InetAddress listener = InetAddress.getByName("127.0.0.2");
        InetAddress client = InetAddress.getByName("127.0.0.1");
        try (MockedConstruction<DatagramSocket> sockets = mockConstruction(DatagramSocket.class, (socket, init) -> {
            assertEquals(new InetSocketAddress(listener, 0), init.arguments().get(0));
            when(socket.getLocalPort()).thenReturn(12345);
        })) {
            SOCKSUDPPort relay = new SOCKSUDPPort(listener, client, 12346);
            try {
                assertEquals(12345, relay.getPort());
                verify(sockets.constructed().get(0)).connect(new InetSocketAddress(client, 12346));
            } finally {
                relay.stop();
            }
            verify(sockets.constructed().get(0)).close();
        }
    }

    @Test
    public void failedRelayConnectClosesTheSocket() throws Exception {
        InetAddress loopback = InetAddress.getLoopbackAddress();
        try (MockedConstruction<DatagramSocket> sockets = mockConstruction(DatagramSocket.class, (socket, init) ->
                doThrow(new SocketException("test connect failure")).when(socket).connect(any(SocketAddress.class)))) {
            try {
                new SOCKSUDPPort(loopback, loopback, 12346);
                fail("relay accepted a failed UDP connect");
            } catch (IllegalArgumentException expected) {
                assertTrue(expected.getCause() instanceof SocketException);
            }
            verify(sockets.constructed().get(0)).close();
        }
    }

    private static void assertLiteralAddress(int type, byte[] ip) {
        byte[] packet = new byte[ip.length + 6];
        packet[3] = (byte) type;
        System.arraycopy(ip, 0, packet, 4, ip.length);
        packet[packet.length - 1] = 53;
        SOCKSHeader header = new SOCKSHeader(packet);
        assertEquals(Addresses.toString(ip), header.getHost());
        assertEquals(53, header.getPort());
    }
}
