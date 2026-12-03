package net.i2p.i2ptunnel.socks;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Random;

import net.i2p.I2PAppContext;
import net.i2p.client.streaming.I2PSocket;
import net.i2p.client.streaming.I2PSocketOptions;
import net.i2p.data.Destination;
import net.i2p.socks.SOCKSException;
import net.i2p.socks.SOCKS5Constants.Command;
import net.i2p.socks.SOCKS5Constants.Reply;

import org.junit.Test;

import static org.junit.Assert.*;
import static org.mockito.Mockito.*;

/** The I2P transport for Tor: bridge-line arguments and volunteer balancing. */
public class TorTransportTest {
    private static final String A = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.b32.i2p";
    private static final String B = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.b32.i2p";
    private static final String C = "cccccccccccccccccccccccccccccccccccccccccccccccccccc.b32.i2p";

    // ---- arguments, per the Tor pluggable transport specification ----

    @Test
    public void argumentsSplitAcrossUsernameAndPasswordAreJoined() {
        assertEquals("dests=" + A, PTArgs.fromSocks(bytes("dests=" + A), new byte[] { 0 }));
        assertEquals("dests=" + A + "," + B,
                     PTArgs.fromSocks(bytes("dests=" + A + ","), bytes(B)));
    }

    @Test
    public void escapedSeparatorsStayInsideValues() {
        Map<String, String> m = PTArgs.parse("dests=" + A + ";note=a\\;b\\=c\\\\d;x=");
        assertEquals(A, m.get("dests"));
        assertEquals("a;b=c\\d", m.get("note"));
        assertEquals("", m.get("x"));
        assertTrue(PTArgs.parse("").isEmpty());
        assertTrue(PTArgs.parse(null).isEmpty());
    }

    @Test
    public void malformedArgumentsAreRejected() {
        for (String bad : new String[] { "dests", "=x", "dests=a\\", "a=b;c" }) {
            try {
                PTArgs.parse(bad);
                fail("accepted " + bad);
            } catch (IllegalArgumentException expected) {}
        }
    }

    @Test
    public void destinationsFromDestsAndDestWithoutDuplicates() {
        Map<String, String> m = new HashMap<String, String>();
        m.put("dests", A + ", " + B + "," + A);
        m.put("dest", C);
        assertEquals(Arrays.asList(A, B, C), PTArgs.destinations(m));
        assertTrue(PTArgs.destinations(new HashMap<String, String>()).isEmpty());
        StringBuilder many = new StringBuilder();
        for (int i = 0; i < 40; i++)
            many.append("d").append(i).append(".i2p,");
        m.put("dests", many.toString());
        assertEquals(PTArgs.MAX_DESTS, PTArgs.destinations(m).size());
    }

    // ---- balancing ----

    @Test
    public void untriedVolunteersAreTriedAndAllCandidatesReturned() {
        VolunteerBalancer vb = new VolunteerBalancer(new Random(1));
        List<String> order = vb.order(Arrays.asList(A, B, C), 0);
        assertEquals(3, order.size());
        assertTrue(order.containsAll(Arrays.asList(A, B, C)));
    }

    @Test
    public void failingVolunteerBacksOffExponentiallyAndRecovers() {
        VolunteerBalancer vb = new VolunteerBalancer(new Random(2));
        vb.failure(A, 1000);
        assertEquals(1000 + VolunteerBalancer.BASE_BACKOFF, vb.snapshot(A).backoffUntil);
        vb.failure(A, 1000);
        assertEquals(1000 + 2 * VolunteerBalancer.BASE_BACKOFF, vb.snapshot(A).backoffUntil);
        for (int i = 0; i < 30; i++)
            vb.failure(A, 1000);
        assertEquals("capped", 1000 + VolunteerBalancer.MAX_BACKOFF, vb.snapshot(A).backoffUntil);
        for (int i = 0; i < 20; i++)
            assertEquals("backing off: last", A, vb.order(Arrays.asList(A, B), 2000).get(1));
        vb.success(A, 500);
        assertEquals(0, vb.snapshot(A).failures);
        assertEquals(0, vb.snapshot(A).backoffUntil);
    }

    @Test
    public void allBackingOffStillTriesTheOneThatRecoversFirst() {
        VolunteerBalancer vb = new VolunteerBalancer(new Random(3));
        vb.failure(A, 0);
        vb.failure(A, 0);
        vb.failure(B, 0);
        assertEquals(Arrays.asList(B, A), vb.order(Arrays.asList(A, B), 1));
    }

    /**
     *  Power of two choices: across many clients, a slightly faster volunteer
     *  gets more streams, but load is shared instead of all going to the fastest.
     */
    @Test
    public void loadIsSharedNotPiledOnTheFastest() {
        VolunteerBalancer vb = new VolunteerBalancer(new Random(4));
        vb.success(A, 400);
        vb.success(B, 600);
        vb.success(C, 800);
        Map<String, Integer> count = new HashMap<String, Integer>();
        List<String> openStreams = new ArrayList<String>();
        for (int i = 0; i < 300; i++) {
            String first = vb.order(Arrays.asList(A, B, C), 0).get(0);
            vb.started(first);
            openStreams.add(first);
            count.merge(first, 1, Integer::sum);
        }
        assertTrue(count.toString(), count.get(A) > count.get(C));
        for (String v : Arrays.asList(A, B, C))
            assertTrue("every volunteer shares the load: " + count, count.getOrDefault(v, 0) > 300 / 10);
        for (String v : openStreams)
            vb.finished(v);
        assertEquals(0, vb.snapshot(A).open);
    }

    @Test
    public void openStreamsRaiseTheScore() {
        VolunteerBalancer vb = new VolunteerBalancer(new Random(5));
        vb.success(A, 100);
        double idle = vb.score(A);
        vb.started(A);
        vb.started(A);
        assertEquals(3 * idle, vb.score(A), 0.001);
        vb.finished(A);
        vb.finished(A);
        vb.finished(A);
        assertEquals("never negative", 0, vb.snapshot(A).open);
    }

    @Test
    public void volunteerHistoryEvictsIdleEntriesButRetainsOpenStreams() {
        VolunteerBalancer vb = new VolunteerBalancer(new Random(6));
        vb.started(A);
        vb.success(A, 100);
        vb.failure(B, 1000);
        for (int i = 0; i < 1024; i++)
            vb.failure("volunteer-" + i + ".i2p", 1000);

        assertEquals(0, vb.snapshot(B).failures);
        assertEquals(1, vb.snapshot("volunteer-1023.i2p").failures);
        assertEquals(1, vb.snapshot(A).open);
        assertEquals(200, vb.score(A), 0.001);
        vb.finished(A);
        assertEquals(100, vb.score(A), 0.001);
    }

    @Test
    public void torTransportRequiresSocks5WithArgumentsAndConnect() throws Exception {
        I2PAppContext ctx = mock(I2PAppContext.class, RETURNS_DEEP_STUBS);
        Properties options = new Properties();
        options.setProperty(I2PSOCKSTunnel.PROP_TOR_PT, "true");
        ByteArrayOutputStream reply = new ByteArrayOutputStream();
        try {
            server(ctx, options, new byte[] { 4 }, reply);
            fail("SOCKS 4 reached the Tor transport");
        } catch (SOCKSException expected) {}

        SOCKSServer noArguments = server(ctx, options, new byte[] { 5, 1, 0 }, reply);
        expectHandshakeFailure(noArguments);
        assertArrayEquals(new byte[] { 5, (byte) 255 }, reply.toByteArray());

        reply.reset();
        SOCKSServer udp = server(ctx, options, torRequest(Command.UDP_ASSOCIATE), reply);
        expectHandshakeFailure(udp);
        byte[] response = reply.toByteArray();
        assertEquals(2, response[1]); // Username/password method for transport arguments.
        assertEquals(Reply.COMMAND_NOT_SUPPORTED, response[5]);
    }

    @Test
    public void failedTorSuccessReplyClosesStreamAndReleasesOnlyItsOwnLoad() throws Exception {
        I2PAppContext ctx = mock(I2PAppContext.class, RETURNS_DEEP_STUBS);
        I2PSOCKSTunnel tunnel = mock(I2PSOCKSTunnel.class);
        I2PSocket stream = mock(I2PSocket.class);
        I2PSocketOptions streamOptions = mock(I2PSocketOptions.class);
        Destination destination = new Destination();
        VolunteerBalancer vb = new VolunteerBalancer(new Random(7));
        vb.started(A);
        when(tunnel.getVolunteerBalancer()).thenReturn(vb);
        when(tunnel.lookupVolunteer(A)).thenReturn(destination);
        when(tunnel.buildOptions(any(Properties.class))).thenReturn(streamOptions);
        when(tunnel.createI2PSocket(destination, streamOptions)).thenReturn(stream);
        Properties options = new Properties();
        options.setProperty(I2PSOCKSTunnel.PROP_TOR_PT, "true");

        SOCKS5Server server = (SOCKS5Server) server(ctx, options, torRequest(Command.CONNECT), failAfter(4));
        try {
            server.getDestinationI2PSocket(tunnel);
            fail("reply write unexpectedly succeeded");
        } catch (SOCKSException expected) {
            server.connectionClosed(tunnel);
        }
        verify(stream).close();
        assertEquals(1, vb.snapshot(A).open);
        assertEquals(0, vb.snapshot(A).failures);
        vb.finished(A);
    }

    @Test
    public void failedSocksSuccessRepliesCloseTheirDestinationSockets() throws Exception {
        I2PAppContext ctx = mock(I2PAppContext.class, RETURNS_DEEP_STUBS);
        I2PSOCKSTunnel tunnel = mock(I2PSOCKSTunnel.class);
        I2PSocketOptions streamOptions = mock(I2PSocketOptions.class);
        Destination destination = new Destination();
        when(ctx.namingService().lookup(A)).thenReturn(destination);
        when(tunnel.buildOptions(any(Properties.class))).thenReturn(streamOptions);
        for (int version : new int[] { 4, 5 }) {
            I2PSocket stream = mock(I2PSocket.class);
            when(tunnel.createI2PSocket(destination, streamOptions)).thenReturn(stream);
            ByteArrayOutputStream request = new ByteArrayOutputStream();
            request.write(version);
            if (version == 4) {
                request.write(new byte[] { 1, 0, 80, 0, 0, 0, 1, 0 });
                request.write(bytes(A));
                request.write(0);
            } else {
                request.write(new byte[] { 1, 0, 5, 1, 0, 3, (byte) A.length() });
                request.write(bytes(A));
                request.write(new byte[] { 0, 80 });
            }
            SOCKSServer server = server(ctx, new Properties(), request.toByteArray(), failAfter(version == 4 ? 0 : 2));
            try {
                server.getDestinationI2PSocket(tunnel);
                fail("SOCKS " + version + " reply write unexpectedly succeeded");
            } catch (SOCKSException expected) {}
            verify(stream).close();
        }
    }

    @Test
    public void httpOutproxyWritesOnlyValidatedAuthorities() throws Exception {
        I2PAppContext ctx = I2PAppContext.getGlobalContext();
        SOCKS5Server server = new SOCKS5Server(ctx, mock(Socket.class), new Properties());
        I2PSocket upstream = mock(I2PSocket.class);
        ByteArrayOutputStream request = new ByteArrayOutputStream();
        try {
            server.httpsConnect(upstream, request, "invalid\nname.example", 443, null, null);
            fail("invalid host was accepted");
        } catch (SOCKSException expected) {}
        assertEquals(0, request.size());

        String[][] hosts = {
            { "example.com", "example.com" },
            { "192.0.2.1", "192.0.2.1" },
            { "2001:db8::1", "[2001:db8::1]" },
            { "b\u00fccher.example", "xn--bcher-kva.example" },
        };
        for (String[] host : hosts) {
            when(upstream.getInputStream()).thenReturn(new ByteArrayInputStream(bytes("HTTP/1.1 200 OK\r\n\r\n")));
            server.httpsConnect(upstream, request, host[0], 443, null, null);
            String authority = host[1] + ":443";
            assertArrayEquals(bytes("CONNECT " + authority + " HTTP/1.1\r\nHost: " + authority + "\r\n\r\n"),
                              request.toByteArray());
            request.reset();
        }
    }

    private static SOCKSServer server(I2PAppContext ctx, Properties options, byte[] request, OutputStream reply)
            throws IOException {
        Socket client = mock(Socket.class);
        when(client.getInputStream()).thenReturn(new ByteArrayInputStream(request));
        when(client.getOutputStream()).thenReturn(reply);
        return SOCKSServerFactory.createSOCKSServer(ctx, client, options);
    }

    private static byte[] torRequest(int command) throws IOException {
        ByteArrayOutputStream request = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(request);
        out.write(new byte[] { 5, 2, 2, 0, 1 });
        byte[] arguments = bytes("dests=" + A);
        out.writeByte(arguments.length);
        out.write(arguments);
        out.write(new byte[] { 1, 0, 5, (byte) command, 0, 1, (byte) 192, 0, 2, 1, 0, 80 });
        return request.toByteArray();
    }

    private static void expectHandshakeFailure(SOCKSServer server) throws Exception {
        try {
            server.getClientSocket();
            fail("unsupported SOCKS handshake succeeded");
        } catch (SOCKSException expected) {}
    }

    private static OutputStream failAfter(int length) {
        return new OutputStream() {
            private int written;
            public void write(int value) throws IOException {
                if (written++ >= length)
                    throw new IOException("test client has disconnected");
            }
        };
    }

    private static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }
}
