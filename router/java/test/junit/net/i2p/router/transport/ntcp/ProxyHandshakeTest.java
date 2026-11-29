package net.i2p.router.transport.ntcp;

import java.io.DataInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.Test;

import static org.junit.Assert.*;

/** The proxy exchange that precedes NTCP2 when i2np.ntcp.proxy is set. */
public class ProxyHandshakeTest {
    private static final byte[] IPV4 = { (byte) 203, 0, 113, 7 };
    private static final byte[] IPV6 = { 0x20, 0x01, 0x0d, (byte) 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    private static final int PORT = 12345; // 0x3039

    // ---- SOCKS 5 ----

    @Test
    public void socks5WithoutAuthentication() throws Exception {
        ProxyHandshake hs = new ProxyHandshake.SOCKS5(IPV4, PORT, null, null);
        assertArrayEquals("offers only no-auth", bytes(5, 1, 0), hs.takeOutput());
        assertFalse(hs.receive(bytes(5, 0), 0, 2));
        assertArrayEquals(bytes(5, 1, 0, 1, 203, 0, 113, 7, 0x30, 0x39), hs.takeOutput());
        assertTrue(hs.receive(bytes(5, 0, 0, 1, 0, 0, 0, 0, 0, 0), 0, 10));
        assertTrue(hs.isComplete());
        assertFalse(hs.hasOutput());
    }

    @Test
    public void socks5WithUserAndPassword() throws Exception {
        ProxyHandshake hs = new ProxyHandshake.SOCKS5(IPV4, PORT, "user", "pass");
        assertArrayEquals("offers only user/password", bytes(5, 1, 2), hs.takeOutput());
        assertFalse(hs.receive(bytes(5, 2), 0, 2));
        assertArrayEquals(bytes(1, 4, 'u', 's', 'e', 'r', 4, 'p', 'a', 's', 's'), hs.takeOutput());
        assertFalse(hs.receive(bytes(1, 0), 0, 2));
        assertArrayEquals(bytes(5, 1, 0, 1, 203, 0, 113, 7, 0x30, 0x39), hs.takeOutput());
        assertTrue(hs.receive(bytes(5, 0, 0, 1, 0, 0, 0, 0, 0, 0), 0, 10));
    }

    @Test
    public void socks5Ipv6ConnectRequest() throws Exception {
        ProxyHandshake hs = new ProxyHandshake.SOCKS5(IPV6, PORT, null, null);
        hs.takeOutput();
        hs.receive(bytes(5, 0), 0, 2);
        byte[] req = hs.takeOutput();
        assertEquals(22, req.length);
        assertEquals(4, req[3]);
        assertArrayEquals(IPV6, Arrays.copyOfRange(req, 4, 20));
        assertEquals(0x30, req[20]);
        assertEquals(0x39, req[21]);
    }

    @Test
    public void socks5RepliesWithIpv6OrDomainBoundAddressAreConsumedExactly() throws Exception {
        byte[] v6 = new byte[22];
        v6[0] = 5; v6[3] = 4;
        assertTrue(connected(null).receive(v6, 0, v6.length));

        byte[] domain = new byte[4 + 1 + 11 + 2];
        domain[0] = 5; domain[3] = 3; domain[4] = 11;
        System.arraycopy("example.com".getBytes(StandardCharsets.US_ASCII), 0, domain, 5, 11);
        ProxyHandshake hs = connected(null);
        assertFalse("waits for the port", hs.receive(domain, 0, domain.length - 1));
        assertTrue(hs.receive(domain, domain.length - 1, 1));
    }

    @Test
    public void socks5RepliesDeliveredOneByteAtATime() throws Exception {
        ProxyHandshake hs = new ProxyHandshake.SOCKS5(IPV4, PORT, "u", "p");
        byte[][] replies = { bytes(5, 2), bytes(1, 0), bytes(5, 0, 0, 1, 1, 2, 3, 4, 5, 6) };
        for (int r = 0; r < replies.length; r++) {
            hs.takeOutput();
            for (int i = 0; i < replies[r].length; i++) {
                boolean done = hs.receive(replies[r], i, 1);
                assertEquals(r == 2 && i == replies[r].length - 1, done);
            }
        }
        assertTrue(hs.isComplete());
    }

    @Test
    public void socks5FailureCodesDistinguishPeerFromProxyProblems() {
        boolean[] target = { false, false, true, true, true, true, true, false, false, false };
        for (int code = 1; code <= 9; code++) {
            try {
                connected(null).receive(bytes(5, code, 0, 1, 0, 0, 0, 0, 0, 0), 0, 10);
                fail("code " + code);
            } catch (ProxyHandshake.ProxyException pe) {
                assertEquals("code " + code, target[code], pe.isTargetUnreachable());
            }
        }
    }

    @Test
    public void socks5FailureDoesNotWaitForTheRestOfTheReply() {
        // some proxies close the connection immediately after the code
        ProxyHandshake.ProxyException pe = expectFailure(connected(null), bytes(5, 5));
        assertTrue(pe.isTargetUnreachable());
        assertTrue(pe.getMessage().contains("refused"));
    }

    @Test
    public void socks5MethodMustMatchConfiguration() {
        // A proxy must not skip configured authentication, nor demand unconfigured authentication
        assertFalse(expectFailure(greeted("u", "p"), bytes(5, 0)).isTargetUnreachable());
        assertFalse(expectFailure(greeted(null, null), bytes(5, 2)).isTargetUnreachable());
        assertTrue(expectFailure(greeted(null, null), bytes(5, 0xff)).getMessage().contains("requires authentication"));
        assertTrue(expectFailure(greeted("u", "p"), bytes(5, 0xff)).getMessage().contains("does not accept"));
    }

    @Test
    public void socks5AuthenticationFailure() throws Exception {
        ProxyHandshake hs = greeted("u", "p");
        hs.receive(bytes(5, 2), 0, 2);
        ProxyHandshake.ProxyException pe = expectFailure(hs, bytes(1, 1));
        assertEquals("proxy authentication failed", pe.getMessage());
        assertFalse(pe.isTargetUnreachable());
    }

    @Test
    public void socks5RejectsOtherProtocols() {
        expectFailure(greeted(null, null), bytes(4, 0));
        expectFailure(greeted(null, null), "HTTP/1.1 400 Bad Request\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
        expectFailure(connected(null), bytes(4, 0, 0, 1, 0, 0, 0, 0, 0, 0));
        expectFailure(connected(null), bytes(5, 0, 0, 9, 0, 0, 0, 0, 0, 0));
    }

    @Test
    public void socks5RejectsDataAfterTheReply() {
        // An NTCP2 responder never sends first, so this is injected data
        ProxyHandshake.ProxyException pe = expectFailure(connected(null), bytes(5, 0, 0, 1, 0, 0, 0, 0, 0, 0, 42));
        assertTrue(pe.getMessage().contains("unexpected data"));
        assertFalse(pe.isTargetUnreachable());
    }

    // ---- HTTP CONNECT ----

    @Test
    public void httpConnectSendsOnlyTheRequiredHeaders() {
        ProxyHandshake hs = new ProxyHandshake.HTTPConnect(IPV4, PORT, null, null);
        assertEquals("CONNECT 203.0.113.7:12345 HTTP/1.1\r\nHost: 203.0.113.7:12345\r\n\r\n",
                     new String(hs.takeOutput(), StandardCharsets.US_ASCII));
    }

    @Test
    public void httpConnectBracketsIpv6AndSendsBasicAuthentication() {
        ProxyHandshake hs = new ProxyHandshake.HTTPConnect(IPV6, PORT, "user", "pass");
        String req = new String(hs.takeOutput(), StandardCharsets.US_ASCII);
        assertTrue(req, req.startsWith("CONNECT [2001:db8:0:0:0:0:0:1]:12345 HTTP/1.1\r\n"));
        assertTrue(req, req.contains("\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\n"));
        assertTrue(req.endsWith("\r\n\r\n"));
    }

    @Test
    public void httpConnectAcceptsSuccessWithHeaders() throws Exception {
        for (String resp : new String[] { "HTTP/1.1 200 Connection established\r\nProxy-Agent: x\r\n\r\n",
                                          "HTTP/1.0 200\r\n\r\n", "HTTP/1.1 204 No Content\r\n\r\n" }) {
            ProxyHandshake hs = new ProxyHandshake.HTTPConnect(IPV4, PORT, null, null);
            byte[] b = resp.getBytes(StandardCharsets.US_ASCII);
            assertTrue(resp, hs.receive(b, 0, b.length));
        }
    }

    @Test
    public void httpConnectResponseOneByteAtATime() throws Exception {
        ProxyHandshake hs = new ProxyHandshake.HTTPConnect(IPV4, PORT, null, null);
        byte[] b = "HTTP/1.1 200 OK\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
        for (int i = 0; i < b.length; i++)
            assertEquals(i == b.length - 1, hs.receive(b, i, 1));
    }

    @Test
    public void httpConnectStatusClassification() {
        assertFalse(httpFailure("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n").isTargetUnreachable());
        assertFalse(httpFailure("HTTP/1.1 403 Forbidden\r\n\r\n").isTargetUnreachable());
        assertFalse(httpFailure("HTTP/1.1 400 Bad Request\r\n\r\n").isTargetUnreachable());
        assertTrue(httpFailure("HTTP/1.1 502 Bad Gateway\r\n\r\n").isTargetUnreachable());
        assertTrue(httpFailure("HTTP/1.1 503 Service Unavailable\r\n\r\n").isTargetUnreachable());
        assertTrue(httpFailure("HTTP/1.1 504 Gateway Timeout\r\n\r\n").isTargetUnreachable());
        assertTrue(httpFailure("HTTP/1.1 407 x\r\n\r\n").getMessage().contains("requires authentication"));
    }

    @Test
    public void httpConnectRejectsMalformedResponses() {
        for (String resp : new String[] { "HTTP/2 200\r\n\r\n", "HTTP/1.1 2x0 OK\r\n\r\n", "HTTP/1.1 2000\r\n\r\n",
                                          "SSH-2.0-OpenSSH_9.9\r\n\r\n", "\r\n\r\n" }) {
            assertFalse(resp, httpFailure(resp).isTargetUnreachable());
        }
    }

    @Test
    public void httpConnectRejectsDataAfterTheResponse() {
        assertTrue(httpFailure("HTTP/1.1 200 OK\r\n\r\nX").getMessage().contains("unexpected data"));
    }

    @Test
    public void httpConnectRejectsAnUnterminatedHeader() throws Exception {
        ProxyHandshake hs = new ProxyHandshake.HTTPConnect(IPV4, PORT, null, null);
        byte[] chunk = new byte[1024];
        Arrays.fill(chunk, (byte) 'a');
        try {
            for (int i = 0; i < 8; i++)
                hs.receive(chunk, 0, chunk.length);
            fail();
        } catch (ProxyHandshake.ProxyException pe) {
            assertTrue(pe.getMessage().contains("too long"));
        }
    }

    @Test
    public void invalidTargetsAreRejected() {
        Object[][] bad = { { null, 1 }, { new byte[5], 1 }, { IPV4, 0 }, { IPV4, 65536 } };
        for (Object[] b : bad) {
            try {
                new ProxyHandshake.SOCKS5((byte[]) b[0], (Integer) b[1], null, null);
                fail();
            } catch (IllegalArgumentException expected) {}
            try {
                new ProxyHandshake.HTTPConnect((byte[]) b[0], (Integer) b[1], null, null);
                fail();
            } catch (IllegalArgumentException expected) {}
        }
    }

    @Test(expected = IllegalStateException.class)
    public void noFurtherInputAfterCompletion() throws Exception {
        ProxyHandshake hs = connected(null);
        hs.receive(bytes(5, 0, 0, 1, 0, 0, 0, 0, 0, 0), 0, 10);
        hs.receive(bytes(0), 0, 1);
    }

    // ---- over a real non-blocking socket ----

    @Test
    public void socks5OverNonBlockingSocketThenStreamCarriesPeerData() throws Exception {
        final AtomicReference<byte[]> request = new AtomicReference<byte[]>();
        final AtomicReference<String> after = new AtomicReference<String>();
        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            Thread t = new Thread() {
                public void run() {
                    try (Socket s = server.accept()) {
                        s.setSoTimeout(5000);
                        DataInputStream in = new DataInputStream(s.getInputStream());
                        OutputStream out = s.getOutputStream();
                        byte[] greeting = new byte[3];
                        in.readFully(greeting);
                        out.write(bytes(5, 2));
                        byte[] auth = new byte[1 + 1 + 5 + 1 + 6];
                        in.readFully(auth);
                        out.write(bytes(1, 0));
                        byte[] req = new byte[10];
                        in.readFully(req);
                        request.set(req);
                        // reply split across two TCP writes
                        out.write(bytes(5, 0, 0, 1, 127));
                        out.flush();
                        Thread.sleep(50);
                        out.write(bytes(0, 0, 1, 0, 80));
                        byte[] payload = new byte[5];
                        in.readFully(payload);
                        after.set(new String(payload, StandardCharsets.US_ASCII));
                    } catch (Exception e) {}
                }
            };
            t.start();
            ProxyHandshake hs = new ProxyHandshake.SOCKS5(IPV4, PORT, "alice", "secret");
            try (SocketChannel ch = SocketChannel.open(new InetSocketAddress(InetAddress.getLoopbackAddress(),
                                                                             server.getLocalPort()))) {
                ch.configureBlocking(false);
                drive(hs, ch);
                ch.configureBlocking(true);
                ch.write(ByteBuffer.wrap("MSG-1".getBytes(StandardCharsets.US_ASCII)));
                t.join(5000);
            }
        }
        assertArrayEquals(bytes(5, 1, 0, 1, 203, 0, 113, 7, 0x30, 0x39), request.get());
        assertEquals("MSG-1", after.get());
    }

    @Test
    public void proxyClosingTheConnectionIsAProxyFailure() throws Exception {
        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            Thread t = new Thread() {
                public void run() {
                    try (Socket s = server.accept()) {
                        InputStream in = s.getInputStream();
                        in.read(new byte[3]);
                    } catch (Exception e) {}
                }
            };
            t.start();
            ProxyHandshake hs = new ProxyHandshake.SOCKS5(IPV4, PORT, null, null);
            try (SocketChannel ch = SocketChannel.open(new InetSocketAddress(InetAddress.getLoopbackAddress(),
                                                                             server.getLocalPort()))) {
                ch.configureBlocking(false);
                drive(hs, ch);
                fail();
            } catch (ProxyHandshake.ProxyException pe) {
                assertFalse(pe.isTargetUnreachable());
                assertTrue(pe.getMessage().contains("closed"));
            }
            t.join(5000);
        }
    }

    /**
     *  A proxy closes right after a failure reply, so the reply and the end of
     *  stream arrive in the same read. The reply's reason must win.
     *  Seen live: 3 of 4 "host unreachable" replies were reported as a close.
     */
    @Test
    public void failureReplyFollowedByCloseReportsTheReply() throws Exception {
        ProxyHandshake socks = connected(null);
        try {
            socks.read(new ScriptedChannel(bytes(5, 4, 0, 1, 0, 0, 0, 0, 0, 0)));
            fail();
        } catch (ProxyHandshake.ProxyException pe) {
            assertEquals("SOCKS 5 host unreachable", pe.getMessage());
            assertTrue(pe.isTargetUnreachable());
        }
        ProxyHandshake http = new ProxyHandshake.HTTPConnect(IPV4, PORT, null, null);
        try {
            http.read(new ScriptedChannel("HTTP/1.1 502 Bad Gateway\r\n\r\n".getBytes(StandardCharsets.US_ASCII)));
            fail();
        } catch (ProxyHandshake.ProxyException pe) {
            assertTrue(pe.isTargetUnreachable());
        }
    }

    @Test
    public void closeBeforeTheReplyIsAProxyFailure() throws Exception {
        try {
            connected(null).read(new ScriptedChannel(bytes(5)));
            fail();
        } catch (ProxyHandshake.ProxyException pe) {
            assertFalse(pe.isTargetUnreachable());
            assertTrue(pe.getMessage().contains("before completing"));
        }
    }

    /**
     *  Seen live through Tor: success, then the stream ends at once (typically the
     *  peer refusing that exit). Neither the proxy nor the peer is blamed here; the
     *  exchange completes and the NTCP read path handles the end of stream as it
     *  does for a direct connection that the peer closes.
     */
    @Test
    public void closeRightAfterSuccessCompletesTheExchange() throws Exception {
        ProxyHandshake hs = connected(null);
        assertTrue(hs.read(new ScriptedChannel(bytes(5, 0, 0, 1, 0, 0, 0, 0, 0, 0))));
        assertTrue(hs.isComplete());
    }

    @Test
    public void readWithoutEndOfStreamWaitsForMore() throws Exception {
        ProxyHandshake hs = connected(null);
        assertFalse(hs.read(new ScriptedChannel(bytes(5, 0, 0, 1), false)));
        assertTrue(hs.read(new ScriptedChannel(bytes(0, 0, 0, 0, 0, 0), false)));
    }

    // ---- helpers ----

    /** Returns its bytes on the first read, then end of stream (or nothing more) */
    private static final class ScriptedChannel implements java.nio.channels.ReadableByteChannel {
        private final ByteBuffer data;
        private final boolean eof;

        ScriptedChannel(byte[] data) { this(data, true); }

        ScriptedChannel(byte[] data, boolean eof) {
            this.data = ByteBuffer.wrap(data);
            this.eof = eof;
        }

        public int read(ByteBuffer dst) {
            if (!data.hasRemaining())
                return eof ? -1 : 0;
            int n = Math.min(dst.remaining(), data.remaining());
            for (int i = 0; i < n; i++)
                dst.put(data.get());
            return n;
        }

        public boolean isOpen() { return true; }

        public void close() {}
    }

    /** Run the exchange the way the EventPumper does, with a selector. */
    private static void drive(ProxyHandshake hs, SocketChannel ch) throws Exception {
        try (Selector sel = Selector.open()) {
            SelectionKey key = ch.register(sel, SelectionKey.OP_READ);
            if (!hs.flush(ch))
                key.interestOps(SelectionKey.OP_READ | SelectionKey.OP_WRITE);
            long end = System.currentTimeMillis() + 5000;
            while (System.currentTimeMillis() < end) {
                sel.select(100);
                sel.selectedKeys().clear();
                if (key.isReadable()) {
                    if (hs.read(ch))
                        return;
                    if (!hs.flush(ch))
                        key.interestOps(SelectionKey.OP_READ | SelectionKey.OP_WRITE);
                }
                if (key.isValid() && key.isWritable() && hs.flush(ch))
                    key.interestOps(SelectionKey.OP_READ);
            }
            fail("timeout");
        }
    }

    private static ProxyHandshake greeted(String user, String password) {
        ProxyHandshake hs = new ProxyHandshake.SOCKS5(IPV4, PORT, user, password);
        hs.takeOutput();
        return hs;
    }

    /** At the CONNECT reply stage */
    private static ProxyHandshake connected(String unused) {
        ProxyHandshake hs = greeted(null, null);
        try {
            hs.receive(bytes(5, 0), 0, 2);
        } catch (ProxyHandshake.ProxyException pe) {
            throw new AssertionError(pe);
        }
        hs.takeOutput();
        return hs;
    }

    private static ProxyHandshake.ProxyException expectFailure(ProxyHandshake hs, byte[] reply) {
        try {
            hs.receive(reply, 0, reply.length);
        } catch (ProxyHandshake.ProxyException pe) {
            return pe;
        }
        fail("accepted " + Arrays.toString(reply));
        return null;
    }

    private static ProxyHandshake.ProxyException httpFailure(String response) {
        return expectFailure(new ProxyHandshake.HTTPConnect(IPV4, PORT, null, null),
                             response.getBytes(StandardCharsets.US_ASCII));
    }

    private static byte[] bytes(int... values) {
        byte[] rv = new byte[values.length];
        for (int i = 0; i < values.length; i++)
            rv[i] = (byte) values[i];
        return rv;
    }
}
