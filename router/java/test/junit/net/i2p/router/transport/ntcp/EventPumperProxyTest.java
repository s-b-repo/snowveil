package net.i2p.router.transport.ntcp;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import net.i2p.data.Hash;
import net.i2p.data.router.RouterAddress;
import net.i2p.data.router.RouterIdentity;
import net.i2p.router.RouterContext;
import net.i2p.util.OrderedProperties;

import static org.junit.Assert.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/**
 *  The real EventPumper thread and sockets, with a mocked connection whose
 *  outboundConnected() writes a stand-in for NTCP2 message 1.
 */
public class EventPumperProxyTest {
    private static final byte[] MSG1 = "NTCP2-MESSAGE-1".getBytes(StandardCharsets.US_ASCII);

    private RouterContext context;
    private NTCPTransport transport;
    private EventPumper pumper;
    private final Hash peerHash = Hash.create(new byte[32]);

    @Before
    public void setUp() {
        context = mock(RouterContext.class, RETURNS_DEEP_STUBS);
        transport = mock(NTCPTransport.class);
        pumper = new EventPumper(context, transport);
    }

    @After
    public void tearDown() {
        pumper.stopPumping();
    }

    @Test
    public void socks5ExchangeCompletesBeforeAnyNtcp2Bytes() throws Exception {
        try (FakeProxy proxy = FakeProxy.socks5(new byte[] { 5, 0, 0, 1, 0, 0, 0, 0, 0, 0 })) {
            pumper.startPumping();
            Connection c = new Connection(new byte[] { (byte) 198, 51, 100, 23 }, 23456, "socks5", proxy.address());
            pumper.registerConnect(c.con);
            assertTrue("proxy exchange", proxy.done.await(10, TimeUnit.SECONDS));
            assertEquals("198.51.100.23:23456", proxy.target.get());
            assertArrayEquals("message 1 only after the proxy reply", MSG1, proxy.afterReply.get());
            verify(c.con, timeout(5000)).outboundConnected();
            verify(c.con).proxyHandshakeComplete();
            verify(transport, never()).markUnreachable(any(Hash.class));
            verify(c.con, never()).closeOnTimeout(anyString(), any());
            assertEquals("connect time recorded for proxy selection", 120, c.endpoint.getLatency());
            assertTrue(c.endpoint.isHealthy(System.currentTimeMillis()));
        }
    }

    @Test
    public void httpConnectExchangeCompletesBeforeAnyNtcp2Bytes() throws Exception {
        try (FakeProxy proxy = FakeProxy.http("HTTP/1.1 200 Connection established\r\n\r\n")) {
            pumper.startPumping();
            Connection c = new Connection(new byte[] { (byte) 198, 51, 100, 23 }, 23456, "http", proxy.address());
            pumper.registerConnect(c.con);
            assertTrue("proxy exchange", proxy.done.await(10, TimeUnit.SECONDS));
            assertEquals("198.51.100.23:23456", proxy.target.get());
            assertArrayEquals(MSG1, proxy.afterReply.get());
            verify(c.con, timeout(5000)).outboundConnected();
        }
    }

    @Test
    public void unreachablePeerReportedByProxyIsMarkedUnreachable() throws Exception {
        try (FakeProxy proxy = FakeProxy.socks5(new byte[] { 5, 4, 0, 1, 0, 0, 0, 0, 0, 0 })) {
            pumper.startPumping();
            Connection c = new Connection(new byte[] { (byte) 198, 51, 100, 23 }, 23456, "socks5", proxy.address());
            pumper.registerConnect(c.con);
            verify(c.con, timeout(5000)).closeOnTimeout(eq("proxy failed: SOCKS 5 host unreachable"), isNull());
            verify(transport).markUnreachable(peerHash);
            verify(c.con, never()).outboundConnected();
            assertTrue("the proxy answered, so it is not backed off", c.endpoint.isHealthy(System.currentTimeMillis()));
        }
    }

    @Test
    public void proxyAuthenticationFailureDoesNotBlamePeer() throws Exception {
        try (FakeProxy proxy = FakeProxy.socks5Raw(new byte[] { 5, (byte) 0xff })) {
            pumper.startPumping();
            Connection c = new Connection(new byte[] { (byte) 198, 51, 100, 23 }, 23456, "socks5", proxy.address());
            pumper.registerConnect(c.con);
            verify(c.con, timeout(5000)).closeOnTimeout(eq("proxy failed: proxy requires authentication"), isNull());
            verify(transport, never()).markUnreachable(any(Hash.class));
            verify(c.con, never()).outboundConnected();
        }
    }

    /** The peer must never be contacted directly, whatever happens to the proxy. */
    @Test
    public void downProxyNeitherBlamesPeerNorConnectsDirectly() throws Exception {
        try (ServerSocket peer = new ServerSocket(0, 5, InetAddress.getLoopbackAddress())) {
            int closedPort;
            try (ServerSocket s = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
                closedPort = s.getLocalPort();
            }
            pumper.startPumping();
            Connection c = new Connection(new byte[] { 127, 0, 0, 1 }, peer.getLocalPort(), "socks5",
                                          new InetSocketAddress(InetAddress.getLoopbackAddress(), closedPort));
            pumper.registerConnect(c.con);
            verify(c.con, timeout(5000)).closeOnTimeout(startsWith("proxy failed: "), isNull());
            verify(transport, never()).markUnreachable(any(Hash.class));
            assertNoConnection(peer);
            assertFalse("a down proxy is avoided while others work",
                        c.endpoint.isHealthy(System.currentTimeMillis()));
        }
    }

    @Test
    public void missingProxyAddressNeverConnectsDirectly() throws Exception {
        try (ServerSocket peer = new ServerSocket(0, 5, InetAddress.getLoopbackAddress())) {
            pumper.startPumping();
            Connection c = new Connection(new byte[] { 127, 0, 0, 1 }, peer.getLocalPort(), "socks5", null);
            pumper.registerConnect(c.con);
            verify(c.con, timeout(5000)).closeOnTimeout(startsWith("proxy failed: "), isNull());
            verify(transport, never()).markUnreachable(any(Hash.class));
            assertNoConnection(peer);
        }
    }

    /**
     *  NTCPTransport queues the registration, then prepareOutbound() queues
     *  message 1 and requests a write. When the pumper handled both in one pass,
     *  it processed the write first, while the connection had no key, and
     *  discarded it. Message 1 then waited up to 2 seconds for the failsafe pass.
     */
    @Test
    public void messageOneWriteRequestQueuedBeforeRegistrationIsKept() throws Exception {
        try (ServerSocket peer = new ServerSocket(0, 5, InetAddress.getLoopbackAddress());
             Selector selector = Selector.open()) {
            Field f = EventPumper.class.getDeclaredField("_selector");
            f.setAccessible(true);
            f.set(pumper, selector);
            Connection c = new Connection(new byte[] { 127, 0, 0, 1 }, peer.getLocalPort(), null, null);
            pumper.registerConnect(c.con);
            pumper.wantsWrite(c.con);
            Method run = EventPumper.class.getDeclaredMethod("runDelayedEvents");
            run.setAccessible(true);
            run.invoke(pumper);
            SelectionKey key = c.key.get();
            assertNotNull("registered", key);
            assertTrue("write interest retained", (key.interestOps() & SelectionKey.OP_WRITE) != 0);
            c.channel.close();
        }
    }

    /**
     *  After a proxy exchange, or when the write request above was lost,
     *  outboundConnected() must request the write of the already queued message 1.
     *  Uses a real NTCPConnection; the method does not depend on direction.
     */
    @Test
    public void outboundConnectedRequestsWriteOfQueuedMessageOne() throws Exception {
        when(transport.getNTCP2StaticIV()).thenReturn(new byte[16]);
        when(transport.getPumper()).thenReturn(mock(EventPumper.class));
        when(transport.getWriter()).thenReturn(mock(Writer.class));
        // deep stubs: the bandwidth request has nothing pending, so the write is queued at once
        try (Selector selector = Selector.open();
             SocketChannel chan = SocketChannel.open()) {
            chan.configureBlocking(false);
            SelectionKey key = chan.register(selector, SelectionKey.OP_CONNECT);
            NTCPConnection con = new NTCPConnection(context, transport, chan, key);
            con.wantsWrite(MSG1);
            assertFalse(con.isWriteBufEmpty());
            con.outboundConnected();
            assertTrue((key.interestOps() & SelectionKey.OP_READ) != 0);
            assertTrue("message 1 write requested", (key.interestOps() & SelectionKey.OP_WRITE) != 0);
        }
    }

    /**
     *  Through Tor, a peer or exit often closes a new connection at once. The read
     *  then closes the connection and cancels its key; a write selected in the same
     *  pass used to throw CancelledKeyException and log a stack trace.
     */
    @Test
    public void noWriteOnAKeyCancelledEarlierInTheSamePass() throws Exception {
        SelectionKey key = mock(SelectionKey.class);
        NTCPConnection con = mock(NTCPConnection.class);
        when(key.readyOps()).thenReturn(SelectionKey.OP_WRITE);
        when(key.isValid()).thenReturn(false);
        when(key.attachment()).thenReturn(con);
        Method m = EventPumper.class.getDeclaredMethod("processKeys", java.util.Set.class);
        m.setAccessible(true);
        m.invoke(pumper, java.util.Collections.singleton(key));
        verify(con, never()).getWriteLock();
        verify(con, never()).getChannel();
        verify(con, never()).close();
    }

    // ---- helpers ----

    private static void assertNoConnection(ServerSocket peer) throws IOException {
        peer.setSoTimeout(1500);
        try (Socket s = peer.accept()) {
            fail("connected directly to the peer");
        } catch (SocketTimeoutException expected) {}
    }

    /** A mocked outbound connection with a real channel and stateful key/handshake */
    private class Connection {
        final NTCPConnection con = mock(NTCPConnection.class);
        final SocketChannel channel;
        final AtomicReference<SelectionKey> key = new AtomicReference<SelectionKey>();
        final AtomicReference<ProxyHandshake> handshake = new AtomicReference<ProxyHandshake>();
        /** null if direct, or a proxied connection whose proxy address is missing */
        final ProxyPool.Endpoint endpoint;

        /**
         *  @param proxyType null for a direct connection
         *  @param proxyAddress where the proxy listens; null to model a missing proxy
         */
        Connection(byte[] ip, int port, String proxyType, InetSocketAddress proxyAddress) throws IOException {
            channel = SocketChannel.open();
            channel.configureBlocking(false);
            OrderedProperties props = new OrderedProperties();
            props.setProperty("host", InetAddress.getByAddress(ip).getHostAddress());
            props.setProperty("port", Integer.toString(port));
            RouterAddress addr = new RouterAddress("NTCP2", props, 10);
            if (proxyType != null) {
                OutboundProxy proxy = OutboundProxy.parse(proxyType + "://127.0.0.1:1");
                handshake.set(proxy.newHandshake(ip, port));
                endpoint = proxyAddress != null ? new ProxyPool.Endpoint(proxy, proxyAddress, false) : null;
            } else {
                endpoint = null;
            }
            RouterIdentity ident = mock(RouterIdentity.class);
            when(ident.calculateHash()).thenReturn(peerHash);
            when(con.getChannel()).thenReturn(channel);
            when(con.getRemoteAddress()).thenReturn(addr);
            when(con.getRemotePeer()).thenReturn(ident);
            when(con.getWriteLock()).thenReturn(new Object());
            when(con.isWriteBufEmpty()).thenReturn(true);
            when(con.isProxied()).thenReturn(proxyType != null);
            when(con.getProxyHandshake()).thenAnswer(inv -> handshake.get());
            when(con.getProxyEndpoint()).thenReturn(endpoint);
            when(con.getTimeSinceCreated(anyLong())).thenReturn(120L);
            doAnswer(inv -> { handshake.set(null); return null; }).when(con).proxyHandshakeComplete();
            doAnswer(inv -> { key.set(inv.getArgument(0)); return null; }).when(con).setKey(any());
            when(con.getKey()).thenAnswer(inv -> key.get());
            doAnswer(inv -> {
                channel.write(ByteBuffer.wrap(MSG1));
                return null;
            }).when(con).outboundConnected();
            doAnswer(inv -> { channel.close(); return null; }).when(con).closeOnTimeout(anyString(), any());
        }
    }

    /** One-connection proxy server that records the CONNECT target and what follows its reply */
    private static class FakeProxy extends Thread implements AutoCloseable {
        final ServerSocket server;
        final CountDownLatch done = new CountDownLatch(1);
        final AtomicReference<String> target = new AtomicReference<String>();
        final AtomicReference<byte[]> afterReply = new AtomicReference<byte[]>();
        private final String mode;
        private final byte[] reply;

        private FakeProxy(String mode, byte[] reply) throws IOException {
            this.mode = mode;
            this.reply = reply;
            server = new ServerSocket(0, 5, InetAddress.getLoopbackAddress());
            setDaemon(true);
            start();
        }

        static FakeProxy socks5(byte[] connectReply) throws IOException { return new FakeProxy("socks5", connectReply); }
        static FakeProxy socks5Raw(byte[] methodReply) throws IOException { return new FakeProxy("socks5raw", methodReply); }
        static FakeProxy http(String response) throws IOException {
            return new FakeProxy("http", response.getBytes(StandardCharsets.US_ASCII));
        }

        InetSocketAddress address() {
            return new InetSocketAddress(InetAddress.getLoopbackAddress(), server.getLocalPort());
        }

        @Override
        public void run() {
            try (Socket s = server.accept()) {
                s.setSoTimeout(5000);
                DataInputStream in = new DataInputStream(s.getInputStream());
                OutputStream out = s.getOutputStream();
                if (mode.equals("http")) {
                    StringBuilder head = new StringBuilder();
                    while (!head.toString().endsWith("\r\n\r\n"))
                        head.append((char) in.readUnsignedByte());
                    String line = head.substring(0, head.indexOf("\r\n"));
                    if (line.startsWith("CONNECT ") && line.endsWith(" HTTP/1.1"))
                        target.set(line.substring(8, line.length() - 9));
                    out.write(reply);
                } else {
                    byte[] greeting = new byte[3];
                    in.readFully(greeting);
                    if (mode.equals("socks5raw")) {
                        out.write(reply);
                        out.flush();
                        in.read();
                        return;
                    }
                    out.write(new byte[] { 5, 0 });
                    byte[] req = new byte[10];
                    in.readFully(req);
                    int port = ((req[8] & 0xff) << 8) | (req[9] & 0xff);
                    target.set((req[4] & 0xff) + "." + (req[5] & 0xff) + "." + (req[6] & 0xff) + "." +
                               (req[7] & 0xff) + ':' + port);
                    out.write(reply);
                    // like real proxies, close at once after a failure reply,
                    // so the reply and end of stream may arrive together
                    if (reply[1] != 0)
                        return;
                }
                out.flush();
                byte[] next = new byte[MSG1.length];
                in.readFully(next);
                afterReply.set(next);
            } catch (IOException ioe) {
            } finally {
                done.countDown();
            }
        }

        public void close() throws IOException {
            server.close();
        }
    }
}
