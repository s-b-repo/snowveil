package net.i2p.router.transport.tor;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Random;
import java.util.concurrent.CopyOnWriteArrayList;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import net.i2p.I2PAppContext;
import net.i2p.app.ClientAppManager;
import net.i2p.app.ClientAppState;
import net.i2p.app.Outproxy;
import net.i2p.router.transport.ntcp.ProxyPool;
import net.i2p.router.transport.ntcp.ProxyPoolAccess;

import static org.junit.Assert.*;
import static org.mockito.Mockito.*;

public class TorOutproxyTest {
    private I2PAppContext context;
    private ClientAppManager manager;
    private FakeTor socks;
    private TorOutproxy outproxy;

    @Before
    public void setUp() throws IOException {
        context = mock(I2PAppContext.class);
        manager = mock(ClientAppManager.class);
        when(manager.register(any())).thenReturn(true);
        when(context.clientAppManager()).thenReturn(manager);
        when(context.logManager()).thenReturn(I2PAppContext.getGlobalContext().logManager());
        socks = new FakeTor();
    }

    @After
    public void tearDown() throws IOException {
        if (outproxy != null)
            outproxy.shutdown(null);
        socks.close();
    }

    @Test
    public void sendsHostNamesToTorWithAPerSiteCircuit() throws Exception {
        outproxy = new TorOutproxy(context, ProxyPoolAccess.parse("tor://127.0.0.1:" + socks.port(), 8));
        outproxy.startup();
        assertEquals(ClientAppState.RUNNING, outproxy.getState());
        assertEquals(Outproxy.NAME, outproxy.getName());
        verify(manager).register(outproxy);

        outproxy.connect("www.example.com", 443).close();
        outproxy.connect("cdn.example.com", 443).close();
        outproxy.connect("other.org", 80).close();
        outproxy.connect("[2001:db8::1]", 8080).close();
        outproxy.connect("abcdefghij234567.onion", 80).close();
        assertEquals(5, socks.requests.size());

        Request first = socks.requests.get(0);
        assertEquals("host name resolved by Tor, not locally", 3, first.addressType);
        assertEquals("www.example.com", first.host);
        assertEquals(443, first.port);
        assertNotNull("isolation credentials", first.user);
        assertEquals("one circuit per site", first.user, socks.requests.get(1).user);
        assertNotEquals("another site, another circuit", first.user, socks.requests.get(2).user);
        assertEquals("IPv6 literal", 4, socks.requests.get(3).addressType);
        assertEquals("abcdefghij234567.onion", socks.requests.get(4).host);

        outproxy.shutdown(null);
        verify(manager).unregister(outproxy);
        try {
            outproxy.connect("www.example.com", 443);
            fail("stopped");
        } catch (IOException expected) {}
    }

    @Test
    public void reportsTorFailures() throws Exception {
        outproxy = new TorOutproxy(context, ProxyPoolAccess.parse("tor://127.0.0.1:" + socks.port(), 8));
        outproxy.startup();
        socks.failNext = true;
        try {
            outproxy.connect("unreachable.example", 443);
            fail();
        } catch (IOException expected) {}
    }

    @Test
    public void waitsForTheRouterManagedTor() throws Exception {
        ManagedTor tor = mock(ManagedTor.class);
        when(tor.isReady()).thenReturn(false);
        outproxy = new TorOutproxy(context, ProxyPoolAccess.parse("snowflake", 8, tor));
        outproxy.startup();
        try {
            outproxy.connect("www.example.com", 443);
            fail();
        } catch (IOException expected) {
            assertEquals("Tor is not connected yet", expected.getMessage());
        }
    }

    @Test
    public void rejectsHttpProxies() throws Exception {
        try {
            new TorOutproxy(context, ProxyPoolAccess.parse("http://127.0.0.1:3128", 8));
            fail();
        } catch (IllegalArgumentException expected) {}
    }

    @Test
    public void doesNotReplaceAnotherOutproxy() throws Exception {
        when(manager.register(any())).thenReturn(false);
        outproxy = new TorOutproxy(context, ProxyPoolAccess.parse("tor://127.0.0.1:" + socks.port(), 8));
        outproxy.startup();
        assertEquals(ClientAppState.START_FAILED, outproxy.getState());
        outproxy.shutdown(null);
        verify(manager, never()).unregister(any());
    }

    @Test
    public void settings() {
        when(context.getProperty(TorOutproxy.PROP_OUTPROXY)).thenReturn(null);
        assertFalse(TorOutproxy.isConfigured(context));
        when(context.getProperty(TorOutproxy.PROP_OUTPROXY)).thenReturn(" false ");
        assertFalse(TorOutproxy.isConfigured(context));
        assertNull(TorOutproxy.getSpec(context));
        when(context.getProperty(TorOutproxy.PROP_OUTPROXY)).thenReturn("true");
        when(context.getProperty("i2np.ntcp.proxy")).thenReturn("snowflake");
        assertEquals("true reuses the NTCP proxies", "snowflake", TorOutproxy.getSpec(context));
        when(context.getProperty(TorOutproxy.PROP_OUTPROXY)).thenReturn("tor://127.0.0.1:9050");
        assertEquals("tor://127.0.0.1:9050", TorOutproxy.getSpec(context));
    }

    @Test
    public void siteKeys() {
        assertEquals("example.com", TorOutproxy.siteKey("WWW.Example.COM."));
        assertEquals("example.com", TorOutproxy.siteKey("example.com"));
        assertEquals("localhost", TorOutproxy.siteKey("localhost"));
        assertEquals("abc.onion", TorOutproxy.siteKey("www.abc.onion"));
        assertEquals("192.0.2.1", TorOutproxy.siteKey("192.0.2.1"));
        assertEquals("2001:db8::1", TorOutproxy.siteKey("2001:db8::1"));
    }

    // ---- fake Tor SOCKS port ----

    private static class Request {
        String user;
        int addressType;
        String host;
        int port;
    }

    /** accepts user/password authentication, records each CONNECT, replies success */
    private static class FakeTor extends Thread implements AutoCloseable {
        final ServerSocket server;
        final List<Request> requests = new CopyOnWriteArrayList<Request>();
        volatile boolean failNext;

        FakeTor() throws IOException {
            server = new ServerSocket(0, 10, InetAddress.getLoopbackAddress());
            setDaemon(true);
            start();
        }

        int port() { return server.getLocalPort(); }

        @Override
        public void run() {
            while (!server.isClosed()) {
                try (Socket s = server.accept()) {
                    s.setSoTimeout(5000);
                    DataInputStream in = new DataInputStream(s.getInputStream());
                    OutputStream out = s.getOutputStream();
                    Request r = new Request();
                    int ver = in.readUnsignedByte();
                    int n = in.readUnsignedByte();
                    byte[] methods = new byte[n];
                    in.readFully(methods);
                    boolean userPass = false;
                    for (byte m : methods) {
                        if (m == 2)
                            userPass = true;
                    }
                    out.write(new byte[] { 5, (byte) (userPass ? 2 : 0) });
                    if (userPass) {
                        in.readUnsignedByte();
                        byte[] u = new byte[in.readUnsignedByte()];
                        in.readFully(u);
                        byte[] p = new byte[in.readUnsignedByte()];
                        in.readFully(p);
                        r.user = new String(u, StandardCharsets.UTF_8);
                        out.write(new byte[] { 1, 0 });
                    }
                    in.readUnsignedByte();
                    in.readUnsignedByte();
                    in.readUnsignedByte();
                    r.addressType = in.readUnsignedByte();
                    if (r.addressType == 3) {
                        byte[] h = new byte[in.readUnsignedByte()];
                        in.readFully(h);
                        r.host = new String(h, StandardCharsets.ISO_8859_1);
                    } else {
                        byte[] a = new byte[r.addressType == 1 ? 4 : 16];
                        in.readFully(a);
                        r.host = InetAddress.getByAddress(a).getHostAddress();
                    }
                    r.port = in.readUnsignedShort();
                    requests.add(r);
                    byte status = (byte) (failNext ? 4 : 0);
                    failNext = false;
                    out.write(new byte[] { 5, status, 0, 1, 0, 0, 0, 0, 0, 0 });
                    out.flush();
                    if (ver != 5)
                        return;
                } catch (IOException ioe) {
                    // next connection
                }
            }
        }

        public void close() throws IOException {
            server.close();
        }
    }
}
