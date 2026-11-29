package net.i2p.router.transport.udp;

import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import net.i2p.data.DataHelper;
import net.i2p.data.router.RouterAddress;
import net.i2p.router.RouterContext;
import net.i2p.util.Addresses;
import net.i2p.util.OrderedProperties;

import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import static org.junit.Assert.*;
import static org.mockito.Mockito.*;

public class EstablishmentTokenCacheTest {
    @Rule public final TemporaryFolder dir = new TemporaryFolder();

    private static final long NOW = 1800000000000L;
    private static final long LIFETIME = 60000;
    private static final long INBOUND = 7896543210L;
    private static final RemoteHostId PEER4 = new RemoteHostId(Addresses.getIPOnly("192.0.2.5"), 15001);
    private static final RemoteHostId PEER6 = new RemoteHostId(Addresses.getIPOnly("2001:db8::5"), 15002);
    private final RouterContext context = mock(RouterContext.class, RETURNS_DEEP_STUBS);
    private final UDPTransport transport = mock(UDPTransport.class);
    private EstablishmentManager manager;
    private Path file;

    @Before
    public void setUp() {
        when(context.clock().now()).thenReturn(NOW);
        when(context.random().nextLong()).thenReturn(INBOUND);
        when(context.getConfigDir()).thenReturn(dir.getRoot());
        when(transport.getCurrentExternalAddress(false)).thenReturn(address("198.51.100.2", 25001));
        when(transport.getCurrentExternalAddress(true)).thenReturn(address("2001:db8::2", 25002));
        when(transport.getExternalPort(false)).thenReturn(15000);
        when(transport.getExternalPort(true)).thenReturn(15000);
        file = dir.getRoot().toPath().resolve("ssu2tokens.txt");
        manager = new EstablishmentManager(context, transport);
    }

    private static RouterAddress address(String ip, int port) {
        OrderedProperties opts = new OrderedProperties();
        opts.setProperty("host", ip);
        opts.setProperty("port", Integer.toString(port));
        return new RouterAddress("SSU2", opts, 5);
    }

    private void issue() {
        manager.addOutboundToken(PEER4, 41, NOW + LIFETIME);
        manager.addOutboundToken(PEER6, 61, NOW + LIFETIME);
        manager.getInboundToken(PEER4, LIFETIME, true);
        manager.getInboundToken(PEER6, LIFETIME, true);
    }

    private void reload() throws Exception {
        manager = new EstablishmentManager(context, transport);
        Method load = EstablishmentManager.class.getDeclaredMethod("loadTokens");
        load.setAccessible(true);
        load.invoke(manager);
        assertFalse(Files.exists(file));
    }

    private void check(RemoteHostId peer, long outbound) {
        assertEquals(outbound, manager.getOutboundToken(peer));
        assertEquals(outbound != 0, manager.isInboundTokenValid(peer, INBOUND));
        assertEquals(0, manager.getOutboundToken(peer));
        assertFalse(manager.isInboundTokenValid(peer, INBOUND));
    }

    @Test
    public void changedExternalPortOnRestartInvalidatesOnlyIPv4() throws Exception {
        issue();
        manager.shutdown();
        when(transport.getCurrentExternalAddress(false)).thenReturn(address("198.51.100.2", 26001));
        reload();
        check(PEER4, 0);
        check(PEER6, 61);
    }

    @Test
    public void sameExternalEndpointsSurviveAnInternalPortChange() throws Exception {
        issue();
        manager.shutdown();
        when(transport.getExternalPort(false)).thenReturn(16000);
        when(transport.getExternalPort(true)).thenReturn(16000);
        when(transport.getCurrentExternalAddress(true)).thenReturn(address("2001:0db8:0:0:0:0:0:2", 25002));
        reload();
        check(PEER4, 41);
        check(PEER6, 61);
    }

    @Test
    public void unknownExternalPortOmitsThatFamilyFromDisk() throws Exception {
        when(transport.getCurrentExternalAddress(false)).thenReturn(address("198.51.100.2", 0));
        issue();
        manager.shutdown();
        String saved = new String(Files.readAllBytes(file), StandardCharsets.US_ASCII);
        assertFalse(saved.contains("192.0.2.5"));
        reload();
        check(PEER4, 0);
        check(PEER6, 61);
    }

    @Test
    public void missingEndpointAtRestartDropsOnlyItsFamily() throws Exception {
        issue();
        manager.shutdown();
        when(transport.getCurrentExternalAddress(true)).thenReturn(null);
        reload();
        check(PEER4, 41);
        check(PEER6, 0);
    }

    @Test
    public void expiredTokensAreNotReactivatedAtRestart() throws Exception {
        issue();
        manager.shutdown();
        when(context.clock().now()).thenReturn(NOW + LIFETIME + 10000);
        reload();
        when(context.clock().now()).thenReturn(NOW);
        check(PEER4, 0);
        check(PEER6, 0);
    }

    @Test
    public void legacyHeadersCannotAuthorizeTokenReuse() throws Exception {
        String cache = "4 198.51.100.2 15000\nO 192.0.2.5 15001 41 " + (NOW + LIFETIME) + "\n";
        Files.write(file, cache.getBytes(StandardCharsets.US_ASCII));
        reload();
        check(PEER4, 0);
    }

    @Test
    public void ipv6ChangeDropsBothDirectionsAndKeepsOnlyLiveIPv4Tokens() {
        RemoteHostId expired = new RemoteHostId(Addresses.getIPOnly("192.0.2.6"), 15001);
        issue();
        manager.addOutboundToken(expired, 42, NOW + 5000);
        manager.getInboundToken(expired, 5000, true);
        when(context.clock().now()).thenReturn(NOW + 10000);
        manager.externalEndpointChanged(true);
        check(PEER4, 41);
        check(PEER6, 0);
        // Moving the fixture clock back exposes any expired entries retained in the cache.
        when(context.clock().now()).thenReturn(NOW);
        check(expired, 0);
    }

    @Test
    public void renewingAShortLivedTokenReplacesAnExpiredValue() {
        when(context.random().nextLong()).thenReturn(INBOUND, INBOUND + 1);
        assertEquals(INBOUND, manager.getInboundToken(PEER4, 5000, true).getToken());
        when(context.clock().now()).thenReturn(NOW + 10000);
        assertEquals(INBOUND + 1, manager.getInboundToken(PEER4, 5000, true).getToken());
        assertFalse(manager.isInboundTokenValid(PEER4, INBOUND));
        assertTrue(manager.isInboundTokenValid(PEER4, INBOUND + 1));
    }

    @Test
    public void headerAndTokenDiagnosticsOmitTokenValues() {
        for (int length : new int[] { SSU2Util.LONG_HEADER_SIZE, SSU2Util.SESSION_HEADER_SIZE }) {
            SSU2Header.Header header = new SSU2Header.Header(length);
            DataHelper.toLong8(header.data, SSU2Util.TOKEN_OFFSET, INBOUND);
            assertEquals(INBOUND, header.getToken());
            assertFalse(header.toString().contains(Long.toString(INBOUND)));
        }
        assertFalse(manager.getInboundToken(PEER4, LIFETIME, true).toString().contains(Long.toString(INBOUND)));
    }
}
