package net.i2p.router.transport.tor;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.EnumSet;

import org.junit.After;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import net.i2p.I2PAppContext;
import net.i2p.util.SystemVersion;

import static org.junit.Assert.*;
import static org.junit.Assume.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/**
 *  ManagedTor with a fake tor: a shell script that copies the torrc it was
 *  given and prints Tor-style log lines.
 */
public class ManagedTorTest {
    @Rule
    public TemporaryFolder folder = new TemporaryFolder();

    private I2PAppContext context;
    private File configDir;
    private File bin;
    private ManagedTor tor;

    @Before
    public void setUp() throws IOException {
        assumeFalse("needs /bin/sh", SystemVersion.isWindows());
        configDir = folder.newFolder("config");
        bin = folder.newFolder("bin");
        context = mock(I2PAppContext.class);
        when(context.getConfigDir()).thenReturn(configDir);
        when(context.logManager()).thenReturn(I2PAppContext.getGlobalContext().logManager());
        when(context.random()).thenReturn(I2PAppContext.getGlobalContext().random());
        when(context.getProperty(eq(ManagedTor.PROP_SOCKS_PORT), anyInt())).thenReturn(0);
    }

    @After
    public void tearDown() {
        if (tor != null)
            tor.stop();
    }

    @Test
    public void snowflakeTorBootstrapsWithBuiltinBridges() throws Exception {
        fakeTor("echo 'Nov 29 18:51:00.000 [notice] Bootstrapped 5% (conn): Connecting to a relay'\n" +
                "echo 'Nov 29 18:51:00.100 [warn] Managed proxy \"snowflake-client\" said something'\n" +
                "echo 'Nov 29 18:51:01.000 [notice] Bootstrapped 100% (done): Done'\n" +
                "exec sleep 60\n");
        File pt = executable("snowflake-client", "exit 0\n");
        when(context.getProperty(ManagedTor.PROP_PT_PREFIX + "snowflake")).thenReturn(pt.getAbsolutePath());
        tor = new ManagedTor(context, EnumSet.of(TorTransport.SNOWFLAKE));
        assertEquals(ManagedTor.State.NEW, tor.getState());
        assertFalse(tor.isReady());
        tor.start();
        assertTrue("bootstrapped", tor.awaitReady(15000));
        assertEquals(100, tor.getBootstrapPercent());
        assertEquals("connected", tor.getStatus());
        assertEquals("Tor with Snowflake, started by I2P", tor.getDescription());

        String torrc = read(new File(configDir, "tor/torrc.seen"));
        assertTrue(torrc.contains("SocksPort 127.0.0.1:" + tor.getSocksPort() + " IsolateSOCKSAuth\n"));
        assertTrue(torrc.contains("DataDirectory \"" + new File(configDir, "tor/data").getAbsolutePath() + "\"\n"));
        assertTrue(torrc.contains("UseBridges 1\n"));
        assertTrue(torrc.contains("ClientTransportPlugin snowflake exec " + pt.getAbsolutePath() + "\n"));
        assertTrue(torrc.contains("Bridge snowflake 192.0.2.3:80 "));
        assertTrue(torrc.contains("Bridge snowflake 192.0.2.4:80 "));
        assertEquals("the router's own pid", ManagedTor.ownPid() > 0,
                     torrc.contains("__OwningControllerProcess " + ManagedTor.ownPid() + "\n"));
        assertEquals("system torrc-defaults is not applied", "# Intentionally empty\n",
                     read(new File(configDir, "tor/torrc-defaults")));
        assertEquals(127, tor.getSocksAddress().getAddress().getAddress()[0]);
        // bridge addresses stay private, and Tor wants a private data directory
        if (Files.getFileStore(configDir.toPath()).supportsFileAttributeView("posix")) {
            assertEquals("rwx------", java.nio.file.attribute.PosixFilePermissions.toString(
                         Files.getPosixFilePermissions(new File(configDir, "tor").toPath())));
            assertEquals("rwx------", java.nio.file.attribute.PosixFilePermissions.toString(
                         Files.getPosixFilePermissions(new File(configDir, "tor/data").toPath())));
        }

        tor.stop();
        assertEquals(ManagedTor.State.STOPPED, tor.getState());
        assertFalse(tor.isReady());
    }

    @Test
    public void suppliedBridgesReplaceBuiltinsAndUnrequestedOnesAreIgnored() throws Exception {
        fakeTor("echo '[notice] Bootstrapped 100% (done): Done'\nexec sleep 60\n");
        File pt = executable("lyrebird", "exit 0\n");
        when(context.getProperty(ManagedTor.PROP_PT_PREFIX + "webtunnel")).thenReturn(pt.getAbsolutePath());
        when(context.getProperty(ManagedTor.PROP_PT_PREFIX + "meek")).thenReturn(pt.getAbsolutePath());
        File dir = new File(configDir, "tor");
        assertTrue(dir.mkdirs());
        write(new File(dir, "bridges.txt"),
              "# from bridges.torproject.org\n" +
              "\n" +
              "webtunnel [2001:db8::5]:443 0123456789ABCDEF0123456789ABCDEF01234567 url=https://example.com/x ver=0.0.1\n" +
              "Bridge obfs4 198.51.100.7:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=abc iat-mode=0\n" +
              "this is not a bridge\n");
        tor = new ManagedTor(context, EnumSet.of(TorTransport.WEBTUNNEL, TorTransport.MEEK, TorTransport.DIRECT));
        assertTrue("any bridge transport means bridges only", tor.usesBridges());
        tor.start();
        assertTrue(tor.awaitReady(15000));
        String torrc = read(new File(dir, "torrc.seen"));
        assertTrue(torrc.contains("ClientTransportPlugin webtunnel,meek_lite exec " + pt.getAbsolutePath() + "\n"));
        assertTrue(torrc.contains("Bridge webtunnel [2001:db8::5]:443 "));
        assertTrue("built-in meek bridge", torrc.contains("Bridge meek_lite 192.0.2.20:80 "));
        assertFalse("obfs4 was not requested", torrc.contains("obfs4"));
        assertFalse(torrc.contains("this is not"));
        assertEquals("Tor with WebTunnel, meek, started by I2P", tor.getDescription());
    }

    @Test
    public void bundledSnowflakeClientIsFoundWithoutSettings() throws Exception {
        fakeTor("echo '[notice] Bootstrapped 100% (done): Done'\nexec sleep 60\n");
        File base = folder.newFolder("install");
        File pt = new File(base, "pt");
        assertTrue(pt.mkdirs());
        File client = new File(pt, "snowflake-client");
        write(client, "#!/bin/sh\nexit 0\n");
        assertTrue(client.setExecutable(true));
        when(context.getBaseDir()).thenReturn(base);
        tor = new ManagedTor(context, EnumSet.of(TorTransport.SNOWFLAKE));
        tor.start();
        assertTrue(tor.awaitReady(15000));
        String torrc = read(new File(configDir, "tor/torrc.seen"));
        assertTrue("Snowveil's own client comes before any system one",
                   torrc.contains("ClientTransportPlugin snowflake exec " + client.getAbsolutePath() + "\n"));
    }

    @Test
    public void failsClosedWhenNoRequestedTransportIsUsable() throws Exception {
        File marker = new File(folder.getRoot(), "tor-ran");
        fakeTor("touch '" + marker.getAbsolutePath() + "'\nexec sleep 60\n");
        // webtunnel has no built-in bridges and none are supplied; snowflake has no client
        when(context.getProperty(ManagedTor.PROP_PT_PREFIX + "snowflake"))
            .thenReturn(new File(bin, "missing").getAbsolutePath());
        tor = new ManagedTor(context, EnumSet.of(TorTransport.WEBTUNNEL, TorTransport.SNOWFLAKE));
        tor.start();
        assertFalse(tor.awaitReady(15000));
        assertEquals(ManagedTor.State.FAILED, tor.getState());
        assertTrue(tor.getStatus(), tor.getStatus().contains("bridges.torproject.org"));
        Thread.sleep(300);
        assertFalse("never falls back to a direct Tor connection", marker.exists());
    }

    @Test
    public void directTorWithoutBridges() throws Exception {
        fakeTor("echo '[notice] Bootstrapped 100% (done): Done'\nexec sleep 60\n");
        tor = new ManagedTor(context, EnumSet.of(TorTransport.DIRECT));
        assertFalse(tor.usesBridges());
        tor.start();
        assertTrue(tor.awaitReady(15000));
        String torrc = read(new File(configDir, "tor/torrc.seen"));
        assertFalse(torrc.contains("UseBridges"));
        assertEquals("Tor, started by I2P", tor.getDescription());
    }

    @Test
    public void restartsAfterTorExits() throws Exception {
        fakeTor("echo '[err] Reading config failed--see warnings above.'\nexit 1\n");
        tor = new ManagedTor(context, EnumSet.of(TorTransport.DIRECT));
        tor.start();
        long end = System.currentTimeMillis() + 15000;
        while (tor.getState() != ManagedTor.State.RESTARTING && System.currentTimeMillis() < end)
            Thread.sleep(50);
        assertEquals(ManagedTor.State.RESTARTING, tor.getState());
        String status = tor.getStatus();
        assertTrue(status, status.startsWith("restarting in 5 s: Tor exited with status 1"));
        assertTrue(status, status.contains("Reading config failed"));
        assertFalse(tor.awaitReady(200));
    }

    @Test
    public void parsesBootstrapProgress() {
        tor = new ManagedTor(context, EnumSet.of(TorTransport.DIRECT));
        tor.handleLine("Nov 29 18:51:00.000 [notice] Bootstrapped 45% (requesting_descriptors): Asking for relay descriptors");
        assertEquals(45, tor.getBootstrapPercent());
        tor.handleLine("Nov 29 18:51:00.000 [notice] Bootstrapped 10% (conn_done): Connected to a relay");
        assertEquals("never goes backwards", 45, tor.getBootstrapPercent());
        tor.handleLine("[notice] Bootstrapped 9999999999% nonsense");
        assertEquals(100, tor.getBootstrapPercent());
        tor.handleLine("garbage without brackets");
        assertNull(tor.getLastWarning());
        // routine for NTCP2, whose peers are always IP addresses
        tor.handleLine("Nov 29 19:47:22.000 [warn] Your application (using socks5 to port 9221) is giving Tor " +
                       "only an IP address. Applications that do DNS resolves themselves may leak information.");
        assertNull(tor.getLastWarning());
        tor.handleLine("Nov 29 19:47:23.000 [warn] Proxy Client: unable to connect OR connection (handshaking (proxy))");
        assertEquals("Proxy Client: unable to connect OR connection (handshaking (proxy))", tor.getLastWarning());
    }

    @Test
    public void bindFailurePicksAnotherPortOnRestart() throws Exception {
        fakeTor("echo '[warn] Could not bind to 127.0.0.1:1234: Address already in use. Is Tor already running?'\n" +
                "exit 1\n");
        tor = new ManagedTor(context, EnumSet.of(TorTransport.DIRECT));
        int first = tor.getSocksPort();
        // something else now holds the chosen port
        try (java.net.ServerSocket taken = new java.net.ServerSocket(first, 1,
                 java.net.InetAddress.getByAddress(new byte[] { 127, 0, 0, 1 }))) {
            tor.start();
            long end = System.currentTimeMillis() + 15000;
            while (tor.getState() != ManagedTor.State.RESTARTING && System.currentTimeMillis() < end)
                Thread.sleep(50);
            assertEquals(ManagedTor.State.RESTARTING, tor.getState());
            assertNotEquals("a new free port for the restart", first, tor.getSocksPort());
            assertEquals(tor.getSocksPort(), tor.getSocksAddress().getPort());
        }
    }

    // ---- helpers ----

    /** a fake tor that saves the torrc passed with -f, then runs body */
    private void fakeTor(String body) throws IOException {
        File f = executable("tor", "cp \"$2\" \"$(dirname \"$2\")/torrc.seen\"\n" + body);
        when(context.getProperty(ManagedTor.PROP_TOR_PATH)).thenReturn(f.getAbsolutePath());
    }

    private File executable(String name, String body) throws IOException {
        File f = new File(bin, name);
        write(f, "#!/bin/sh\n" + body);
        assertTrue(f.setExecutable(true));
        return f;
    }

    private static void write(File f, String s) throws IOException {
        Files.write(f.toPath(), s.getBytes(StandardCharsets.UTF_8));
    }

    private static String read(File f) throws IOException {
        return new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8);
    }
}
