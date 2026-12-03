package net.i2p.i2ptunnel.socks;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Properties;

import org.junit.Before;
import org.junit.Test;

import net.i2p.I2PAppContext;
import net.i2p.app.ClientApp;
import net.i2p.app.Outproxy;
import net.i2p.client.streaming.I2PSocket;
import net.i2p.client.streaming.I2PSocketOptions;
import net.i2p.data.Destination;
import net.i2p.socks.SOCKS4Constants;
import net.i2p.socks.SOCKS5Constants.AddressType;
import net.i2p.socks.SOCKS5Constants.Command;
import net.i2p.socks.SOCKS5Constants.Reply;
import net.i2p.socks.SOCKSException;

import static org.junit.Assert.*;
import static org.mockito.Mockito.*;

public class I2POnlySOCKSTest {
    private static final int PORT = 18085;
    private static final byte[] PUBLIC_IP = { (byte) 192, 0, 2, 1 };
    private static final String PEER = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.b32.i2p";
    private final Properties options = new Properties();
    private I2PAppContext context;
    private I2PSOCKSTunnel tunnel;
    private ByteArrayOutputStream response;

    @Before
    public void setUp() {
        context = mock(I2PAppContext.class, RETURNS_DEEP_STUBS);
        tunnel = mock(I2PSOCKSTunnel.class);
        options.setProperty(I2PSOCKSTunnel.PROP_I2P_ONLY, "true");
    }

    @Test
    public void connectsToI2POverSocks4aAndSocks5() throws Exception {
        String alt = PEER + ".alt";
        Destination destination = new Destination();
        I2PSocketOptions streamOptions = mock(I2PSocketOptions.class);
        I2PSocket stream = mock(I2PSocket.class);
        when(context.namingService().lookup(PEER)).thenReturn(destination);
        when(context.namingService().lookup(alt)).thenReturn(destination);
        when(tunnel.buildOptions(any(Properties.class))).thenReturn(streamOptions);
        when(tunnel.createI2PSocket(destination, streamOptions)).thenReturn(stream);
        // The restriction also takes precedence if Tor transport mode was configured.
        options.setProperty(I2PSOCKSTunnel.PROP_TOR_PT, "true");

        assertSame(stream, server(socks4(PEER)).getDestinationI2PSocket(tunnel));
        assertEquals(SOCKS4Constants.Reply.SUCCEEDED, response.toByteArray()[1] & 0xff);
        assertSame(stream, server(socks5(alt)).getDestinationI2PSocket(tunnel));
        assertEquals(Reply.SUCCEEDED, response.toByteArray()[3] & 0xff);
        verify(streamOptions, times(2)).setPort(PORT);
        verify(context, never()).clientAppManager();
    }

    @Test
    public void rejectsOtherNetworksBeforeLookingUpAHostOrOutproxy() throws Exception {
        options.setProperty(I2PSOCKSTunnel.PROP_PROXY_DEFAULT, "outproxy.i2p");
        for (String host : new String[] { "example.com", "example.onion" }) {
            refused(socks4(host), 1, SOCKS4Constants.Reply.CONNECTION_REFUSED);
            refused(socks5(host), 3, Reply.CONNECTION_NOT_ALLOWED_BY_RULESET);
        }
        verify(context, never()).namingService();
        verify(context, never()).clientAppManager();
        verifyNoInteractions(tunnel);
    }

    @Test
    public void rejectsLiteralAddressesAndNonConnectCommands() throws Exception {
        options.setProperty("ipmapping.192.0.2.1", PEER);
        refused(socks4(null), 1, SOCKS4Constants.Reply.CONNECTION_REFUSED);
        refused(socks5(Command.CONNECT, AddressType.IPV4, PUBLIC_IP), 3, Reply.CONNECTION_NOT_ALLOWED_BY_RULESET);
        refused(socks5(Command.CONNECT, AddressType.IPV6, new byte[16]), 3, Reply.CONNECTION_NOT_ALLOWED_BY_RULESET);
        refused(socks5(Command.UDP_ASSOCIATE, AddressType.IPV4, PUBLIC_IP), 3, Reply.COMMAND_NOT_SUPPORTED);
        refused(socks5(Command.TOR_RESOLVE, AddressType.DOMAINNAME, PEER.getBytes(StandardCharsets.US_ASCII)),
                3, Reply.COMMAND_NOT_SUPPORTED);
        verify(context, never()).namingService();
        verify(context, never()).clientAppManager();
        verifyNoInteractions(tunnel);
    }

    @Test
    public void missingI2PDestinationStaysInsideI2P() throws Exception {
        when(context.namingService().lookup(PEER)).thenReturn(null);
        refused(socks4(PEER), 1, SOCKS4Constants.Reply.CONNECTION_REFUSED);
        refused(socks5(PEER), 3, Reply.HOST_UNREACHABLE);
        verify(context.namingService(), times(2)).lookup(PEER);
        verify(context, never()).clientAppManager();
        verifyNoInteractions(tunnel);
    }

    @Test
    public void ordinarySocksUsesItsOutproxyPlugin() throws Exception {
        options.remove(I2PSOCKSTunnel.PROP_I2P_ONLY);
        ClientApp plugin = mock(ClientApp.class, withSettings().extraInterfaces(Outproxy.class));
        when(context.clientAppManager().getRegisteredApp(Outproxy.NAME)).thenReturn(plugin);
        Outproxy outproxy = (Outproxy) plugin;
        Socket proxySocket = mock(Socket.class);
        when(outproxy.connect("example.com", PORT)).thenReturn(proxySocket);

        assertNotNull(server(socks4("example.com")).getDestinationI2PSocket(tunnel));
        assertEquals(SOCKS4Constants.Reply.SUCCEEDED, response.toByteArray()[1] & 0xff);
        assertNotNull(server(socks5("example.com")).getDestinationI2PSocket(tunnel));
        assertEquals(Reply.SUCCEEDED, response.toByteArray()[3] & 0xff);
        verify(outproxy, times(2)).connect("example.com", PORT);
    }

    private void refused(byte[] request, int replyOffset, int reply) throws IOException {
        SOCKSServer server = server(request);
        try {
            server.getDestinationI2PSocket(tunnel);
            fail("SOCKS request was accepted");
        } catch (SOCKSException expected) {
            assertEquals(reply, response.toByteArray()[replyOffset] & 0xff);
        }
    }

    private SOCKSServer server(byte[] request) throws IOException {
        Socket client = mock(Socket.class);
        response = new ByteArrayOutputStream();
        when(client.getInputStream()).thenReturn(new ByteArrayInputStream(request));
        when(client.getOutputStream()).thenReturn(response);
        return SOCKSServerFactory.createSOCKSServer(context, client, options);
    }

    private static byte[] socks4(String host) throws IOException {
        ByteArrayOutputStream request = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(request);
        out.writeByte(4);
        out.writeByte(SOCKS4Constants.Command.CONNECT);
        out.writeShort(PORT);
        out.write(host != null ? new byte[] { 0, 0, 0, 1 } : PUBLIC_IP);
        out.writeByte(0); // user ID
        if (host != null) {
            out.write(host.getBytes(StandardCharsets.US_ASCII));
            out.writeByte(0);
        }
        return request.toByteArray();
    }

    private static byte[] socks5(String host) throws IOException {
        return socks5(Command.CONNECT, AddressType.DOMAINNAME, host.getBytes(StandardCharsets.US_ASCII));
    }

    private static byte[] socks5(int command, int addressType, byte[] address) throws IOException {
        ByteArrayOutputStream request = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(request);
        out.write(new byte[] { 5, 1, 0, 5, (byte) command, 0, (byte) addressType });
        if (addressType == AddressType.DOMAINNAME)
            out.writeByte(address.length);
        out.write(address);
        out.writeShort(PORT);
        return request.toByteArray();
    }
}
