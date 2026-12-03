package net.i2p.router.transport.ntcp;

import java.io.DataInputStream;
import java.lang.reflect.Field;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.mockito.ArgumentCaptor;

import com.southernstorm.noise.protocol.ChaChaPolyCipherState;
import com.southernstorm.noise.protocol.CipherState;

import net.i2p.data.Base64;
import net.i2p.data.Hash;
import net.i2p.data.i2np.DataMessage;
import net.i2p.data.i2np.I2NPMessage;
import net.i2p.data.router.RouterAddress;
import net.i2p.data.router.RouterIdentity;
import net.i2p.data.router.RouterInfo;
import net.i2p.router.OutNetMessage;
import net.i2p.router.RouterContext;
import net.i2p.router.transport.FIFOBandwidthLimiter;
import net.i2p.util.OrderedProperties;

import static org.junit.Assert.*;
import static org.mockito.Mockito.*;

public class NTCPCoverTrafficTest {
    private static final long NOW = 100000;
    private static final int PADDING_SIZE = 256;
    private static final int FRAME_SIZE = 2 + OutboundNTCP2State.MAC_SIZE + NTCP2Payload.BLOCK_HEADER_SIZE + PADDING_SIZE;
    private final byte[] sipKey = new byte[24];
    private final byte[] data = { 42, 43, 44 };
    private RouterContext context;
    private NTCPTransport transport;
    private EventPumper pumper;
    private RouterIdentity identity;
    private NTCPConnection sender;
    private NTCPConnection receiver;

    @Before
    public void setUp() {
        context = mock(RouterContext.class, RETURNS_DEEP_STUBS);
        when(context.clock().now()).thenReturn(NOW);
        transport = mock(NTCPTransport.class);
        pumper = mock(EventPumper.class);
        Reader reader = mock(Reader.class);
        Writer writer = mock(Writer.class);
        when(transport.getPumper()).thenReturn(pumper);
        when(transport.getReader()).thenReturn(reader);
        when(transport.getWriter()).thenReturn(writer);
        identity = mock(RouterIdentity.class);
        when(identity.calculateHash()).thenReturn(Hash.create(new byte[32]));
        RouterInfo localInfo = mock(RouterInfo.class);
        when(localInfo.toByteArray()).thenReturn(new byte[0]);
        when(context.router().getRouterInfo()).thenReturn(localInfo);
        sipKey[16] = 1;
    }

    @After
    public void tearDown() {
        if (sender != null)
            sender.close();
        if (receiver != null)
            receiver.close();
        pumper.stopPumping();
    }

    @Test
    public void paddingKeepsTheFollowingMessageAndItsCompletionIntact() throws Exception {
        openConnections();
        when(context.bandwidthLimiter().tryAllocateOutbound(FRAME_SIZE)).thenReturn(true);
        sender.sendCoverTraffic();
        ByteBuffer padding = sender.getNextWriteBuf();
        assertNotNull(padding);
        assertEquals(FRAME_SIZE, padding.remaining());

        OutNetMessage message = queueMessage();
        sender.prepareNextWrite(new NTCPConnection.PrepBuffer());
        assertSame(padding, sender.getNextWriteBuf());
        when(context.clock().now()).thenReturn(NOW + 1000);
        deliverNextFrame();

        assertEquals(0, sender.getMessagesSent());
        assertEquals(0, receiver.getMessagesReceived());
        assertEquals(1000, sender.getTimeSinceSend());
        assertEquals(1000, receiver.getTimeSinceReceive());
        verify(transport, never()).sendComplete(message);
        verify(context.statManager()).addRateData("ntcp.coverTraffic", FRAME_SIZE);

        deliverNextFrame();
        assertMessageDelivered(message);
    }

    @Test
    public void bandwidthDenialLeavesTheEncryptionSequenceIntact() throws Exception {
        openConnections();
        sender.sendCoverTraffic();
        assertTrue(sender.isWriteBufEmpty());
        verify(context.bandwidthLimiter()).tryAllocateOutbound(FRAME_SIZE);
        verify(context.bandwidthLimiter(), never()).requestOutbound(anyInt(), anyInt(), anyString());

        OutNetMessage message = queueMessage();
        sender.prepareNextWrite(new NTCPConnection.PrepBuffer());
        deliverNextFrame();
        assertMessageDelivered(message);
    }

    @Test
    public void skipsConnectionsWithQueuedMessagesOrBandwidthRequests() throws Exception {
        openConnections();
        queueMessage();
        sender.sendCoverTraffic();
        assertTrue(sender.isWriteBufEmpty());

        FIFOBandwidthLimiter.Request pending = mock(FIFOBandwidthLimiter.Request.class);
        when(pending.getPendingRequested()).thenReturn(1);
        when(context.bandwidthLimiter().requestOutbound(anyInt(), eq(0), eq("NTCP write"))).thenReturn(pending);
        sender.prepareNextWrite(new NTCPConnection.PrepBuffer());
        sender.sendCoverTraffic();
        receiver.sendCoverTraffic();
        assertTrue(sender.isWriteBufEmpty());
        assertTrue(receiver.isWriteBufEmpty());
        verify(context.bandwidthLimiter(), never()).tryAllocateOutbound(anyInt());
    }

    @Test
    public void enabledPumperSendsStandardPaddingOverAnExistingSocket() throws Exception {
        when(context.getBooleanProperty(EventPumper.PROP_COVER_TRAFFIC)).thenReturn(true);
        when(context.clock().now()).thenAnswer(call -> System.currentTimeMillis());
        when(context.bandwidthLimiter().tryAllocateOutbound(FRAME_SIZE)).thenReturn(true);
        pumper = new EventPumper(context, transport);
        when(transport.getPumper()).thenReturn(pumper);
        sender = newOutboundConnection();

        try (ServerSocket listener = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
             SocketChannel channel = SocketChannel.open(new InetSocketAddress(listener.getInetAddress(), listener.getLocalPort()));
             Socket peer = listener.accept()) {
            peer.setSoTimeout(12000);
            channel.configureBlocking(false);
            sender.setChannel(channel);
            pumper.startPumping();
            Field field = EventPumper.class.getDeclaredField("_selector");
            field.setAccessible(true);
            Selector selector = (Selector) field.get(pumper);
            sender.setKey(channel.register(selector, SelectionKey.OP_READ, sender));
            selector.wakeup();

            byte[] frame = new byte[FRAME_SIZE];
            new DataInputStream(peer.getInputStream()).readFully(frame);
            byte[] plaintext = new byte[NTCP2Payload.BLOCK_HEADER_SIZE + PADDING_SIZE];
            CipherState decoder = cipher();
            try {
                assertEquals(plaintext.length, decoder.decryptWithAd(null, frame, 2, plaintext, 0, frame.length - 2));
            } finally {
                decoder.destroy();
            }
            assertEquals(254, plaintext[0] & 0xff);
            assertEquals(PADDING_SIZE, ByteBuffer.wrap(plaintext).getShort(1));
            verify(context.bandwidthLimiter()).tryAllocateOutbound(FRAME_SIZE);
        }
    }

    private void openConnections() throws Exception {
        sender = newOutboundConnection();
        SelectionKey key = mock(SelectionKey.class);
        when(key.isValid()).thenReturn(true);
        sender.setKey(key);
        receiver = new NTCPConnection(context, transport, null, null);
        receiver.setRemotePeer(identity);
        receiver.finishInboundEstablishment(cipher(), cipher(), sipKey, sipKey, 0, null);
    }

    private NTCPConnection newOutboundConnection() throws Exception {
        OrderedProperties properties = new OrderedProperties();
        byte[] iv = new byte[16];
        iv[0] = 1;
        properties.setProperty("i", Base64.encode(iv));
        RouterAddress address = new RouterAddress("NTCP2", properties, 10);
        NTCPConnection connection = new NTCPConnection(context, transport, identity, address, 2);
        connection.finishOutboundEstablishment(cipher(), cipher(), sipKey, sipKey, 0);
        return connection;
    }

    private OutNetMessage queueMessage() {
        DataMessage payload = new DataMessage(context);
        payload.setData(data);
        payload.setMessageExpiration(NOW + 10000);
        OutNetMessage message = new OutNetMessage(context, payload, NOW + 10000, OutNetMessage.PRIORITY_MY_DATA, null);
        sender.send(message);
        return message;
    }

    private void deliverNextFrame() {
        synchronized (sender.getWriteLock()) {
            ByteBuffer frame = sender.getNextWriteBuf();
            assertNotNull(frame);
            receiver.recvEncryptedI2NP(frame);
            assertFalse(frame.hasRemaining());
            sender.removeWriteBuf(frame);
        }
    }

    private void assertMessageDelivered(OutNetMessage message) {
        assertEquals(1, sender.getMessagesSent());
        assertEquals(1, receiver.getMessagesReceived());
        verify(transport).sendComplete(message);
        ArgumentCaptor<I2NPMessage> received = ArgumentCaptor.forClass(I2NPMessage.class);
        verify(transport).messageReceived(received.capture(), eq(identity), isNull(), anyLong(), anyInt());
        assertArrayEquals(data, ((DataMessage) received.getValue()).getData());
    }

    private static CipherState cipher() {
        CipherState state = new ChaChaPolyCipherState();
        state.initializeKey(new byte[32], 0);
        return state;
    }
}
