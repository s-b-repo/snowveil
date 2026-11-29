package net.i2p.router.transport.udp;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.ArrayDeque;
import java.util.Collections;
import java.util.Queue;

import com.southernstorm.noise.protocol.ChaChaPolyCipherState;
import com.southernstorm.noise.protocol.CipherState;
import net.i2p.data.Hash;
import net.i2p.router.RouterContext;
import net.i2p.util.RandomSource;
import net.i2p.util.Log;
import net.i2p.util.SimpleTimer2;
import org.junit.Before;
import org.junit.Test;

import static org.junit.Assert.*;
import static org.mockito.Mockito.*;

/** Exchange encrypted SSU2 data packets while controlling their arrival address and time. */
public class PeerState2MigrationTest {
    private static final RemoteHostId ALICE = endpoint(1, 50001);
    private static final RemoteHostId NEW_ALICE = endpoint(2, 50002);
    private static final RemoteHostId BOB = endpoint(3, 50003);
    private final RouterContext context = mock(RouterContext.class, RETURNS_DEEP_STUBS);
    private final Log log = mock(Log.class);
    private final Queue<UDPPacket> sent = new ArrayDeque<>();
    private final Queue<SimpleTimer2.TimedEvent> timers = new ArrayDeque<>();
    private long scheduledDelay;
    private long now;
    private PeerState2 alice, bob;
    private PacketBuilder2 builder;

    private static RemoteHostId endpoint(int lastOctet, int port) {
        return new RemoteHostId(new byte[] { 10, 1, 2, (byte) lastOctet }, port);
    }

    @Before
    public void setup() throws Exception {
        when(log.shouldWarn()).thenReturn(true);
        when(context.logManager().getLog(any(Class.class))).thenReturn(log);
        when(context.random()).thenReturn(RandomSource.getInstance());
        when(context.clock().now()).thenReturn(1000000L);
        byte[] aliceKey = key(), bobKey = key(), aliceHeader = key(), bobHeader = key();
        builder = new PacketBuilder2(context, null);
        alice = peer(BOB, 1, 2, aliceKey, bobKey, aliceHeader, bobHeader);
        bob = peer(ALICE, 2, 1, bobKey, aliceKey, bobHeader, aliceHeader);
    }

    private byte[] key() {
        byte[] key = new byte[32];
        context.random().nextBytes(key);
        return key;
    }

    private static CipherState cipher(byte[] key) {
        CipherState cipher = new ChaChaPolyCipherState();
        cipher.initializeKey(key, 0);
        return cipher;
    }

    private PeerState2 peer(RemoteHostId remote, long sendId, long receiveId,
                            byte[] sendKey, byte[] receiveKey, byte[] sendHeader, byte[] receiveHeader)
                            throws Exception {
        UDPTransport transport = mock(UDPTransport.class);
        when(transport.getSSU2StaticIntroKey()).thenReturn(receiveHeader);
        when(transport.isValid(any(byte[].class))).thenReturn(true);
        when(transport.getBuilder2()).thenReturn(builder);
        doAnswer(call -> sent.add(call.getArgument(0))).when(transport).send(any(UDPPacket.class));
        when(transport.changePeerAddress(any(), any())).thenAnswer(call -> {
            PeerState2 peer = call.getArgument(0);
            peer.changeAddress(call.getArgument(1));
            return true;
        });
        InetSocketAddress socket = new InetSocketAddress(InetAddress.getByAddress(remote.getIP()), remote.getPort());
        return new PeerState2(context, transport, socket, Hash.FAKE_HASH, false, 0,
                              cipher(sendKey), cipher(receiveKey), sendId, receiveId,
                              sendHeader, sendHeader, receiveHeader, 2, false) {
            @Override long pathValidationTime() { return now; }
            @Override void schedulePathRetry(SimpleTimer2.TimedEvent event, long delay) {
                scheduledDelay = delay;
                timers.add(event);
            }
            // The test delivers datagrams explicitly. Suppress asynchronous ACK-only packets.
            @Override protected void messagePartiallyReceived(long receivedAt) { setLastReceiveTime(receivedAt); }
        };
    }

    private void arrive(PeerState2 receiver, RemoteHostId source, UDPPacket packet) {
        try {
            receiver.receivePacket(source, packet);
            verify(log, never()).warn(startsWith("Invalid SSU2 data packet"));
        } finally {
            packet.release();
        }
    }

    private UDPPacket take(RemoteHostId expectedDestination) {
        UDPPacket packet = sent.remove();
        assertEquals(expectedDestination.getSocketAddress(), packet.getPacket().getSocketAddress());
        return packet;
    }

    @Test
    public void minimumSizeKeepaliveFromNewMappingReachesEstablishedSession() throws Exception {
        // Zero extra padding produces the minimum legal 40-byte encrypted keepalive.
        when(context.random()).thenReturn(mock(RandomSource.class));
        UDPPacket ping = builder.buildPing(alice);
        assertEquals(SSU2Util.MIN_DATA_LEN, ping.getPacket().getLength());
        UDPTransport transport = bob._transport;
        when(transport.getPeerState(bob.getRcvConnID())).thenReturn(bob);
        PacketHandler handler = new PacketHandler(context, transport, null, null, null, null);
        try {
            assertTrue(handler.receiveSSU2Packet(NEW_ALICE, ping, (InboundEstablishState2) null));
            assertEquals(1, bob.getPacketsReceived());
            take(NEW_ALICE).release();
            assertEquals(ALICE, bob.getRemoteHostId());
        } finally {
            ping.release();
        }
    }

    @Test
    public void lostChallengeRecoversOnFreshTrafficAndSwitchesActualSendDestination() throws Exception {
        assertArrayEquals(ALICE.getIP(), bob.getRemoteIPAddress().getAddress());
        arrive(bob, NEW_ALICE, builder.buildPing(alice));
        take(NEW_ALICE).release(); // loss
        now = 999;
        arrive(bob, NEW_ALICE, builder.buildPing(alice));
        assertTrue(sent.isEmpty());
        assertEquals(ALICE, bob.getRemoteHostId());
        now = 1000;
        arrive(bob, NEW_ALICE, builder.buildPing(alice));
        arrive(alice, BOB, take(NEW_ALICE));
        arrive(bob, NEW_ALICE, take(BOB));
        assertEquals(NEW_ALICE, bob.getRemoteHostId());
        assertArrayEquals(NEW_ALICE.getIP(), bob.getRemoteIPAddress().getAddress());
        UDPPacket ping = builder.buildPing(bob);
        assertEquals(NEW_ALICE.getSocketAddress(), ping.getPacket().getSocketAddress());
        arrive(alice, BOB, ping);
    }

    @Test
    public void burstBeforeTimeoutRecoversWithoutAThirdPacket() throws Exception {
        arrive(bob, NEW_ALICE, builder.buildPing(alice));
        take(NEW_ALICE).release();
        assertTrue(timers.isEmpty());
        now = 100;
        for (int i = 0; i < 3; i++)
            arrive(bob, NEW_ALICE, builder.buildPing(alice));
        assertEquals(1, timers.size());
        verify(context.statManager(), times(1)).addRateData(eq("udp.congestionOccurred"), anyLong());
        assertEquals(900, scheduledDelay);
        assertTrue(sent.isEmpty());
        now = 999;
        timers.remove().timeReached();
        assertTrue(sent.isEmpty());
        assertEquals(1, scheduledDelay);
        now = 1000;
        timers.remove().timeReached();
        arrive(alice, BOB, take(NEW_ALICE));
        arrive(bob, NEW_ALICE, take(BOB));
        assertEquals(NEW_ALICE, bob.getRemoteHostId());
        assertTrue(timers.isEmpty());
        assertTrue(sent.isEmpty());
    }

    @Test
    public void queuedRetryCannotProbeAfterCancellationOrBlocklisting() throws Exception {
        arrive(bob, NEW_ALICE, builder.buildPing(alice));
        take(NEW_ALICE).release();
        arrive(bob, NEW_ALICE, builder.buildPing(alice));
        SimpleTimer2.TimedEvent stale = timers.remove();
        arrive(bob, ALICE, builder.buildPing(alice));
        arrive(bob, NEW_ALICE, builder.buildPing(alice));
        take(NEW_ALICE).release();
        arrive(bob, NEW_ALICE, builder.buildPing(alice));
        now = 1000;
        stale.timeReached();
        assertTrue(sent.isEmpty());
        when(context.blocklist().isBlocklisted(NEW_ALICE.getIP())).thenReturn(true);
        timers.remove().timeReached();
        assertTrue(sent.isEmpty());
        assertEquals(ALICE, bob.getRemoteHostId());
    }

    @Test
    public void lateTimerAndTornDownSessionCannotSend() throws Exception {
        arrive(bob, NEW_ALICE, builder.buildPing(alice));
        take(NEW_ALICE).release();
        arrive(bob, NEW_ALICE, builder.buildPing(alice));
        now = 30000;
        timers.remove().timeReached();
        assertTrue(sent.isEmpty());
        arrive(bob, NEW_ALICE, builder.buildPing(alice));
        take(NEW_ALICE).release();
        arrive(bob, NEW_ALICE, builder.buildPing(alice));
        bob.dropOutbound();
        now += 1000;
        timers.remove().timeReached();
        assertTrue(sent.isEmpty());
    }

    @Test
    public void invalidAuthenticationCannotScheduleRetryOrLogPeerMetadata() throws Exception {
        arrive(bob, NEW_ALICE, builder.buildPing(alice));
        take(NEW_ALICE).release();
        clearInvocations(log);
        when(log.shouldDebug()).thenReturn(true);
        UDPPacket damaged = builder.buildPacket(Collections.emptyList(),
                Collections.singletonList(new SSU2Payload.PaddingBlock(128)), alice);
        // Change authenticated payload data while retaining the encrypted header sampling bytes.
        damaged.getPacket().getData()[SSU2Util.SHORT_HEADER_SIZE] ^= 1;
        arrive(bob, NEW_ALICE, damaged);
        verify(log).debug("SSU2 data packet authentication failed");
        verify(log, never()).warn(anyString());
        assertTrue(timers.isEmpty());
        assertTrue(sent.isEmpty());
    }

    @Test
    public void retryBudgetBacksOffAndStillAcceptsTheLastResponse() throws Exception {
        arrive(bob, NEW_ALICE, builder.buildPing(alice));
        take(NEW_ALICE).release();
        for (long retry : new long[] { 1000, 3000, 7000 }) {
            now = retry - 1;
            arrive(bob, NEW_ALICE, builder.buildPing(alice));
            assertTrue(sent.isEmpty());
            now = retry;
            arrive(bob, NEW_ALICE, builder.buildPing(alice));
            if (retry < 7000)
                take(NEW_ALICE).release();
        }
        UDPPacket lastChallenge = take(NEW_ALICE);
        now = 15000;
        arrive(bob, NEW_ALICE, builder.buildPing(alice));
        assertTrue(sent.isEmpty());
        bob.gotPathResponse(NEW_ALICE, new byte[7]);
        assertEquals(ALICE, bob.getRemoteHostId());
        arrive(alice, BOB, lastChallenge);
        arrive(bob, NEW_ALICE, take(BOB));
        assertEquals(NEW_ALICE, bob.getRemoteHostId());
    }

    @Test
    public void responseFromThirdAddressCannotCommitMigration() throws Exception {
        arrive(bob, NEW_ALICE, builder.buildPing(alice));
        arrive(alice, BOB, take(NEW_ALICE));
        arrive(bob, endpoint(4, 50004), take(BOB));
        assertEquals(ALICE, bob.getRemoteHostId());
    }

    @Test
    public void trafficOnOriginalPathCancelsPendingChange() throws Exception {
        arrive(bob, NEW_ALICE, builder.buildPing(alice));
        arrive(alice, BOB, take(NEW_ALICE));
        UDPPacket delayed = take(BOB);
        arrive(bob, ALICE, builder.buildPing(alice));
        arrive(bob, NEW_ALICE, delayed);
        assertEquals(ALICE, bob.getRemoteHostId());
    }

    @Test
    public void expiredResponseCannotSwitchEndpoint() throws Exception {
        arrive(bob, NEW_ALICE, builder.buildPing(alice));
        arrive(alice, BOB, take(NEW_ALICE));
        now = 30000;
        arrive(bob, NEW_ALICE, take(BOB));
        assertEquals(ALICE, bob.getRemoteHostId());
    }

    @Test
    public void challengeFromChangedEndpointGetsReplyAtItsSource() {
        bob.gotPathChallenge(NEW_ALICE, new byte[8]);
        take(NEW_ALICE).release();
        bob.gotPathChallenge(NEW_ALICE, new byte[8]);
        assertTrue(sent.isEmpty());
        assertEquals(ALICE, bob.getRemoteHostId());
    }

    @Test
    public void blockedEndpointGetsNoChallengeOrReply() throws Exception {
        when(context.blocklist().isBlocklisted(NEW_ALICE.getIP())).thenReturn(true);
        bob.gotPathChallenge(NEW_ALICE, new byte[8]);
        arrive(bob, NEW_ALICE, builder.buildPing(alice));
        assertTrue(sent.isEmpty());
        assertEquals(ALICE, bob.getRemoteHostId());
    }

    @Test
    public void parserErrorContainsOnlyFrameMetadata() {
        byte[] payload = { 1, 0, 9, 65, 66, 67, 68 };
        IOException error = assertThrows(IOException.class,
            () -> SSU2Payload.processPayload(context, bob, payload, 0, payload.length, false, ALICE));
        assertEquals("Block 0 type 1 length 9 at offset 0 runs over frame of size 7", error.getMessage());
    }
}
