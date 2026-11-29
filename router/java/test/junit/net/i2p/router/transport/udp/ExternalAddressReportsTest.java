package net.i2p.router.transport.udp;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import net.i2p.data.Hash;
import org.junit.Test;

import static org.junit.Assert.*;

public class ExternalAddressReportsTest {
    private static final byte[] LOCAL = { 1, 2, 3, 4 };
    private static final byte[] OTHER = { 5, 6, 7, 8 };
    private static final byte[] A = { 10, 1, 0, 1 }, B = { 10, 2, 0, 1 };
    private volatile long now;
    private final UDPTransport.AddressReports reports = new UDPTransport.AddressReports(() -> now);

    private static Hash identity(int id) {
        byte[] value = new byte[Hash.HASH_LENGTH];
        value[0] = (byte) id;
        return Hash.create(value);
    }

    private int observe(Hash peer, byte[] peerIP, byte[] endpoint, int port, boolean upnp, long at) {
        now = at;
        return reports.confirmedPort(peer, peerIP, endpoint, port, upnp, null);
    }

    private int report(int peer, byte[] endpoint, int port, long now) {
        return observe(identity(peer), new byte[] { 10, (byte) peer, 0, 1 },
                                     endpoint, port, false, now);
    }

    @Test
    public void independentReportsAgreeAcrossAnInterveningPortOrAddress() {
        assertEquals(-1, report(1, LOCAL, 12345, 0));
        assertEquals(-1, report(2, LOCAL, 23456, 1));
        assertEquals(-1, report(3, OTHER, 12345, 2));
        assertEquals(12345, report(4, LOCAL, 12345, 3));
        // Consuming both votes also retires the old dissenting reports.
        assertEquals(-1, report(5, OTHER, 12345, 4));
        assertTrue(reports.matchesLocalPrefix(LOCAL));
        assertFalse(reports.matchesLocalPrefix(OTHER));
        assertEquals(12345, report(6, OTHER, 12345, 5));
        assertTrue(reports.matchesLocalPrefix(OTHER));
    }

    @Test
    public void changedStatementWithdrawsEvidenceFromTheSameIdentityOrNetwork() {
        assertEquals(-1, report(1, LOCAL, 12345, 0));
        assertEquals(-1, observe(identity(1), B, OTHER, 12345, false, 1));
        assertEquals(-1, report(3, LOCAL, 12345, 2));
        assertEquals(-1, observe(identity(4), B, LOCAL, 23456, false, 3));
        assertEquals(-1, report(5, OTHER, 12345, 4));
    }

    @Test
    public void boundedWindowEvictsOldestEvidenceAndCopiesInputs() {
        byte[] first = LOCAL.clone();
        assertEquals(-1, report(1, first, 12345, 1));
        first[0] = 9;
        for (int peer = 2; peer <= 4; peer++)
            assertEquals(-1, report(peer, OTHER, 22000 + peer, peer));
        assertEquals(12345, report(5, LOCAL, 12345, 5));
        reports.clear();
        for (int peer = 1; peer <= 5; peer++)
            assertEquals(-1, report(peer, LOCAL, 22000 + peer, peer));
        assertEquals(-1, report(6, LOCAL, 22001, 6));
        assertEquals(22004, report(7, LOCAL, 22004, 7));
    }

    @Test
    public void temporaryHintsExpireAndOneDissenterCannotReplaceAnAgreedPrefix() {
        assertEquals(-1, report(1, LOCAL, 12345, 10));
        assertTrue(reports.matchesLocalPrefix(LOCAL));
        now = 600010;
        reports.expire();
        assertFalse(reports.matchesLocalPrefix(LOCAL));
        assertEquals(-1, report(2, LOCAL, 12345, 600011));
        assertEquals(12345, report(3, LOCAL, 12345, 600012));
        assertEquals(-1, report(4, OTHER, 12345, 600013));
        now = 1200013;
        reports.expire();
        assertTrue(reports.matchesLocalPrefix(LOCAL));
        assertFalse(reports.matchesLocalPrefix(OTHER));
        reports.clear();
        assertFalse(reports.matchesLocalPrefix(LOCAL));
    }

    @Test
    public void latestReportEndsAPreviousPortPolicy() {
        assertEquals(-1, report(1, LOCAL, 12345, 0));
        assertEquals(-1, observe(identity(2), B, LOCAL, 12345, true, 1));
        assertEquals(-1, report(3, LOCAL, 12345, 2));
        assertEquals(12345, report(4, LOCAL, 12345, 3));
    }

    @Test
    public void concurrentIndependentReportsConfirmOnce() throws Exception {
        CountDownLatch start = new CountDownLatch(1);
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            Future<Integer> first = pool.submit(() -> {
                start.await();
                return report(1, LOCAL, 12345, 100);
            });
            Future<Integer> second = pool.submit(() -> {
                start.await();
                return report(2, LOCAL, 12345, 100);
            });
            start.countDown();
            int a = first.get(), b = second.get();
            assertTrue((a == 12345 && b == -1) || (a == -1 && b == 12345));
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    public void requiresFreshAgreementAcrossBothIdentityAndPrefix() {
        assertEquals(-1, observe(identity(1), A, LOCAL, 12345, false, 0));
        assertEquals(-1, observe(identity(1), B, LOCAL, 12345, false, 1));
        assertEquals(-1, observe(identity(2), new byte[] { 10, 2, 3, 4 }, LOCAL, 12345, false, 2));
        assertEquals(-1, observe(identity(3), A, LOCAL, 12345, false, 600002));
        assertEquals(12345, observe(identity(4), B, LOCAL, 12345, false, 600003));
        reports.clear();
        assertEquals(-1, observe(identity(5), A, LOCAL, 12345, false, 600004));
    }

    @Test
    public void conflictingAndIgnoredPortsCannotMix() {
        assertEquals(-1, observe(identity(1), A, LOCAL, 12345, false, 0));
        assertEquals(-1, observe(identity(2), B, LOCAL, 12346, false, 1));
        assertEquals(-1, observe(identity(1), A, LOCAL, 54001, true, 2));
        assertEquals(0, observe(identity(2), B, LOCAL, 54002, true, 3));
    }

    @Test
    public void ipv6NeedsTwoPrefixesAndIgnoresWrongFamilyEvidence() {
        byte[] local = new byte[16], first = new byte[16], next = new byte[16];
        first[4] = 1;
        next[4] = 2;
        assertEquals(-1, observe(identity(1), first, local, 54001, false, 0));
        assertEquals(-1, observe(identity(2), next, local, 54002, false, 1));
        assertEquals(-1, observe(identity(3), A, local, 54002, false, 2));
        next[3] = 1;
        assertEquals(0, observe(identity(3), next, local, 54002, false, 3));
    }
}
