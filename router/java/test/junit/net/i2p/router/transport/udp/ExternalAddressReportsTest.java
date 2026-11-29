package net.i2p.router.transport.udp;

import net.i2p.data.Hash;
import org.junit.Test;

import static org.junit.Assert.*;

public class ExternalAddressReportsTest {
    private static final byte[] LOCAL = { 1, 2, 3, 4 };
    private static final byte[] A = { 10, 1, 0, 1 }, B = { 10, 2, 0, 1 };
    private final UDPTransport.AddressReports reports = new UDPTransport.AddressReports();

    private static Hash identity(int id) {
        byte[] value = new byte[Hash.HASH_LENGTH];
        value[0] = (byte) id;
        return Hash.create(value);
    }

    @Test
    public void requiresFreshAgreementAcrossBothIdentityAndPrefix() {
        assertEquals(-1, reports.confirmedPort(identity(1), A, LOCAL, 12345, false, 0));
        assertEquals(-1, reports.confirmedPort(identity(1), B, LOCAL, 12345, false, 1));
        assertEquals(-1, reports.confirmedPort(identity(2), new byte[] { 10, 2, 3, 4 }, LOCAL, 12345, false, 2));
        assertEquals(-1, reports.confirmedPort(identity(3), A, LOCAL, 12345, false, 600002));
        assertEquals(12345, reports.confirmedPort(identity(4), B, LOCAL, 12345, false, 600003));
        reports.clear();
        assertEquals(-1, reports.confirmedPort(identity(5), A, LOCAL, 12345, false, 600004));
    }

    @Test
    public void conflictingAndIgnoredPortsCannotMix() {
        assertEquals(-1, reports.confirmedPort(identity(1), A, LOCAL, 12345, false, 0));
        assertEquals(-1, reports.confirmedPort(identity(2), B, LOCAL, 12346, false, 1));
        assertEquals(-1, reports.confirmedPort(identity(1), A, LOCAL, 54001, true, 2));
        assertEquals(0, reports.confirmedPort(identity(2), B, LOCAL, 54002, true, 3));
    }

    @Test
    public void ipv6NeedsTwoPrefixesAndIgnoresWrongFamilyEvidence() {
        byte[] local = new byte[16], first = new byte[16], next = new byte[16];
        first[4] = 1;
        next[4] = 2;
        assertEquals(-1, reports.confirmedPort(identity(1), first, local, 54001, false, 0));
        assertEquals(-1, reports.confirmedPort(identity(2), next, local, 54002, false, 1));
        assertEquals(-1, reports.confirmedPort(identity(3), A, local, 54002, false, 2));
        next[3] = 1;
        assertEquals(0, reports.confirmedPort(identity(3), next, local, 54002, false, 3));
    }
}
