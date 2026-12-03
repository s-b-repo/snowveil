package turbotunnel

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"
)

type blockingPacketConn struct {
	net.PacketConn
	reading, writing            chan struct{}
	readReturned, writeReturned chan struct{}
	closed                      chan struct{}
	closeOnce                   sync.Once
}

func (c *blockingPacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	close(c.reading)
	<-c.closed
	close(c.readReturned)
	return 0, nil, net.ErrClosed
}

func (c *blockingPacketConn) WriteTo([]byte, net.Addr) (int, error) {
	close(c.writing)
	<-c.closed
	close(c.writeReturned)
	return 0, net.ErrClosed
}

func (c *blockingPacketConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

func TestRedialPacketConnCloseUnblocksActiveIO(t *testing.T) {
	peer := &blockingPacketConn{
		reading:       make(chan struct{}),
		writing:       make(chan struct{}),
		readReturned:  make(chan struct{}),
		writeReturned: make(chan struct{}),
		closed:        make(chan struct{}),
	}
	t.Cleanup(func() { peer.Close() })
	addr := emptyAddr{}
	conn := NewRedialPacketConn(addr, addr, func(context.Context) (net.PacketConn, error) {
		return peer, nil
	})
	t.Cleanup(func() { conn.Close() })

	waitForRedialEvent(t, peer.reading, "starting the read")
	if _, err := conn.WriteTo([]byte("packet"), addr); err != nil {
		t.Fatal(err)
	}
	waitForRedialEvent(t, peer.writing, "starting the write")
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	waitForRedialEvent(t, peer.readReturned, "unblocking the read")
	waitForRedialEvent(t, peer.writeReturned, "unblocking the write")
}

func TestRedialPacketConnCloseCancelsDial(t *testing.T) {
	dialing := make(chan struct{})
	canceled := make(chan struct{})
	stop := make(chan struct{})
	defer close(stop)
	addr := emptyAddr{}
	conn := NewRedialPacketConn(addr, addr, func(ctx context.Context) (net.PacketConn, error) {
		close(dialing)
		select {
		case <-ctx.Done():
			close(canceled)
		case <-stop:
		}
		return nil, net.ErrClosed
	})

	waitForRedialEvent(t, dialing, "starting the dial")
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	waitForRedialEvent(t, canceled, "canceling the dial")
}

func waitForRedialEvent(t *testing.T, event <-chan struct{}, description string) {
	t.Helper()
	select {
	case <-event:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out while %s", description)
	}
}
