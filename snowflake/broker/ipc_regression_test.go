package main

import (
	"context"
	"io"
	"testing"
	"time"

	"gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/snowflake/v2/common/messages"
)

// TestClientOffersWithVanishedProxy is a regression test for a race between
// the broker's proxy-timeout goroutine and a client offer. When the proxy
// timeout wins, nobody is left receiving from Snowflake.offerChannel. The
// client handler must not block forever in that case.
func TestClientOffersWithVanishedProxy(t *testing.T) {
	ctx := NewBrokerContext(NullLogger(), "snowflake.torproject.net")
	i := &IPC{ctx}

	snowflake := NewSnowflake("vanished", "", NATUnrestricted, 0)
	ctx.openPool.Push(snowflake)
	ctx.snowflakeLock.Lock()
	ctx.idToSnowflake[snowflake.id] = snowflake
	ctx.snowflakeLock.Unlock()

	// Simulate the broker's timeout path: the proxy is no longer listening,
	// and the snowflake was removed from idToSnowflake, but it is still in
	// the pool and will be matched with a client offer.
	ctx.snowflakeLock.Lock()
	delete(ctx.idToSnowflake, snowflake.id)
	ctx.snowflakeLock.Unlock()

	reader, err := createClientOffer(rawOffer, NATUnknown, "")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}

	clientCtx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	var response []byte
	done := make(chan error, 1)
	go func() {
		done <- i.ClientOffers(messages.Arg{Body: body, Context: clientCtx}, &response)
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ClientOffers returned an error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ClientOffers blocked after the proxy timed out")
	}

	resp, err := messages.DecodeClientPollResponse(response)
	if err != nil {
		t.Fatalf("decoding client response: %v", err)
	}
	if resp.Error != messages.StrTimedOut {
		t.Fatalf("expected %q, got %q", messages.StrTimedOut, resp.Error)
	}
}

// TestSendOfferHonorsContext checks that sendOffer cannot block forever even
// when the offer channel is already full.
func TestSendOfferHonorsContext(t *testing.T) {
	snowflake := NewSnowflake("full", "", NATUnrestricted, 0)
	snowflake.offerChannel <- &ClientOffer{}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := sendOffer(ctx, snowflake, &ClientOffer{}); err == nil {
		t.Fatal("expected an error from sendOffer with a full channel and a canceled context")
	}
}
