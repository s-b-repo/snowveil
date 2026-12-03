package snowflake_client

import (
	"log"
	"time"
)

const (
	LogTimeInterval = 5 * time.Second
)

// bytesSyncLogger uses channels to safely log from multiple sources with output
// occurring at regular intervals.
type bytesSyncLogger struct {
	done         <-chan struct{}
	outboundChan chan int64
	inboundChan  chan int64
}

// newBytesSyncLogger logs until done is closed.
func newBytesSyncLogger(done <-chan struct{}) *bytesSyncLogger {
	b := &bytesSyncLogger{
		done:         done,
		outboundChan: make(chan int64, 5),
		inboundChan:  make(chan int64, 5),
	}
	go b.log()
	return b
}

func (b *bytesSyncLogger) log() {
	var outbound, inbound int64
	var outEvents, inEvents int
	ticker := time.NewTicker(LogTimeInterval)
	defer ticker.Stop()
	for {
		select {
		case <-b.done:
			return
		case <-ticker.C:
			if outEvents > 0 || inEvents > 0 {
				log.Printf("Traffic Bytes (in|out): %d | %d -- (%d OnMessages, %d Sends)",
					inbound, outbound, inEvents, outEvents)
			}
			outbound = 0
			outEvents = 0
			inbound = 0
			inEvents = 0
		case amount := <-b.outboundChan:
			outbound += amount
			outEvents++
		case amount := <-b.inboundChan:
			inbound += amount
			inEvents++
		}
	}
}

func (b *bytesSyncLogger) addOutbound(amount int64) {
	select {
	case <-b.done:
	case b.outboundChan <- amount:
	}
}

func (b *bytesSyncLogger) addInbound(amount int64) {
	select {
	case <-b.done:
	case b.inboundChan <- amount:
	}
}
