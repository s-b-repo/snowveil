package snowflake_proxy

import (
	"io"
	"testing"

	. "github.com/smartystreets/goconvey/convey"
)

// A webRTCConn whose DataChannel is gone must report a write error rather
// than silently accepting data.
func TestWebRTCConnWriteAfterClose(t *testing.T) {
	Convey("Write after the DataChannel is gone", t, func() {
		conn := &webRTCConn{
			activity:    make(chan struct{}, 1),
			sendMoreCh:  make(chan struct{}, 1),
			done:        make(chan struct{}),
			bytesLogger: bytesNullLogger{},
		}
		_, err := conn.Write([]byte("hello"))
		So(err, ShouldEqual, io.ErrClosedPipe)
	})
}

// closeDone must be safe to call more than once, because it can be invoked
// from the DataChannel OnClose callback and from Close.
func TestWebRTCConnCloseDoneIsIdempotent(t *testing.T) {
	Convey("closeDone", t, func() {
		conn := &webRTCConn{
			activity:    make(chan struct{}, 1),
			sendMoreCh:  make(chan struct{}, 1),
			done:        make(chan struct{}),
			bytesLogger: bytesNullLogger{},
		}
		So(func() { conn.closeDone(); conn.closeDone(); conn.closeDone() }, ShouldNotPanic)
		select {
		case <-conn.done:
		default:
			t.Fatal("done channel was not closed")
		}
	})
}
